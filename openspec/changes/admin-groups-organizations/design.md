# Design

## Context

See proposal.md for the motivation. The current state:

- **Schema** (`store/migrate/identity/20261201000000_identity.sql`):
  - `scrty_groups(id uuid PK, name, internal, created_at, updated_at)`;
  - `scrty_organizations(id uuid PK, name, group_id uuid NULL, created_at, updated_at)`;
  - `scrty_users.organization_id uuid NULL`;
  - no foreign keys, no version, no index on either reference column;
  - index names have no suffix (`scrty_users_email_live`);
  - `Down` runs under `SET LOCAL lock_timeout = '5s'`.
- **Reads.** The stores load a user's organization and group through `pgschema.OrganizationByID` and `GroupByID`. A missing row loads as none.
- **Who writes `organization_id`:**
  - **Administration.** `UpdateUser` and `CreateUser` lock the user row first, then take `FOR KEY SHARE` on the organization (`ShareOrganization`), and refuse a missing one (`checkOrganization`, `store/sqlstore/admin_users.go:88-100, 292, 506-511`).
  - **The identity ports** (`Provision`, `Update` with `WithUserOrganization`) take no lock and do no check. The identity conformance suite pins dangling references as allowed (`test/identity/conformance.go:487`).
  - **Import** never sets an organization.
- **Service conventions in `admin`:**
  - identifiers are opaque, and the store answers `ErrInvalidInput` for one it cannot represent (`admin/ports.go:23-40`);
  - an empty change is `ErrInvalidInput` (`users.go:341`, `roles.go:136`);
  - a write of unchanged values raises the version and emits an event naming no field;
  - `WithPageSize` and `WithIDGenerator` return `UsersOption`, an interface with unexported methods;
  - `MaxTextBytes` and `MaxSearchBytes` are 256.
- **The lock order as it really is:**
  - the import advisory lock comes before everything;
  - role rows come next;
  - a user write locks its user row, then shares the referenced organization row;
  - identifier advisory locks follow the user row in `UpdateUser`.

  The comment in `internal/pgschema/admin_roles.go:9-22` says "advisory locks last", which import contradicts.
- **Conformance:**
  - `test/admin.Fixture` is an exported interface;
  - optional capabilities use optional interfaces (`HistorySeeder`);
  - a missing hook fails the run before any case with `ErrHookUnsupported`, and cases are never skipped.

## Goals / Non-Goals

**Goals:**

- Every administrative write to groups and organizations goes through a service with the same guarantees as users and roles.
- No administrative reference names a group or organization deleted by a concurrent administrative call.
- No new option, and no change to the identity ports' contract.

**Non-Goals:**

- **Foreign keys.** The identity set deliberately has none.
- **Serialising identity-port writes** (D3). Their contract already allows a reference to a missing record.
- **Soft deletion, name uniqueness, forced deletion, bulk moves.** Names are consumer data, and moving users is a loop over `Users.Update`.
- **Session revocation on group or organization changes** (D8).

## Decisions

### D1. Two services, two ports, the existing options

**Choice.**
- **Constructors:** `NewGroups(store GroupStore, opts ...GroupsOption)` and `NewOrganizations(store OrganizationStore, opts ...OrganizationsOption)`.
- **Methods:** `Create`, `Get`, `List`, `Update(ctx, id, version, change)` and `Delete(ctx, id, version)`.
- **Options.**
  - Every `admin.Option` (clock, events, audit, logger) is accepted.
  - So are `WithIDGenerator` and `WithPageSize`. Their return types widen to an option interface that `NewUsers`, `NewGroups` and `NewOrganizations` all accept, which stays source compatible for existing calls.

**Defaults:** the UUIDv7 generator, and `DefaultPageSize`/`DefaultMaxPageSize`.

**Overrides:** those two options, and a caller-given `ID` on create.

```
   scrty_groups              scrty_organizations             scrty_users
  +---------------+         +--------------------+          +-------------------+
  | id            |<-- - - -| group_id (nullable)|<- - - - -| organization_id   |
  | name          |         | id, name           |          | deleted_at        |
  | internal      |         | version  (new)     |          +-------------------+
  | version (new) |         +--------------------+
  +---------------+
        ^                          ^                              ^
   admin.Groups              admin.Organizations          admin.Users  (admin ports: locked, checked)
                                                          identity ports (unlocked, dangling allowed)
```

### D2. Records, changes and no-op semantics follow `Users`

**Choice.**
- **Records:** `Group{ID, Name, Internal, Version, CreatedAt, UpdatedAt}` and `Organization{ID, Name, Group, Version, …}`.
- **Changes:** `GroupChange{Name *string; Internal *bool}` and `OrganizationChange{Name *string; Group *string}`, where a pointer to empty clears the group.
- **A change naming no field** is `ErrInvalidInput`, checked in the service before the store.
- **Re-sent values.** A change naming fields whose values equal the stored ones is written by the store under the row lock and the version check. The version rises and the event names no field. This follows the settled user rule.
- **No `Get`-then-compare** in the service: that would be check-then-act, and would let a stale version succeed.

### D3. Administrative deletes are refused while referenced, serialised by row locks

**Choice.**

| Write | Locks, in order |
|---|---|
| Delete an organization | the organization row `FOR UPDATE` (version check), then reads "any live user names it" |
| Delete a group | the group row `FOR UPDATE` (version check), then reads "any organization names it" |
| Admin user write naming an organization | the user row `FOR UPDATE`, then the organization `FOR KEY SHARE` (exists today) |
| Create or update an organization naming a group | the organization row `FOR NO KEY UPDATE` (update only), then the group `FOR KEY SHARE` |
| Rename a group or organization, or flip `internal` | its row `FOR NO KEY UPDATE`, so user assignments (`KEY SHARE`) are not blocked |

`FOR KEY SHARE` conflicts with `FOR UPDATE` and not with `FOR NO KEY UPDATE`. So a delete and a referencing write meet on the referenced row, and only two interleavings exist:

```
  T1: Users.Update(ada, org=acme)          T2: Organizations.Delete(acme)
  lock user ada FOR UPDATE
  lock acme FOR KEY SHARE (granted)
                                           lock acme FOR UPDATE ... waits on T1
  set organization_id = acme; COMMIT
                                           (granted) live user names acme? yes
                                           -> ErrStillAssigned, ROLLBACK
  ---- or T2 first ----
                                           lock acme FOR UPDATE (granted)
  lock acme FOR KEY SHARE ... waits        none -> DELETE acme; COMMIT
  (granted) row gone -> ErrInvalidInput, ROLLBACK
```

**The reference check is a separate statement**, run after the lock is granted, so under READ COMMITTED it sees T1's committed row. It must not be folded into one `DELETE … WHERE NOT EXISTS`, which would check against a snapshot taken before the wait.

**Deadlock.**
- A delete takes only the referenced row's lock.
- A referencing write takes its own row, then the referenced row.
- No transaction takes a referenced row and then a referencing row, so no cycle exists.

The lock-order comment is rewritten to state this invariant, and to correct where the import lock sits.

**Isolation.** Deletes call the existing `requireReadCommitted`, and refuse a stricter caller isolation with `ErrIsolationTooStrong`.

**Identity-port writes are outside this guarantee.**
- They keep their documented contract: no lock, no existence check, and a dangling reference loads as none.
- Locking them would change a pinned conformance behaviour, and would still leave a dangling reference when the organization is already gone.
- This is accepted and documented in the godoc of `Organizations.Delete`.

### D4. An organization's group must exist when written

**Choice.** `Create` and `Update` with a non-empty group take `KEY SHARE` on it, and refuse a missing one with `ErrInvalidInput`. An empty group means none. Identifier representability is decided by the store (D5).

### D5. Validation, events and audit

**Choice.**
- **Names:** non-blank, at most `MaxTextBytes`, no NUL.
- **Identifiers** are opaque to the service, which checks only length (at most `MaxTextBytes`) and NUL. The store refuses an identifier it cannot represent with `ErrInvalidInput`; the default stores require a canonical UUID.
- **Searches:** at most `MaxSearchBytes`, no NUL.
- **Events**, all with the `scrty_` prefix:

  | Constant | Value |
  |---|---|
  | `event.GroupCreated` | `scrty_group_created` |
  | `event.GroupUpdated` | `scrty_group_updated` |
  | `event.GroupDeleted` | `scrty_group_deleted` |
  | `event.OrganizationCreated` | `scrty_organization_created` |
  | `event.OrganizationUpdated` | `scrty_organization_updated` |
  | `event.OrganizationDeleted` | `scrty_organization_deleted` |

  Each carries the actor, the target ID and changed field names, never values. The names are added to `event.Names()` and to `httpsec/events_emitted_test.go`'s list of names reported outside the chain.
- **Audit** receives before and after records.

### D6. Listing and user filters

**Choice.**
- **Group and organization lists:**
  - `GroupFilter{Search, PageSize, Cursor}` and `OrganizationFilter{Search, Group, PageSize, Cursor}`;
  - ordered by name, then ID;
  - cursors carry a kind byte (`g` or `o`), so one list refuses another's cursor with `ErrInvalidInput`;
  - cursor paging only: these lists are short, and offsets exist for user page pickers.
- **User filters:**
  - `UserFilter.Organization` and `UserFilter.Group` are passed to `UserQuery`, and honoured by `ListUsers` and `CountUsers`;
  - an unknown identifier matches nothing;
  - an identifier the store cannot represent is `ErrInvalidInput`;
  - the `CountUsers` godoc lists the new fields;
  - the cases live in `RunUserSuite`, using `SeedOrganization`, so a consumer `UserStore` that ignores them fails the suite.

### D7. The migration

**Choice.** A new file, `store/migrate/identity/<timestamp>_group_organization_versions.sql`.

**`Up`:**
- `ALTER TABLE scrty_groups ADD COLUMN version bigint NOT NULL DEFAULT 1`, and the same for organizations. This is metadata-only on PostgreSQL 15 and 18.
- `CREATE INDEX scrty_organizations_group_id ON scrty_organizations (group_id)`.
- `CREATE INDEX scrty_users_organization_live ON scrty_users (organization_id) WHERE deleted_at IS NULL`.

**`Down`:** `SET LOCAL lock_timeout = '5s'`, then `DROP INDEX IF EXISTS …`, then `ALTER TABLE … DROP COLUMN IF EXISTS version`.

The index on `scrty_users` is built inside the migration's transaction, which blocks user writes while it builds. That is accepted and documented in the changelog: `CONCURRENTLY` cannot run inside a migration transaction. Large deployments apply the migration in a maintenance window.

**Spec and tests:**
- The identity-set requirement is renamed to "a baseline followed by later migrations".
- The schema inventory test and the "one baseline" godocs are updated.

### D8. No session or principal side effects

**Choice.** A change is visible from the next identity load, and no session is revoked.

### D9. Conformance through an optional fixture interface

**Choice.**
- **`Fixture` is unchanged.** A new optional interface, `GroupFixture{ Groups() admin.GroupStore; Organizations() admin.OrganizationStore }`, is type-asserted by `RunGroupSuite` and `RunOrganizationSuite`. A fixture without it fails the run before any case with `ErrHookUnsupported`, as the suite's other hooks do. `RunConformanceSuite` runs them only when the fixture implements the interface, and records that it did.
- **Isolation.** The repeatable-read case lives in each store's isolation test, which can open a backend transaction, not in the public suite.
- **Race cases** run through a toy store with a pause hook between check and write, so the red step is deterministic. Dangling references are detected with `ListUsers{Organization: deletedID}`.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The migration's Up waits on a table lock held by a long transaction | Handled, tested (review fix): Up sets `lock_timeout` as Down does, and the lock-bound test covers both directions | The migration fails fast and can be retried; sign-ins do not queue behind it |
| A group or organization name longer than the cursor field bound (1024 bytes), written outside the services | Accepted, documented: a keyed cursor must carry the exact name to keep the `(lower(name), id)` order, and the services never write such a name | A page that ends on that record answers an explicit cursor error instead of a next page |
| Administrative delete races an administrative reference | Handled, tested (race suite) | Exactly one succeeds; the other gets `ErrStillAssigned` or `ErrInvalidInput` |
| Identity-port write names an organization being deleted, or already deleted | Accepted, documented | The reference dangles and loads as no organization (existing contract) |
| Referenced delete | Handled, tested | `ErrStillAssigned` |
| Unknown group | Handled, tested | `ErrInvalidInput` |
| Stale version | Handled, tested | `ErrStaleUpdate` |
| Empty change | Handled, tested | `ErrInvalidInput` |
| Duplicate given identifier | Handled, tested | `AlreadyExistsError{Field: FieldID}` |
| Identifier the store cannot represent | Handled, tested | `ErrInvalidInput` from the store |
| Identifier generator fails | Handled, tested | The generator's error, nothing written |
| Cursor from another list | Handled, tested | `ErrInvalidInput` |
| No actor | Handled, tested | `ErrNoActor` |
| Delete in a caller's REPEATABLE READ transaction | Handled, tested (store isolation tests) | `ErrIsolationTooStrong` |
| Consumer `UserStore` ignores the new filters | Handled, tested (user suite) | The suite fails; in production, lists are over-inclusive until fixed |
| Re-creating an organization under a deleted organization's identifier | Accepted, documented | Soft-deleted users, and any dangling identity-port references, name it again |
| Index build blocks user writes during the migration | Accepted, documented | Writes wait until the index is built |
| Store outage | Handled, tested | An error matching no administration reason |

## Risks / Trade-offs

- **[Consumers implementing `UserStore`]** → they must honour the two fields, recorded under *Changed*.
- **[Widening the return types of `WithPageSize` and `WithIDGenerator`]** → source compatible for direct calls. Code that stores them in a `[]UsersOption` still compiles, because the new interface satisfies `UsersOption`.
- **[No force delete]** → deliberate (D3).

## Migration Plan

1. Release in the next minor. Apply the new identity migration (`migrate.Identity()` now holds two files), in a maintenance window for large `scrty_users` tables.
2. Rollback: the migration's `Down`, together with the library downgrade.

## References

### Researched (accessed 2026-12-02)

- **D3: the lock modes used.** [PostgreSQL 18 documentation, Explicit Locking: row-level lock modes](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS): `FOR KEY SHARE` conflicts with `FOR UPDATE` and not with `FOR NO KEY UPDATE`. Read Committed statements see rows committed before each statement began.
- **D7: why the index cannot be built concurrently.** [PostgreSQL 18 documentation, CREATE INDEX](https://www.postgresql.org/docs/18/sql-createindex.html): `CONCURRENTLY` cannot run inside a transaction block.

### Primary documentation

- **D1, D2, D5, D6, D9.** Reasoned from scrty's own settled specs and the established design:
  - `security-administration`: versions, empty changes, events, audit, paging;
  - `default-identity-store`: opaque identifiers, no cross-table constraints, migrations after the baseline;
  - the identity conformance suite's dangling-reference rule.

  The established design had no group or organization administration.

## Implementation decisions (2026-12-02)

Made while implementing group 2, within the decisions above:

- **`Update*` returns `(updated, previous)`, both read under the row lock.** With only the updated record, the service cannot tell which fields a write changed without its own earlier read, which D2 rules out. The event names a field only when the change names it and its value differs between `previous` and `updated`, so re-sent values give an event with no fields.
- **Names refuse every control character**, not only NUL, through the existing `nonBlank` check, as users' display names already do.
- **An identifier the store cannot represent is `ErrInvalidInput` on reads too** (D5), unlike `UserStore.GetUser`, which answers `ErrNotFound`. Each list's cursor carries its own kind byte (`'g'`, `'o'`; users keep theirs), so a cursor from another list is refused.
- **`WithPageSize` and `WithIDGenerator` return `ListOption`**, accepted by `NewUsers`, `NewGroups` and `NewOrganizations` (D1).

