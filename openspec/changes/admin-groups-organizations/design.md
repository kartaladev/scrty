# Design

## Context

See proposal.md for the motivation. The current state:

- **Schema** (`store/migrate/identity/20261201000000_identity.sql`):
  - `scrty_groups(id uuid PK, name text NOT NULL, internal boolean NOT NULL DEFAULT false, created_at, updated_at)`.
  - `scrty_organizations(id uuid PK, name text NOT NULL, group_id uuid NULL, created_at, updated_at)`.
  - `scrty_users.organization_id uuid NULL`.
  - No foreign keys (the identity set has no cross-table constraints), no version, no soft delete, no index on either reference column.
- **Reads.**
  - `pgschema.OrganizationByID` and `GroupByID` (`internal/pgschema/identity.go:66-70`) are run by all three stores when a user is loaded.
  - A missing row is not an error: the organization or group loads as none.
- **Writes.**
  - None in production code.
  - User writes check an organization reference (`checkOrganization`, `store/sqlstore/admin_users.go:88-100`). They lock the organization row with `FOR KEY SHARE` (`pgschema.ShareOrganization`, `internal/pgschema/admin.go:219`) and refuse a missing one with `ErrInvalidInput`.
- **The pattern to follow** is `admin.Users` and `admin.Roles`:
  - `New…(store, opts...)` refuses a nil store with `ErrConfig`, and shares `admin.Option` (clock, events, audit, logger);
  - `ActorFrom(ctx)` comes first on every write;
  - validation uses `admin/validate.go`, with `MaxTextBytes` = 256;
  - versioned store writes refuse a stale version with `ErrStaleUpdate`;
  - an event after the commit, and an audit record to the optional sink;
  - cursor paging (`admin/cursor.go`).
- **Stores.**
  - All three stores share SQL text in `internal/pgschema`.
  - Every write runs in a READ COMMITTED transaction, or under a savepoint in a caller's transaction.
  - The lock order is documented in `internal/pgschema/admin_roles.go:9-22` (D11): role rows, then user rows in id order, then advisory locks.
- **Conformance.**
  - `test/admin/conformance.go`: `RunConformanceSuite` plus per-part suites (`RunUserSuite`, `RunImportSuite`, `RunRoleSuite`).
  - Race helpers: `together`, `raceRounds` = 8.
  - The fixtures are `test/internal/adminfix`.

## Goals / Non-Goals

**Goals:**

- Every write to `scrty_groups` and `scrty_organizations` goes through a service with the same guarantees as user and role writes.
- No reference can be left naming a deleted group or organization, even under concurrency.
- The services add no new option.

**Non-Goals:**

- **Foreign keys.** The identity set deliberately has none (`default-identity-store`), and adding them would change its documented shape.
- **Soft deletion of groups or organizations.** No reader needs a deleted one.
- **Name uniqueness.** No uniqueness constraint exists, and names are display data the consumer owns (library-design rule 5). A consumer who wants unique names enforces that themselves.
- **Moving every user of one organization to another.** That is a consumer loop over `Users.Update`.
- **Session revocation on group or organization changes** (D7).

## Decisions

### D1. Two services, two ports, the shared option set

**Choice.**
- `admin.NewGroups(store GroupStore, opts ...Option) (*Groups, error)` and `admin.NewOrganizations(store OrganizationStore, opts ...Option) (*Organizations, error)`.
- Methods on both: `Create`, `Get`, `List`, `Update(ctx, id, version, change)` and `Delete(ctx, id, version)`.
- Records: `Group{ID, Name, Internal, Version, CreatedAt, UpdatedAt}` and `Organization{ID, Name, Group, Version, CreatedAt, UpdatedAt}`, where `Group` is the group's ID or empty.
- Changes: `GroupChange{Name *string; Internal *bool}` and `OrganizationChange{Name *string; Group *string}`, where a pointer to empty clears the group.

**Defaults and overrides.** IDs come from the package's default UUIDv7 generator, the one `admin.Users` uses. A caller who needs a known ID (migration, UUIDv5 of a legacy ID) sets `ID` on create, so no generator option is needed.

```
   scrty_groups              scrty_organizations             scrty_users
  +---------------+         +--------------------+          +-------------------+
  | id            |<-- - - -| group_id (nullable)|<- - - - -| organization_id   |
  | name          |         | id, name           |          | (nullable)        |
  | internal      |         | version  (new)     |          | deleted_at        |
  | version (new) |         +--------------------+          +-------------------+
  +---------------+
        ^                          ^
        |                          |
   admin.Groups              admin.Organizations          admin.Users (existing)
   GroupStore port           OrganizationStore port       UserStore port

   - - -> reference by id, no FK; checked and locked by the stores (D3, D4)
```

**Alternatives considered:**
- **One `Directory` service for both.** Rejected: two record types with different rules, and `Users`/`Roles` set the precedent of one service per record.
- **Writes through `Importer` only.** Rejected: no versions or events for day-to-day administration.

### D2. A migration after the baseline adds versions and the reference indexes

**Choice.** New file `store/migrate/identity/<timestamp>_group_organization_versions.sql`:
- `ALTER TABLE scrty_groups ADD COLUMN version bigint NOT NULL DEFAULT 1`, and the same for `scrty_organizations`;
- `CREATE INDEX scrty_organizations_group_id_idx ON scrty_organizations (group_id)`;
- `CREATE INDEX scrty_users_live_organization_id_idx ON scrty_users (organization_id) WHERE deleted_at IS NULL`;
- `Down` drops the indexes, then the columns.

The baseline is never edited ("Released migrations are never edited").

**Why indexes.** The delete-time reference checks read "is any live user / any organization naming this ID". Without an index those are table scans under a row lock.

**Spec consequence.** The identity-set requirement's scenario "One migration recorded" becomes "baseline and later migrations recorded". This is the first change to add an identity migration after the v0.7.0 baseline, and the delta is written here.

### D3. A delete is refused while referenced, serialised by row locks

**Choice.**

| Delete | Locks | Refused when |
|---|---|---|
| organization | its row `FOR UPDATE` (version check) | a live user names it (`organization_id = $1 AND deleted_at IS NULL`) |
| group | its row `FOR UPDATE` (version check) | any organization names it |

A refused delete fails with `ErrStillAssigned` and changes nothing. There is no `force`: the consumer moves the references first.

**Why this serialises.** Referencing writes take `FOR KEY SHARE` on the referenced row:
- user writes already do, through `ShareOrganization`;
- organization create and update gain `ShareGroup`.

`FOR KEY SHARE` conflicts with `FOR UPDATE`, so the two orders below are the only interleavings:

```
  T1: Users.Update(ada, org=acme)          T2: Organizations.Delete(acme)
  ---------------------------------        ------------------------------
  lock user ada FOR UPDATE
  lock acme FOR KEY SHARE  (granted)
                                           lock acme FOR UPDATE  ... waits on T1
  set organization_id = acme
  COMMIT
                                           (granted) count live users of acme = 1
                                           -> ErrStillAssigned, ROLLBACK

  or, if T2 locks first:
                                           lock acme FOR UPDATE (granted)
  lock acme FOR KEY SHARE ... waits        count = 0, DELETE acme, COMMIT
  (granted) row gone -> checkOrganization
  -> ErrInvalidInput, ROLLBACK
```

Under READ COMMITTED, the count statement runs after the lock is granted, so it sees T1's committed row.

**Isolation.** Stores refuse to run these deletes inside a caller transaction stricter than READ COMMITTED, with the existing `ErrIsolationTooStrong` guard (`requireReadCommitted`, `store/sqlstore/tx.go:171`). A REPEATABLE READ snapshot taken before the lock could miss the referencing row.

**Lock order.** Group, then organization, then user rows. A delete never takes a user or organization lock, so it adds no cycle. The order is added to the `pgschema` lock-order comment as part of D11.

**Alternatives considered:**
- **`force` clearing references, as `Roles.Delete` does.** Rejected: clearing a user's organization silently changes what that user may see, and the consumer should decide it per user.
- **Foreign keys with `ON DELETE RESTRICT`.** Rejected: the identity set has no cross-table constraints by design, and an FK error is a storage error that matches no administration reason.

### D4. An organization's group must exist when written

**Choice.** `Create` and `Update` with a non-empty group lock the group `FOR KEY SHARE` and refuse a missing one with `ErrInvalidInput`. This mirrors how a user's organization is checked. An empty group means none. A non-canonical ID is `ErrInvalidInput` before any store call.

### D5. Validation, events and audit follow the user service

**Choice:**
- **Names** use the existing helpers: non-blank, at most `MaxTextBytes`, and no NUL.
- **IDs** must be canonical for the store; the default store's are UUIDs.
- **Events** are new constants in `event`, emitted after the commit with the actor, the target ID and the changed field names, never values: `GroupCreated`, `GroupUpdated`, `GroupDeleted`, `OrganizationCreated`, `OrganizationUpdated` and `OrganizationDeleted`.
- **Audit** receives before and after records.
- **A no-op update** writes nothing and emits nothing.

### D6. Listing and user filters

**Choice.**
- `GroupFilter{Search, PageSize, Cursor}` and `OrganizationFilter{Search, Group, PageSize, Cursor}`, with the same page-size bounds and cursor encoding as users. Order is by name, then ID.
- `UserFilter` gains `Organization string` and `Group string`, which `List` and `Count` honour. An unknown ID matches nothing; a malformed ID is `ErrInvalidInput`.

**Why cursor only for groups and organizations.** Offsets exist for users because user lists are large page pickers. Group and organization lists are short, and a second paging mode would be sugar.

### D7. No session or principal side effects

**Choice.** A change is visible from the next identity load. The principal is reloaded per request by every built-in credential mode. No session is revoked: an organization's name or group changing is not a sign-out event. A consumer whose authorization depends on `Group.Internal` and wants an immediate effect ends the affected sessions themselves.

### D8. Ports, conformance and the consumer's own stores

**Choice.**
- `GroupStore` and `OrganizationStore` are separate interfaces, each with a `//go:generate mockgen ... -typed` line.
- The three identity stores implement both.
- `test/admin` gains `RunGroupSuite` and `RunOrganizationSuite`, which run inside `RunConformanceSuite`. The `Fixture` gains `Groups()` and `Organizations()`.

**Cases:**
- create with and without an ID;
- duplicate ID;
- stale update and stale delete;
- no-op update;
- unknown group;
- delete refused while referenced, and allowed when only deleted users remain;
- the two race cases;
- listing order, search and filter;
- the user filters.

A consumer who implements the administration ports and does not implement the new ports runs the per-part suites (`RunUserSuite`, …) as before.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Delete races an assignment of the same record | Handled, tested (race suite) | Exactly one succeeds; the other gets `ErrStillAssigned` or `ErrInvalidInput` |
| Delete of a referenced record | Handled, tested | `ErrStillAssigned`; nothing changed |
| Organization names a missing group | Handled, tested | `ErrInvalidInput` |
| Stale version on update or delete | Handled, tested | `ErrStaleUpdate` |
| Duplicate given ID | Handled, tested | `AlreadyExistsError{Field: FieldID}` |
| Malformed ID (create, filter, reference) | Handled, tested | `ErrInvalidInput`, no store call for service-side checks |
| No actor | Handled, tested | `ErrNoActor`; nothing written |
| Delete run in a caller's REPEATABLE READ transaction | Handled, tested | `ErrIsolationTooStrong` |
| Store outage | Handled, tested | An error matching no administration reason |
| Audit sink fails | Handled (existing rule) | Change kept; failure logged |
| Rows written directly by SQL, bypassing the services (dangling references) | Accepted, documented | They load as no organization or no group, as today |
| Migration on a populated database | Handled, tested | Rows get version 1; users still load |

## Risks / Trade-offs

- **[Consumers running the whole conformance suite against their own admin stores]** → they must implement the new ports or switch to the per-part suites. This is documented in the changelog.
- **[An index on `scrty_users.organization_id` adds write cost]** → it is partial (live users only) and narrow, and the reference check needs it.
- **[No force delete]** → large reorganisations take a loop of user updates. This is deliberate (D3).

## Migration Plan

1. Release in the next minor. Consumers on the identity set apply the new migration with their usual tool (`migrate.Identity()` now holds two files).
2. Rollback: run the migration's `Down`. The services then fail on the missing version column, so roll back the library at the same time.

## References

### Researched (accessed 2026-12-02)

- **D3: why the count runs after the lock.** [PostgreSQL 18 documentation, Explicit Locking, row-level lock modes](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS): `FOR KEY SHARE` conflicts with `FOR UPDATE`. Read Committed statements see rows committed before each statement began.

### Primary documentation

- **D1, D5, D6.** Reasoned from scrty's own settled specs and the established design: `security-administration` (versions, actors, events, audit, paging) and `default-identity-store` (no cross-table constraints, organization loading, migrations after the baseline). The established design had no group or organization administration to depart from.
