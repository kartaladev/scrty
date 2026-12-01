# Admin Groups and Organizations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** add `admin.Groups` and `admin.Organizations`, with versioned, audited, reference-safe writes over `scrty_groups` and `scrty_organizations`. Add organization and group filters to the user list.

**Architecture:**
- **Service layer.** Two services in `admin` follow the `Users`/`Roles` shape over two new ports.
- **Storage.**
  - The SQL lives in `internal/pgschema`, and the three stores wrap it.
  - Reference safety comes from row locks: a delete locks its row `FOR UPDATE`; a referencing write locks the referenced row `FOR KEY SHARE`.
- **Schema.** A migration after the baseline adds versions and indexes.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 through the existing testcontainers helpers, `database/sql`/pgx/gorm stores, typed mockgen mocks, the `table-test` form.

**Spec:**
- `openspec/changes/admin-groups-organizations/specs/security-administration/spec.md`
- `openspec/changes/admin-groups-organizations/specs/default-identity-store/spec.md`
- `openspec/changes/admin-groups-organizations/design.md`: D1–D8 and the Failure modes table.

## Global Constraints

- **Released migrations are never edited.** The new file goes after `20261201000000_identity.sql`, with a later timestamp.
- **No foreign keys and no name uniqueness.** There is no `force` on delete.
- **IDs** are canonical UUIDs in the default stores. A caller may give one on create; otherwise the package's v7 generator is used.
- **Names** are non-blank, at most `MaxTextBytes` (256), and contain no NUL.
- **Errors** are only existing reasons: `ErrNotFound`, `AlreadyExistsError{Field: FieldID}`, `ErrStillAssigned`, `ErrStaleUpdate`, `ErrInvalidInput` and `ErrNoActor`. A store outage matches none.
- **Events** are emitted after the commit and carry field names, never values.
- **Deletes refuse a caller isolation stricter than READ COMMITTED** with `ErrIsolationTooStrong`.
- **Lock order:** group, then organization, then role, then user rows (updates the D11 comment in `internal/pgschema/admin_roles.go`).
- **Test-first:** the red step fails on an assertion.
- **Commits** end with the Co-Authored-By line, and no session link.

## Review Focus

1. **An update that sets an organization's group to the group it already has.** Expected: a no-op, with no write and no event. Covered by a row in Task 2.3.
2. **Deleting an organization while a user is soft-deleted *and* another is live.** Expected: refused. Covered by a conformance row in Task 4.1.
3. **A user filter naming both an organization and a group the organization is not in.** Expected: an empty list, and no error. Covered by a conformance row in Task 4.1.
4. **A cursor from a group list passed to the organization list.** Expected: `ErrInvalidInput`. Covered by a service row in Task 2.3.
5. **The migration applied twice through goose.** Expected: the second run is a no-op. Covered by an assertion in Task 1.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 1.2 | `store/migrate/identity/<ts>_group_organization_versions.sql`, `store/migrate/*_test.go`, `test/sqlstore/identity_migration_test.go` | Sonnet | a schema change with tests given |
| B (parallel with A) | 2.1–2.5, 5.1 (service godoc) | `admin/groups.go`, `admin/organizations.go`, `admin/records.go`, `admin/ports.go`, `admin/validate.go`, `admin/*_mock_test.go`, `admin/groups_test.go`, `admin/organizations_test.go`, `admin/users.go` (filter pass-through), `event/event.go` | Sonnet | a known pattern, decided by the plan |
| C (after A and B) | 3.1, 3.2 | `internal/pgschema/admin_groups.go` (new), `internal/pgschema/admin_roles.go` (comment), `store/sqlstore/admin_groups.go` (new), `store/sqlstore/admin_users.go` (filters) | Opus | lock ordering and the race guarantee |
| D (after C, D1 and D2 in parallel) | 3.3 / 3.4, plus 3.5 per store | D1: `store/pgxstore/admin_groups.go`, `admin_users.go`. D2: `store/gormstore/admin_groups.go`, `admin_users.go` | Sonnet | mirror sqlstore over the same SQL |
| E (after D) | 4.1, 4.2, 5.2 | `test/admin/conformance_groups.go` (new), `test/admin/conformance.go`, `test/admin/fixture.go`, `test/internal/adminfix/*`, `test/admin/toystore_test.go`, `CHANGELOG.md`, `README.md` | Opus | concurrency proof cases |

Reviewers: Opus for C and E, Sonnet for the others. The main session runs the scoped verification after each dispatch.

---

### Task 1.1: Migration

**Files:**
- Create: `store/migrate/identity/<YYYYMMDDHHMMSS>_group_organization_versions.sql`
- Test: the existing identity-set test in `store/migrate`, plus `test/sqlstore/identity_migration_test.go`

- [ ] **Step 1: Write the tests.** After `Up` on an empty database, assert:
  - `information_schema.columns` holds `version bigint NOT NULL DEFAULT 1` on both tables;
  - `pg_indexes` holds `scrty_organizations_group_id_idx`;
  - `pg_indexes` holds `scrty_users_live_organization_id_idx`, with predicate `deleted_at IS NULL`.

  Add `TestIdentityMigration_GroupOrganizationVersionsOnPopulatedDatabase`:
  - apply the baseline;
  - insert a group, an organization and a user;
  - apply the new migration: the rows have version 1 and the user loads with its organization;
  - a second `Up` is a no-op (Review Focus 5);
  - `Down` leaves the rows readable through `pgschema.OrganizationByID`.
- [ ] **Step 2: Run them.** Expected: FAIL (the columns are missing).
- [ ] **Step 3: Write the migration.** Write `-- +goose Up` and `-- +goose Down` sections, `Down` dropping the indexes, then the columns.
- [ ] **Step 4: Run them.** Expected: PASS.

### Task 1.2: The identity-set version count

- [ ] **Step 1: Update the test** that asserted exactly one recorded version, so it expects `[20261201000000, <ts>]`. Run `go test ./store/migrate/...`. Expected: PASS.
- [ ] **Step 2: Commit:** `feat(migrate): version groups and organizations`.

### Task 2.1: Records, ports, construction

**Files:** `admin/records.go`, `admin/ports.go`, `admin/groups.go`, `admin/organizations.go`

**Interfaces:**
- Produces, the records and filters:
  - `type Group struct{ ID, Name string; Internal bool; Version int64; CreatedAt, UpdatedAt time.Time }`
  - `type Organization struct{ ID, Name, Group string; Version int64; CreatedAt, UpdatedAt time.Time }`
  - `type GroupChange struct{ Name *string; Internal *bool }`
  - `type OrganizationChange struct{ Name *string; Group *string }`
  - `type GroupFilter struct{ Search string; PageSize int; Cursor string }`, with a `GroupPage{Groups []Group; Next string}`
  - `type OrganizationFilter struct{ Search, Group string; PageSize int; Cursor string }`, with an `OrganizationPage`
- Produces, the ports. Store writes run with the version check inside:
  - `type GroupStore interface{ CreateGroup(ctx, Group) (Group, error); GetGroup(ctx, id string) (Group, error); ListGroups(ctx, GroupQuery) (GroupPage, error); UpdateGroup(ctx, id string, version int64, GroupChange) (Group, error); DeleteGroup(ctx, id string, version int64) error }`
  - `OrganizationStore`, the same shape.
- Produces the constructors: `func NewGroups(store GroupStore, opts ...Option) (*Groups, error)` and `func NewOrganizations(store OrganizationStore, opts ...Option) (*Organizations, error)`.

- [ ] **Step 1: Write `TestNewGroups_Construction` and `TestNewOrganizations_Construction`.** A nil store or typed nil gives `ErrConfig`; a nil option is skipped.
- [ ] **Step 2: Run them.** Expected: FAIL.
- [ ] **Step 3: Add the `//go:generate mockgen ... -typed` lines** and run `go generate ./admin/`.
- [ ] **Step 4: Implement the constructors.** Run the tests. Expected: PASS.

### Task 2.2: `Groups` methods

**Interfaces:**
- Produces:
  - `func (g *Groups) Create(ctx, Group) (Group, error)`
  - `func (g *Groups) Get(ctx, id string) (Group, error)`
  - `func (g *Groups) List(ctx, GroupFilter) (GroupPage, error)`
  - `func (g *Groups) Update(ctx, id string, version int64, GroupChange) (Group, error)`
  - `func (g *Groups) Delete(ctx, id string, version int64) error`

- [ ] **Step 1: Write `TestGroups`** (table), covering every Task 2.2 row in `tasks.md`.
  - The no-op update compares the change against `Get` and makes no store write call.
  - The event assertions check `event.GroupCreated`, `GroupUpdated` and `GroupDeleted`, with `Fields == []string{"name"}` and so on, and no name value.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement**, with `ActorFrom` first, then validation, store, report and audit.
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.3: `Organizations` methods

- [ ] **Step 1: Write `TestOrganizations`** with the 2.2 rows, plus these:
  - a malformed group ID is `ErrInvalidInput` with no store call;
  - setting the group to the current group is a no-op (Review Focus 1);
  - a store `ErrInvalidInput` (unknown group) passes through;
  - a store `ErrStillAssigned` passes through;
  - a group-list cursor given to the organization list is `ErrInvalidInput` (Review Focus 4). Cursors carry a kind byte.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run it.** Expected: PASS.

### Task 2.4: Event constants

- [ ] **Step 1: Add the six constants** to `event/event.go` and to the package godoc list. Run `go test ./event/... ./admin/...`. Expected: PASS.

### Task 2.5: User filters

**Interfaces:**
- Produces: `UserFilter.Organization string` and `UserFilter.Group string`, passed to `UserQuery` with the same names.

- [ ] **Step 1: Write `TestUsers_ListFiltersByOrganizationAndGroup`.**
  - A malformed ID is `ErrInvalidInput`, with no store call.
  - Valid IDs reach the store mock's `ListUsers` and `CountUsers` query.
- [ ] **Step 2: Run it.** Expected: FAIL.
- [ ] **Step 3: Implement it.**
- [ ] **Step 4: Run it.** Expected: PASS.
- [ ] **Step 5: Verify and commit.** Run `go test -race -count=1 ./admin/... ./event/...`, `go vet` and `gofmt -l`. Commit with `feat(admin): group and organization services`.

### Task 3.1: SQL

**Files:** `internal/pgschema/admin_groups.go`, plus the comment in `internal/pgschema/admin_roles.go`

**Interfaces:**
- Produces the statement constants:
  - `InsertGroup`, `SelectGroup`, `LockGroup` (`FOR UPDATE`), `ShareGroup` (`FOR KEY SHARE`), `UpdateGroup`, `DeleteGroup`;
  - `OrganizationsNamingGroup` (`SELECT 1 … WHERE group_id=$1 LIMIT 1`);
  - `ListGroups` (ILIKE with an escaped pattern, ordered by `name, id`, with cursor);
  - the organization twins, plus `LiveUsersNamingOrganization` (`… WHERE organization_id=$1 AND deleted_at IS NULL LIMIT 1`);
  - `UserFilterOrganization` and `UserFilterGroup` fragments for the list and count queries.

- [ ] **Step 1: Write the statements** and update the lock-order comment to: group, then organization, then role, then user, then advisory locks. They are verified through Task 3.2's tests.

### Task 3.2: sqlstore

**Files:** `store/sqlstore/admin_groups.go`, `store/sqlstore/admin_users.go`

**Algorithm (decided here):**
- **Delete:** `requireReadCommitted`, then lock the row `FOR UPDATE` with a version compare (a missing row is `ErrNotFound`, a mismatch is `ErrStaleUpdate`), then run the reference query (a hit is `ErrStillAssigned`), then `DELETE`.
- **Organization create and update** with a non-empty group: `ShareGroup` (a missing row is `ErrInvalidInput`), then write.
- **A duplicate primary key on create** maps to `AlreadyExistsError{Field: FieldID}`.

- [ ] **Step 1: Run the store tests** once Task 4.1's suite exists. Before that, write focused store tests in `test/sqlstore/admin_groups_store_test.go` for the delete-refused and unknown-group paths. Expected: FAIL.
- [ ] **Step 2: Implement it.**
- [ ] **Step 3: Run** `(cd test && go test -race -count=1 -run 'Group|Organization' ./sqlstore/...)`. Expected: PASS.
- [ ] **Step 4: Commit:** `feat(sqlstore): group and organization stores`.

### Tasks 3.3–3.5: pgxstore and gormstore

- [ ] **Step 1 (per store): Mirror sqlstore** over the same `pgschema` statements and each store's transaction helper, including the isolation guard and the user-filter fragments.
- [ ] **Step 2: Run** that store's harness. Expected: PASS.
- [ ] **Step 3: Commit each store separately.**

### Task 4.1: Conformance suites

**Files:** `test/admin/conformance_groups.go`, `test/admin/conformance.go`, `test/admin/fixture.go`, `test/internal/adminfix/*`

**Interfaces:**
- Produces: `func RunGroupSuite(t *testing.T, f Factory)` and `func RunOrganizationSuite(t *testing.T, f Factory)`, called from `RunConformanceSuite`. `Fixture` gains `Groups() *admin.Groups` and `Organizations() *admin.Organizations`.

- [ ] **Step 1: Write every row** of `tasks.md` 4.1, plus Review Focus 2 and 3, as table cases.
- [ ] **Step 2: Red.** Run against the `admin_stub` toy store with deletes that ignore references: `go test -tags admin_stub -run 'Organization' ./test/admin/...`. Expected: FAIL on the referenced-delete case.
- [ ] **Step 3: Run the three backend harnesses.** Expected: PASS.

### Task 4.2: Race cases

- [ ] **Step 1: Write the race cases** with `together(t, 2, fn)` over `raceRounds`, each round on a fresh organization or group:
  - organization delete vs. `Users.Update(org)`;
  - group delete vs. `Organizations.Create(group)`.

  Each round asserts exactly one nil error, that the other error matches `ErrStillAssigned` or `ErrInvalidInput`, and a final read showing no dangling reference.
- [ ] **Step 2: Red.** Run against the toy store with no locking. Expected: FAIL within the rounds.
- [ ] **Step 3: Run** `(cd test && go test -race -count=1 -run Race ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`. Expected: PASS.

### Tasks 5.1–5.2: Docs

- [ ] **Step 1: Write the godoc and `ExampleNewOrganizations`.** Run `go test -run Example ./admin/`. Expected: PASS.
- [ ] **Step 2: Update `CHANGELOG.md`** (*Added* and *Changed*) and the README. Commit.

### Task 6: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0.
- [ ] Whole-branch review (Opus) against both delta specs.
