# Admin Groups and Organizations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** add `admin.Groups` and `admin.Organizations`, with versioned, audited writes whose administrative deletes cannot leave a dangling administrative reference. Add organization and group filters to the user list and count.

**Architecture:**
- **Services.** Two in `admin`, following `Users`, over two new ports. The existing `WithPageSize` and `WithIDGenerator` are accepted.
- **Storage.**
  - Shared SQL lives in `internal/pgschema`, wrapped by each store.
  - A delete locks the referenced row `FOR UPDATE`; an administrative referencing write takes `FOR KEY SHARE` on it; renames take `FOR NO KEY UPDATE`.
- **Schema.** A migration after the baseline.

**Tech Stack:** Go 1.27, PostgreSQL 15 and 18 through the testcontainers helpers, the sqlstore, pgxstore and gormstore stores, typed mockgen mocks, the `table-test` form.

**Spec:**
- `openspec/changes/admin-groups-organizations/specs/security-administration/spec.md`
- `openspec/changes/admin-groups-organizations/specs/default-identity-store/spec.md`
- `openspec/changes/admin-groups-organizations/design.md`: D1–D9 and the Failure modes table.

## Global Constraints

- **Migrations.**
  - Released migrations are never edited. The new file follows `20261201000000_identity.sql`.
  - Index names: `scrty_organizations_group_id` and `scrty_users_organization_live`.
  - `Down` uses `SET LOCAL lock_timeout = '5s'` and `IF EXISTS`.
- **Identifiers** are opaque to the services (length ≤ 256, no NUL). The store refuses an identifier it cannot represent with `ErrInvalidInput`.
- **Changes.** An empty change is `ErrInvalidInput`. Re-sent values raise the version, and the event names no field.
- **Errors** use only existing reasons. A store outage matches none.
- **Events:** `scrty_group_created|updated|deleted` and `scrty_organization_created|updated|deleted`. They are emitted after the commit, with field names only.
- **The reference check is a separate statement after the lock**, never `DELETE … WHERE NOT EXISTS`.
- **Identity-port writes are unchanged.**
- **Test-first:** the red step fails on an assertion. Never copy or cite `.claude/.legacy`.
- **Git is the main session's job.** Dispatches do not commit.

## Review Focus

1. **An update that re-sends an organization's current group.** Expected: written, version raised, and an event with no fields. Covered by a row in 2.3.
2. **Deleting an organization with one live and one deleted user.** Expected: refused. Covered by a case in 4.2.
3. **Organization and group filters that do not meet.** Expected: an empty list. Covered by a case in 4.1.
4. **A cursor of another list.** Expected: `ErrInvalidInput`. Covered by rows in 2.2 and 4.2.
5. **The migration applied twice, and rolled back twice.** Expected: both are no-ops. Covered by 1.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1, 1.2 | the new migration, `store/migrate/*`, `test/sqlstore/identity_migration_test.go`, `test/schema_inventory_test.go`, the "one baseline" godocs in the three stores' `identity.go` | Sonnet | schema with the tests given |
| B (parallel with A) | 2.1–2.6 | `admin/{groups,organizations,records,ports,options,users_options,validate,errors,users,cursor}.go` and their tests and mocks, `event/*`, `httpsec/events_emitted_test.go` | Sonnet | a known pattern decided by the plan |
| C (after A and B) | 3.1, 3.2 | `internal/pgschema/*` (statements, list and count fragments, `admin_test.go`, lock-order comment), `store/sqlstore/{admin_groups.go, admin_users.go, tx.go, doc.go}`, `store/errors.go`, `test/sqlstore/admin_groups_store_test.go` | Opus | lock ordering and the race guarantee |
| D1 / D2 (after C, in parallel) | 3.3 / 3.4 | each store's `admin_groups.go`, `admin_users.go`, `tx.go`/`doc.go` godoc, and its `test/<store>/admin_groups_store_test.go` | Sonnet | mirror sqlstore over the same SQL |
| E (after D) | 4.1, 4.2, 4.3 | `test/admin/*` (the user-suite case, `conformance_groups.go`, `fixture.go`, `conformance_test.go` stub, `toystore_test.go`), `test/internal/adminfix/*` | Opus | concurrency proof cases |
| F (after E) | 5.1, 5.2 | godoc in `admin`, `example_*_test.go`, `CHANGELOG.md`, `README.md` | Sonnet | documentation |

**Parameter renumbering.** C changes the shared list and count SQL, so pgx and gorm compile but fail at runtime until D lands. The main session runs D right after C and verifies only after D.

**Reviewers:** Opus for C and E, Sonnet for the others.

---

### Task 1.1–1.2: Migration

- [ ] **Step 1:** Write the assertions in tasks.md 1.1. Run them. Expected: FAIL, because the columns are missing.
- [ ] **Step 2:** Write the migration per Global Constraints and D7.
- [ ] **Step 3:** Run them again. Expected: PASS. Update the version test, the inventory and the godocs (1.2). Run `go test ./store/migrate/...` and `(cd test && go test -run 'Inventory|Migration' . ./sqlstore/...)`. Expected: PASS.

### Task 2.1: Types, ports, construction

**Interfaces:**
- Produces:
  - `type Group struct{ ID, Name string; Internal bool; Version int64; CreatedAt, UpdatedAt time.Time }`
  - `type Organization struct{ ID, Name, Group string; Version int64; CreatedAt, UpdatedAt time.Time }`
  - `GroupChange`, `OrganizationChange`
  - `GroupFilter{Search string; PageSize int; Cursor string}`, `OrganizationFilter{Search, Group string; PageSize int; Cursor string}`, `GroupPage`, `OrganizationPage`
  - `type GroupStore interface{ CreateGroup(ctx, Group) (Group, error); GetGroup(ctx, id string) (Group, error); ListGroups(ctx, GroupQuery) ([]Group, error); UpdateGroup(ctx, id string, version int64, c GroupChange) (updated, previous Group, err error); DeleteGroup(ctx, id string, version int64) error }`; `OrganizationStore` has the same shape. `Update*` returns the record before and after the write, both read under the row lock (design, Implementation decisions).
  - `OrganizationStore`, the same shape
  - `type ListOption interface{ UsersOption; GroupsOption; OrganizationsOption }`, the return type of `WithPageSize` and `WithIDGenerator`
  - `NewGroups(store GroupStore, opts ...GroupsOption) (*Groups, error)` and `NewOrganizations(store OrganizationStore, opts ...OrganizationsOption) (*Organizations, error)`

- [ ] **Step 1:** Write the construction tests and `TestUsersOptionsStillCompile`.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement, then `go generate ./admin/`.
- [ ] **Step 4:** Run them. Expected: PASS.

### Tasks 2.2–2.6: Methods, events, user filters

- [ ] **Step 1:** Write `TestGroups`, `TestOrganizations` and `TestUsers_ListFiltersByOrganizationAndGroup` with the rows from tasks.md.
- [ ] **Step 2:** Run them. Expected: FAIL.
- [ ] **Step 3:** Implement. Each write runs `ActorFrom`, then validation (empty change gives `ErrInvalidInput`), then the store, then the report, then the audit. Cursors carry a kind byte (`g` or `o`) in `admin/cursor.go`. Add the events and `reportedElsewhere`.
- [ ] **Step 4:** Run `go test -race -count=1 ./admin/... ./event/...` and `go test -run EventsEmitted ./httpsec/`. Expected: PASS.

### Tasks 3.1–3.2: SQL and sqlstore

- [ ] **Step 1:** Write `test/sqlstore/admin_groups_store_test.go` with the four red rows.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Add the statements, then implement, following the D3 lock table:
  - **delete:** `requireReadCommitted`, lock `FOR UPDATE` and check the version (missing gives `ErrNotFound`, mismatch gives `ErrStaleUpdate`), run the separate reference query (a hit gives `ErrStillAssigned`), then `DELETE`;
  - **organization write naming a group:** `ShareGroup` (missing gives `ErrInvalidInput`);
  - **duplicate key on create:** `AlreadyExistsError{Field: FieldID}`;
  - **unrepresentable identifier:** `ErrInvalidInput`;
  - the user filters, through the extended list and count statements.
- [ ] **Step 4:** Run the sqlstore runs. Expected: PASS.

### Tasks 3.3–3.4: pgx and gorm

- [ ] **Step 1 (per store):** Copy the sqlstore store test rows. Run them. Expected: FAIL.
- [ ] **Step 2:** Mirror the implementation.
- [ ] **Step 3:** Run them. Expected: PASS.

### Tasks 4.1–4.3: Conformance

- [ ] **Step 1:** Write the user-filter cases, the `GroupFixture` suites and the race cases from tasks.md.
- [ ] **Step 2:** Red runs against the `admin_stub` toy store variants:
  - one that ignores the filters;
  - one that ignores references;
  - one with no lock, paused between check and write by a channel hook.

  Each must FAIL deterministically.
- [ ] **Step 3:** Run the three harnesses and the stub run. Expected: PASS.

### Tasks 5.1–5.2: Docs

- [ ] **Step 1:** Write `ExampleNewOrganizations`. Run it. Expected: PASS.
- [ ] **Step 2:** Write the godoc and the changelog entries per tasks.md.

### Task 6: Gate

- [ ] The main session runs every scoped command, then `make check` and `make spec-check`. Expected: exit 0. Then the whole-branch review (Opus) against both delta specs.
