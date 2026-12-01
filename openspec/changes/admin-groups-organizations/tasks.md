# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Store doubles come from `use-mockgen`. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./admin/... ./event/... ./store/migrate/... ./store/sqlstore/... ./internal/pgschema/...`
- nested: `(cd store/pgxstore && go test -race -count=1 ./...)` and `(cd store/gormstore && go test -race -count=1 ./...)`
- test module, needs Docker: `(cd test && go test -race -count=1 ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./identity/... .)`
- `go vet` and `gofmt -l` over `admin`, `event`, `internal/pgschema` and the three stores

## 1. Schema

- [ ] 1.1 Add the identity migration from D2: the version columns and the two indexes, with `Down`.
  - Red: extend the migration test in `store/migrate` so that, after `Up`, both version columns and both indexes exist; it fails before the file exists.
  - Verified by: the migration test.
  - Also verified by a populated-database test, `TestIdentityMigration_GroupOrganizationVersionsOnPopulatedDatabase`, in `test/sqlstore`: rows inserted at the baseline load with version 1 after `Up`, and `Down` leaves them readable.
- [ ] 1.2 Update the identity-set test that asserted "exactly one applied migration" so it expects the baseline followed by the new file. Verified by `go test ./store/migrate/...`.

## 2. Service layer (`admin`)

- [ ] 2.1 Add the records (`Group`, `Organization`), changes, filters, and the `GroupStore`/`OrganizationStore` ports with `//go:generate` lines. Generate the typed mocks.
  - Red: a compile-only stub service returning nil, plus a test expecting `NewGroups(nil)` to fail with `ErrConfig`.
  - Verified by: `TestNewGroups_Construction` and `TestNewOrganizations_Construction`.
- [ ] 2.2 `Groups.Create`, `Get`, `Update` and `Delete`, with actor, validation, events and audit (D1, D5). Verified by a table test `TestGroups`, which covers:
  - generated and given ID;
  - blank, too-long and NUL names;
  - malformed ID;
  - no actor;
  - stale update and stale delete (the store mock returns `ErrStaleUpdate`);
  - a no-op update (no store call, no event);
  - each event's fields carrying no name value;
  - an audit failure logged and the change kept.
- [ ] 2.3 `Organizations` with the same coverage, plus:
  - a group reference: an empty group means none, and a malformed one is refused service-side;
  - store-reported `ErrInvalidInput` for an unknown group passed through;
  - `ErrStillAssigned` from the store passed through.

  Verified by `TestOrganizations`.
- [ ] 2.4 Add the event constants to `event` and list them in the package godoc. Verified by `go test ./event/...` and by `TestGroups`/`TestOrganizations` asserting the names.
- [ ] 2.5 `UserFilter.Organization` and `UserFilter.Group`: service-side validation (malformed is `ErrInvalidInput`), passed to the store for `List` and `Count`. Verified by `TestUsers_ListFiltersByOrganizationAndGroup`, using the store mock.

## 3. Store layer (`internal/pgschema` and the three stores)

- [ ] 3.1 Add the statements to `internal/pgschema`:
  - insert, select, update and delete with version for groups and organizations;
  - `ShareGroup`;
  - the reference counts;
  - list with search and cursor;
  - the user-filter fragments.

  Also add the lock order to the D11 comment. Verified by the store tests in 3.2–3.4.
- [ ] 3.2 Implement the two ports in `store/sqlstore`, including the delete-time `requireReadCommitted` guard. Verified by `(cd test && go test -race -count=1 -run 'Admin' ./sqlstore/...)` once 4.1 exists.
- [ ] 3.3 Implement them in `store/pgxstore`. Verified by the same suite for pgx.
- [ ] 3.4 Implement them in `store/gormstore`. Verified by the same suite for gorm.
- [ ] 3.5 Make `ListUsers` and `CountUsers` honour the organization and group filters in all three stores. Verified by the user-filter conformance cases in 4.1.

## 4. Conformance

- [ ] 4.1 Add `RunGroupSuite` and `RunOrganizationSuite` to `test/admin`, called from `RunConformanceSuite`, and extend the `Fixture` and `test/internal/adminfix` (D8). Cases:
  - create with and without an ID; duplicate ID;
  - stale update and stale delete; no-op;
  - unknown group;
  - referenced deletes refused; delete allowed when only soft-deleted users remain;
  - list order, search and filter;
  - user filters by organization and group, including an unknown ID;
  - a delete inside a REPEATABLE READ caller transaction refused with `ErrIsolationTooStrong`.

  Red: run against a deliberately wrong toy store under the `admin_stub` tag (deletes despite references) and confirm the case fails. Verified by the three backend harnesses passing.
- [ ] 4.2 Add the race cases with `together` and `raceRounds`:
  - organization delete vs. a user being assigned to it;
  - group delete vs. an organization being created with it.

  Each round asserts exactly one success and no dangling reference. Red step: run against the toy store without locks and confirm a failure. Verified by `(cd test && go test -race -count=1 -run 'Race' ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`.

## 5. Documentation

- [ ] 5.1 Godoc for both services, every method, every port method and each filter field, naming defaults (generated ID, page size) and the no-force rule. Add `ExampleNewOrganizations`. Verified by `go test -run Example ./admin/` and `go vet ./admin/...`.
- [ ] 5.2 Under `## [Unreleased]` in `CHANGELOG.md`, add:
  - *Added*: the services, ports, filters and events;
  - *Changed*: the identity set gains a migration; consumers of the whole conformance suite must implement the new ports.

  Also update `README.md`'s administration section. Verified by review against D1–D8.

## 6. Integration

- [ ] 6.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 6.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review.
