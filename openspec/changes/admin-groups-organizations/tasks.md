# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Store doubles come from `use-mockgen`. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Scoped verification** (`test-scope.md`):

- **root:** `go test -race -count=1 ./admin/... ./event/... ./httpsec/... ./authenticate/... ./session/... ./oidcprovider/... ./recovery/... ./store/migrate/... ./store/sqlstore/... ./internal/pgschema/... ./internal/storekit/...`
  - `event` gains names, and its dependents include `httpsec`, `authenticate`, `session`, `oidcprovider` and `recovery`.
- **nested modules:**
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
- **test module**, which needs Docker:
  - `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./identity/... ./crossbackend/... ./httpsecconformance/...)`
  - `go test -tags admin_stub ./test/admin/...`
- `go vet` and `gofmt -l` over the touched packages.

## 1. Schema

- [x] 1.1 Add the migration from D7. Verified by:
  - the identity migration test in `store/migrate` asserting the two columns and both indexes after `Up`, which fails before the file exists;
  - `TestIdentityMigration_GroupOrganizationVersionsOnPopulatedDatabase` in `test/sqlstore`:
    - baseline rows load with version 1 after `Up`;
    - a second `Up` changes nothing;
    - `Down` leaves the rows readable;
    - `Down` twice succeeds (`IF EXISTS`);
  - `Down` running under the lock timeout, by the existing `TestMigrationRollback_LockBound` extended to the new file.
- [x] 1.2 Update the identity-set version test to expect the baseline plus the new file. Update `test/schema_inventory_test.go`, and the "one baseline" godocs in `store/migrate/migrate.go` and the three identity stores. Verified by `go test ./store/migrate/...` and `(cd test && go test -run Inventory .)`.

## 2. Service layer (`admin`, `event`)

- [x] 2.1 Add:
  - the records, changes and filters (D2, D6);
  - the ports with `//go:generate` lines, and the generated mocks;
  - the constructors;
  - the widened option interface that `WithPageSize` and `WithIDGenerator` return (D1).

  Verified by:
  - `TestNewGroups_Construction` and `TestNewOrganizations_Construction`: a nil or typed-nil store gives `ErrConfig`, and `WithPageSize`/`WithIDGenerator` are accepted;
  - `TestUsersOptionsStillCompile`, which stores both options in a `[]admin.UsersOption`.
- [x] 2.2 Implement `Groups` (D2, D5). Verified by the table test `TestGroups`:
  - generated and given identifiers;
  - a generator error;
  - blank, too-long and NUL names;
  - an identifier above the bound or with NUL, rejected with no store call;
  - a store-reported `ErrInvalidInput` for an unrepresentable identifier;
  - no actor;
  - an empty change: `ErrInvalidInput` with no store call;
  - a stale update and a stale delete;
  - re-sent values: an event with no fields;
  - event names and fields, with no values;
  - an audit failure logged and the change kept;
  - a search above `MaxSearchBytes` or with NUL;
  - page size above the bound;
  - a cursor of another kind;
  - a read of an unknown identifier: `ErrNotFound`.
- [x] 2.3 Implement `Organizations` with the same coverage, plus:
  - group references: empty means none;
  - a store `ErrInvalidInput` for an unknown group;
  - a store `ErrStillAssigned`.

  Verified by `TestOrganizations`.
- [x] 2.4 Add the six event constants (D5) to `event` and its godoc list, and add them to `reportedElsewhere` in `httpsec/events_emitted_test.go`. Verified by `go test ./event/... ./httpsec/ -run 'Names|EventsEmitted'`.
- [x] 2.5 Pass `UserFilter.Organization` and `UserFilter.Group` through to `UserQuery`. The service checks length and NUL; representability is the store's. Update the `CountUsers` godoc. Verified by `TestUsers_ListFiltersByOrganizationAndGroup` with the store mock.
- [x] 2.6 Widen the `ErrStillAssigned` godoc to roles, groups and organizations. Verified by `go doc ./admin ErrStillAssigned` and `go vet ./admin/...`.

## 3. Store layer

- [x] 3.1 In `internal/pgschema`, add:
  - the group and organization statements, including `ShareGroup` and `NoKeyUpdate*` locks;
  - the reference checks;
  - the lists with the escaped search and keyed cursor.

  Extend `ListAdminUsers` and `CountAdminUsers` with the organization and group predicates, update their pinned text in `internal/pgschema/admin_test.go`, and rewrite the lock-order comment (D3). Verified by `go test ./internal/pgschema/...`.
- [x] 3.2 Implement both ports in `store/sqlstore`, plus the user filters, the delete-time `requireReadCommitted`, and the `ErrIsolationTooStrong` godoc. Red: `test/sqlstore/admin_groups_store_test.go`, covering:
  - a referenced delete refused;
  - an unknown group;
  - an unrepresentable identifier;
  - a repeatable-read delete refused.

  The test fails before the implementation. Verified by `(cd test && go test -race -count=1 -run 'Group|Organization|Isolation' ./sqlstore/...)`.
- [x] 3.3 Do the same in `store/pgxstore`. Red: the same store test for pgx fails first. Verified by the pgx run.
- [x] 3.4 Do the same in `store/gormstore`. Red: the same store test for gorm fails first. Verified by the gorm run.

## 4. Conformance

- [x] 4.1 Add the organization and group filter cases, including filters that do not meet and an unknown identifier, to `RunUserSuite`. Red: the `admin_stub` toy store ignoring the filters fails. Verified by the three harnesses.
- [x] 4.2 Add `GroupFixture`, and `RunGroupSuite` and `RunOrganizationSuite`, with the `ErrHookUnsupported` preflight (D9). Implement the interface in `test/internal/adminfix`, and extend the `admin_stub` stub fixture. Cases:
  - create with and without an identifier, and a duplicate;
  - stale update and stale delete;
  - an empty change, and re-sent values;
  - an unknown group;
  - referenced deletes, including a live user alongside a deleted one;
  - a delete allowed when only deleted users remain;
  - list order, search, group filter, and another list's cursor;
  - a change visible on the next user load.

  Red: the toy store that ignores references fails the referenced-delete case. Verified by the three harnesses and the stub run.
- [x] 4.3 Add the race cases with `together` and `raceRounds`:
  - deleting an organization while a user is assigned to it;
  - deleting a group while an organization is created with it.

  Each round asserts exactly one success, and no dangling reference via `ListUsers{Organization: deletedID}`. Red: the toy store with a pause hook between check and write fails deterministically. Verified by `(cd test && go test -race -count=1 -run Race ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`.

## 5. Documentation

- [x] 5.1 Add godoc for both services and every method, port method and filter field, naming:
  - the defaults;
  - the no-force rule;
  - the identity-port exception;
  - identifier reuse.

  Add `ExampleNewOrganizations`. Verified by `go test -run Example ./admin/` and `go vet ./admin/...`.
- [x] 5.2 Under `## [Unreleased]` in `CHANGELOG.md`:
  - *Added*: the services, ports, filters and events;
  - *Changed*: the migration, with its maintenance-window note; `UserStore` implementers must honour the filters; the widened option types.

  Update `README.md`. Verified by review against D1–D9.

## 6. Integration

- [x] 6.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 6.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review.
