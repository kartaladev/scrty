# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Prerequisite.** `admin-groups-organizations` has merged. This change extends its lock-order comment and the same admin store files.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./admin/... ./internal/pgschema/... ./store/sqlstore/...`
- nested: `(cd store/pgxstore && go test -race -count=1 ./...)` and `(cd store/gormstore && go test -race -count=1 ./...)`
- test module, needs Docker: `(cd test && go test -race -count=1 ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./identity/... .)`
- `go vet` and `gofmt -l` over the touched packages

## 1. Types and the error

- [ ] 1.1 Add `admin.ProtectedPrivilege` and `admin.ErrLastHolder` (D7). Add a helper building the wrapped error, which names the privilege and no user.
  - Red: `TestErrLastHolder` expects `errors.Is` for the sentinel, no match with every other administration reason, and text naming the privilege; a stub returns a plain error.
  - Verified by: `go test -run TestErrLastHolder ./admin/`.

## 2. The holder count and the lock

- [ ] 2.1 Add `pgschema.CountProtectedHolders` and the advisory-lock statement and key builder (D2, D3), and update the D11 lock-order comment. Verified by the store tests in 2.2, which run the statement against PostgreSQL with a table of fixtures:
  - super role;
  - scope all;
  - scope own;
  - non-primary assignment;
  - assignment not yet started;
  - assignment ended;
  - inactive user;
  - deleted user;
  - case- and space-folded names.
- [ ] 2.2 In `store/sqlstore`, add `WithProtectedPrivileges`, with blank fields failing construction and folded duplicates collapsed, and the reducing-write wrapper:
  - take the locks first, then count before, write, count after;
  - refuse a change from at least one holder to zero;
  - require Read Committed.

  Wire it into every judged write of D4.
  - Red: `TestIdentityStore_LastHolder` in `test/sqlstore` fails on deactivating the only holder before the wrapper exists.
  - Verified by: `(cd test && go test -race -count=1 -run LastHolder ./sqlstore/...)`.
- [ ] 2.3 Do the same in `store/pgxstore`. Verified by the same test for pgx.
- [ ] 2.4 Do the same in `store/gormstore`. Verified by the same test for gorm.

## 3. Conformance

- [ ] 3.1 Add the last-holder cases to `test/admin`, behind a fixture hook that builds a store with protected privileges. Cases:
  - one row per D4 path, refused when it removes the last holder and allowed when another holder remains;
  - an unrelated change allowed;
  - the default with no protection;
  - a fresh installation with no holder;
  - the holder definition table from 2.1, through the services;
  - the error carrying no username;
  - a caller transaction at REPEATABLE READ refused.

  Red: run against the `admin_stub` toy store with a check that counts only after the write, and confirm the fresh-installation case fails. Verified by the three backend harnesses passing.
- [ ] 3.2 Add the race case with `together` and `raceRounds`: deactivate one of the last two holders while removing the other's holding assignment, and alternate the pair of operations across rounds. Every round must have exactly one success, one `ErrLastHolder`, and at least one holder remaining.
  - Red: the toy store without the advisory lock fails within the rounds.
  - Verified by: `(cd test && go test -race -count=1 -run 'LastHolder.*Race' ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/...)`.

## 4. Documentation

- [ ] 4.1 Godoc for `ProtectedPrivilege`, `ErrLastHolder` and each store's `WithProtectedPrivileges`, covering:
  - the default;
  - the holder definition;
  - the judged writes;
  - expiry not prevented (D6);
  - the database clock;
  - the isolation requirement.

  Add `ExampleWithProtectedPrivileges` in one store module. Verified by `go test -run Example` in that module and by `go vet`.
- [ ] 4.2 Under `## [Unreleased]` in `CHANGELOG.md`, add an *Added* entry. Add a section to `README.md`'s administration part, including mapping `ErrLastHolder` to 409. Verified by review against D1–D7.

## 5. Integration

- [ ] 5.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [ ] 5.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review.
