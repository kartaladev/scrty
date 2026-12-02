# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Prerequisite.** `admin-groups-organizations` has merged: its lock-order comment and store files are extended here.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./admin/... ./internal/pgschema/... ./internal/storekit/... ./internal/pglimiter/... ./store/sqlstore/...`
- nested modules:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module (needs Docker):
  - `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./identity/... ./crossbackend/...)`
  - `go test -tags admin_stub ./test/admin/...`
- `go vet` and `gofmt -l` over the touched packages.

## 1. Types and the error

- [x] 1.1 Add `admin.ProtectedPrivilege`, `admin.ErrLastHolder` and `admin.LastHolderError` (D7).
  - Red: `TestErrLastHolder` expects:
    - `errors.Is` matches `ErrLastHolder`;
    - no match with every other administration reason, `ErrConfig` included;
    - text naming `settings/roles/update`.
  - Verified by `go test -run TestErrLastHolder ./admin/`.

## 2. The check, the lock and the sqlstore protection

- [x] 2.1 Add the following to `internal/pgschema`:
  - `ProtectedHoldersExist(at, group, resource, privilege)`, built from the existing `asciiFold*` expressions, with exact scope and role-name comparison and the first in-force primary per user (D2);
  - `lastHolderLockClass` and the two-integer lock statement;
  - the rewritten lock-order comment (D3).

  Verified by 2.2's fixture table.
- [x] 2.2 In `store/sqlstore`, add the following:
  - `WithProtectedPrivileges` with an identity-only option kind, failing on a blank field and collapsing folded duplicates;
  - the judged-write wrapper: lock first, check before, write, check after;
  - the D4 call sites;
  - `requireReadCommitted`;
  - the sampled no-holder log;
  - the store's clock for `$at`.

  Red: `TestIdentityStore_LastHolder` (`test/sqlstore/last_holder_test.go`), a fixed-clock table that fails before the wrapper. Rows:
  - super role;
  - scope all, scope `''`, scope own, scope `ALL`;
  - non-primary assignment;
  - two primaries, where the first by position decides;
  - blank role;
  - end equal to `at`, and start equal to `at`;
  - inactive user, and deleted user;
  - `Update\t`, and a non-ASCII look-alike;
  - each D4 path;
  - the option given to a non-identity store;
  - a repeatable-read caller transaction.

  Verified by `(cd test && go test -race -count=1 -run LastHolder ./sqlstore/...)`.
- [x] 2.3 Do the same in `store/pgxstore`, with `test/pgxstore/last_holder_test.go`. Red: that test fails first. Verified by the pgx run.
- [x] 2.4 Do the same in `store/gormstore`, with `test/gormstore/last_holder_test.go`. Red: that test fails first. Verified by the gorm run.

## 3. Conformance

- [x] 3.1 Add the optional `ProtectionFixture{ WithProtection(ps ...admin.ProtectedPrivilege) (Fixture, error) }`, with the `ErrHookUnsupported` preflight, and `RunLastHolderSuite`. Implement it in `test/internal/adminfix` and in the three harness files (`test/{sqlstore,pgxstore,gormstore}/admin_test.go`). Give the toy stub a full in-memory protection, and add its rows to `TestAdminSuiteIsLoadBearing`.
  - Each case protects a privilege name of its own, because cases run in parallel on one database.
  - Cases:
    - one row per D4 path, refused or allowed;
    - same grants re-sent;
    - protected and unprotected privileges;
    - the second of two protected privileges;
    - a fresh installation;
    - an already-inactive last holder deleted;
    - a display-name change that does not wait;
    - error text with no username.

  Red: the stub variant that checks only after the write fails the fresh-installation case. Verified by the three harnesses and the stub run.
- [x] 3.2 Add the race case:
  - deactivate one of the last two holders while removing the other's holding assignment;
  - the pair of operations alternates across rounds;
  - a barrier makes sure both writes are in flight before either commits (`awaitAdvisoryWaiter`-style);
  - every round asserts one success, one `ErrLastHolder`, and a holder remaining.

  Red: the stub without the lock fails deterministically. Verified by `(cd test && go test -race -count=1 -run '^TestAdminLastHolderConformance$/^Race$' ./sqlstore/... ./pgxstore/... ./gormstore/...)`.

## 4. Documentation

- [x] 4.1 Write godoc for `ProtectedPrivilege`, `ErrLastHolder` and each store's `WithProtectedPrivileges`, covering:
  - the default;
  - the holder definition;
  - the judged writes;
  - every Accepted row of the failure table;
  - the clock;
  - the isolation and short-transaction advice;
  - configuring every writing instance.

  Add `ExampleWithProtectedPrivileges` in `store/sqlstore`. Verified by `go test -run Example ./store/sqlstore/` and by `go vet`.
- [x] 4.2 Under `## [Unreleased]` in `CHANGELOG.md`, add an *Added* entry. Add a `README.md` section, including mapping `ErrLastHolder` to 409. Verified by review against D1–D7.

## 5. Integration

- [x] 5.1 Run the scoped verification above and read its output. Verified by every command exiting zero.
- [x] 5.2 Final gate before the whole-branch review: `make check` and `make spec-check`. Verified by both exiting zero, with output read after the last code edit.

## Workflow follow-up

- Run the whole-branch review against every requirement in both delta specs.
- Archive the change after review, rebasing the error-reasons block onto `account-state-enforcement`'s if that one archived first (D7).
