# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Prerequisite.** Confirm the rows marked "awaiting confirmation" in design.md (choices 1, 3, 5 with decision A, and W1–W3) before group 3. A rejection is folded in with `/opsx:update` first.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./admin/... ./internal/pgschema/... ./internal/storekit/... ./store/sqlstore/...`
- nested modules:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module (needs Docker):
  - `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./identity/... ./crossbackend/...)`
  - `go test -tags admin_stub ./test/admin/...`
- `go vet` and `gofmt -l` over the touched packages.

## 1. Types, errors and accessors in `admin`

- [ ] 1.1 Add the escalation error (D10): `admin.ErrEscalation`, `EscalationError{Rule}` and the `Rule*` constants.
  - Red: `TestErrEscalation` expects:
    - `errors.Is` matches;
    - no match with every other administration reason, `ErrLastHolder` and `ErrConfig` included;
    - text names the rule only.
  - Verified by `go test -run TestErrEscalation ./admin/`.
- [ ] 1.2 Add the administration resource and privilege constants (D6).
  - Red: `TestAdministrationResources` pins the group `scrty`, the four resources and five privileges, and that each folds to itself under the authorizer's comparer.
  - Verified by `go test -run TestAdministrationResources ./admin/`.
- [ ] 1.3 Add `GuardReport`, the optional `GuardReporter` and `TargetChecker` ports, and `Guards()` on every service (D7).
  - Red: `TestServicesReportGuards` (table) with a mockgen double that reports and a store that does not. The second must report the zero value.
  - Verified by `go test -run TestServicesReportGuards ./admin/`.
- [ ] 1.4 Add `Users.RevokesSessions()` and `Users.RevokesGrants()` (D7).
  - Red: `TestUsersReportsRevocation` (table): neither option, each one, both.
  - Verified by `go test -run TestUsersReportsRevocation ./admin/`.
- [ ] 1.5 Add `Users.CheckTarget` (D8). It calls the `TargetChecker` port and returns nil when the store does not implement it.
  - Red: `TestUsersCheckTarget` (table): no port, port allows, port refuses with escalation, port answers not found, storage error passed through.
  - Verified by `go test -run TestUsersCheckTarget ./admin/`.

## 2. Statements in `internal/pgschema`

- [ ] 2.1 Add `ActorPrivileges(role)`, which returns the folded `group/resource/privilege` and scope rows a role grants. A super role is marked rather than expanded.
  - Red: `TestActorPrivilegesFolds` against the schema fixture, covering:
    - ASCII fold;
    - empty scope read as `all`;
    - ungranted rows excluded.
  - Verified by `go test -run TestActorPrivileges ./internal/pgschema/...` (via the store harness).
- [ ] 2.2 Add `TargetExceeds(at, user, actorRole)`, one `EXISTS` that is true when any in-force assignment of the user grants a privilege the actor's role lacks at the same or a wider scope, or is super while the actor's is not (D3, D4 `target`).
  - Verified by 2.4's table.
- [ ] 2.3 Add three statements:
  - `RoleHolderExceeds(at, role, actorRole)` for the `ReplaceGrants` after-check;
  - `AdminUserByIDInOrganization` (D5);
  - the `FOR SHARE` role-row lock for `AddAssignment` and `SetPrimary` (D9).

  Update the lock-order comment.
  - Verified by 2.4's table.
- [ ] 2.4 Add a fixture table covering 2.1–2.3 at the statement level:
  - own versus all scope;
  - a non-primary assignment;
  - a future-dated assignment;
  - an expired assignment;
  - a super target;
  - a super actor;
  - folded look-alikes;
  - a non-ASCII look-alike.
  - Red: the table runs against stub statements that return false.
  - Verified by `go test -run TestGuardStatements ./internal/pgschema/...` (via `test/sqlstore`).

## 3. The write-guard conformance suite in `test/admin`

- [ ] 3.1 Add the fixture hook `GuardFixture.WithGuards` beside `WithProtection`. A fixture without it fails before any case with `ErrHookUnsupported`.
  - Red: `TestGuardSuiteNeedsHook` (toy fixture without the hook).
  - Verified by `go test -tags admin_stub -run TestGuardSuiteNeedsHook ./test/admin/...`.
- [ ] 3.2 Add the sequential cases of `RunWriteGuardSuite`, one per rule in D4 and per spec scenario:
  - `privilege`, `self`, `target` (stronger, weaker, dormant, scope, super);
  - `super-role`, `grants` (assign, primary, replace with holders), `validity`, `tenant`;
  - `scope` (get, list, count, update, after-check with `move`), `organization`, `no-organization`;
  - system actor not judged;
  - default off;
  - `CheckTarget`.
  - Red: the suite runs against `sqlstore` before task 4.1, and each case fails on its assertion.
  - Verified by the run's failure list.
- [ ] 3.3 Add the race case: assignment versus grant replacement on one role, through the `together` and `raceRounds` helpers and a barrier that holds the role row.
  - Verified red as in 3.2.
- [ ] 3.4 Add toy-store mutations to `TestAdminSuiteIsLoadBearing`, each of which must fail at least one case:
  - `defectGuardOutsideTx` (judges assignments without the role-row lock);
  - `defectNoAfterCheck` (organization judged before only);
  - `defectPrimaryOnlyTarget` (ignores non-primary assignments);
  - `defectUnionActor` (sums every actor role).
  - Verified by `go test -tags admin_stub -run TestAdminSuiteIsLoadBearing ./test/admin/...`.

## 4. sqlstore

- [ ] 4.1 Add `WithWriteGuards()`, an identity-only option kind; any other constructor refuses it. Implement `GuardReporter`.
  - Red: `TestWithWriteGuardsOnlyOnIdentityStore` and `TestIdentityStoreReportsGuards`.
  - Verified by `go test -run 'TestWithWriteGuards|TestIdentityStoreReportsGuards' ./store/sqlstore/...`.
- [ ] 4.2 Extend the judged-write path with the D4 rules, in this order:
  1. after the protection locks, load the actor (D2);
  2. run the before checks;
  3. write;
  4. run the after checks.

  Then do the following:
  - make every user write judged when the guards are on;
  - add `FOR SHARE` on the named role row;
  - add `CheckTarget`;
  - scope `ListUsers`, `CountUsers`, `GetUser` and role user counts (D5).
  - Red: task 3's suite through `test/sqlstore` (`TestAdminWriteGuardConformance`, on a database of its own).
  - Verified by `(cd test && go test -race -count=1 -run TestAdminWriteGuardConformance ./sqlstore/...)`.
- [ ] 4.3 Add store-specific tests:
  - a storage error while loading the actor refuses the write and does not judge it;
  - `ErrIsolationTooStrong` inside a caller's REPEATABLE READ transaction;
  - an unknown id and an out-of-scope id run the same single statement, asserted through a statement-recording hook in the store harness. Add one if the harness has none: the fixture wraps the driver connection, not production code.
  - Verified by `(cd test && go test -race -count=1 -run TestIdentityStore_WriteGuards ./sqlstore/...)`.

## 5. pgxstore and gormstore

These two can run as parallel lanes after 4.2, because they share no files.

- [ ] 5.1 pgxstore: carry 4.1–4.3 over to `store/pgxstore`, with its wrapper `TestAdminWriteGuardConformance` and `TestIdentityStore_WriteGuards`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards' ./pgxstore/...)` and `(cd store/pgxstore && go test -race -count=1 ./...)`.
- [ ] 5.2 gormstore: the same for `store/gormstore`, tracing the `writeAssignment` callers first so every assignment path is judged.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards' ./gormstore/...)` and `(cd store/gormstore && go test -race -count=1 ./...)`.

## 6. Documentation

- [ ] 6.1 Write the godoc:
  - each option names its default (off) and what it judges;
  - `admin` package doc: who the actor is, what they hold, each rule, scoped reads, the accepted gaps from the failure table, and that removing the guards is the only way to loosen them;
  - an `Example` for wiring the guards with the catalogue resources.
  - Verified by `go test -run Example ./admin/...` and `go vet ./admin/...`.

## 7. Integration

- [ ] 7.1 Run the scoped verification above in full, then the change's final gate, `make check` and `make spec-check`. The main session reads the output.
  - Verified by both commands passing, with their output read after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
- Archive before `admin-endpoints` is applied. `admin-endpoints` compiles against `GuardReport`, `CheckTarget` and the resource constants.
