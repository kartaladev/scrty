# Tasks

Every task is test-first:

1. Write the failing test, adding a compiling stub first where the API does not exist yet.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Doubles come from `use-mockgen`. PostgreSQL comes from the existing `use-testcontainers` helpers. Each task states how completion is verified.

**Prerequisite.** None: every decision in design.md is settled (2026-12-06).

**Scoped verification** (`test-scope.md`; dependents found with `go list`):

- root: `go test -race -count=1 ./admin/... ./internal/pgschema/... ./internal/storekit/... ./internal/pglimiter/... ./store/sqlstore/... ./session/... ./authenticate/passkey/...`
- nested modules:
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module (needs Docker):
  - `(cd test && go test -race -count=1 . ./admin/... ./sqlstore/... ./pgxstore/... ./gormstore/... ./crossbackend/... ./storetest/... ./httpsecconformance/... ./oidc/... ./timing/... ./internal/...)`
  - `go test -tags admin_stub ./test/admin/...`
- `go vet` and `gofmt -l` over the touched packages.

## 1. Types, errors and accessors in `admin`

- [x] 1.1 Add the escalation error and helpers (D8): `admin.ErrEscalation`, `EscalationError{Rule}`, `RuleSuperActor`, `RuleSelf`; `admin.LastSuperHolderError()` wrapping `ErrLastHolder` with the fixed text from D4.
  - Red: `TestErrEscalation` (table) expects:
    - `errors.Is` matches its own reason;
    - no match with every other administration reason, `ErrConfig` included; `ErrEscalation` never matches `ErrLastHolder` and the reverse;
    - `LastSuperHolderError()` matches `ErrLastHolder` and no other reason, with exactly the D4 text;
    - escalation text names the rule only.
  - Verified by `go test -run TestErrEscalation ./admin/`.
- [x] 1.2 Add `admin.IsSystemActor(ctx) bool` (D2), mirroring `ActorFrom`'s precedence.
  - Red: `TestIsSystemActor` (table): bare context; system actor only; principal with an id; principal with an id and a system actor (principal wins: false); principal with an empty id and a system actor (true).
  - Verified by `go test -run TestIsSystemActor ./admin/`.
- [x] 1.3 Add `GuardReport` (defensive copy of `Protected`), the optional `GuardReporter` and `TargetChecker` ports, and `Guards()` on every service (D6). `admin.NewUsers` refuses a store that reports guards on without implementing `TargetChecker`.
  - Red: `TestServicesReportGuards` (table) with mockgen doubles: reports on with the target port; reports on without it (`NewUsers` gives `ErrConfig`); does not report (zero value); the returned `Protected` slice mutated by the caller does not change the next report.
  - Verified by `go test -run TestServicesReportGuards ./admin/`.
- [x] 1.4 Add `Users.RevokesSessions()` and `Users.RevokesGrants()` (D6).
  - Red: `TestUsersReportsRevocation` (table): neither option, each one, both.
  - Verified by `go test -run TestUsersReportsRevocation ./admin/`.
- [x] 1.5 Add `Users.CheckTarget` (D7). No actor gives `ErrNoActor` before the port is called; otherwise it calls the `TargetChecker` port, and returns nil when the store reports the guards off.
  - Red: `TestUsersCheckTarget` (table): no actor; guards off; port allows; port refuses with `super-actor`; port refuses with `self`; port answers not found; storage error passed through.
  - Verified by `go test -run TestUsersCheckTarget ./admin/`.
- [x] 1.6 Under the guards, `Users.SetPassword` calls `CheckTarget` before the password policy (D2).
  - Red: `TestUsersSetPasswordChecksTargetFirst` (table) with a mockgen policy double: a refused target never reaches the policy and records no history; an allowed one does.
  - Verified by `go test -run TestUsersSetPasswordChecksTargetFirst ./admin/`.

## 2. Statements in `internal/pgschema`

- [x] 2.1 Add `ActorRoleSuper(lockMode)`: `scrty_roles.super_role` of the role whose stored name equals the argument exactly, with `FOR SHARE` or `FOR UPDATE` (D2, D5). No row means not super.
  - Verified by 2.3's table.
- [x] 2.2 Add `SuperHoldersExist(at)`, true when an active, undeleted user's first primary assignment in force at `at` has a non-blank role with `a.super_role` set (D4). Reuse the holder statement's assignment-order and window logic rather than writing a second one. Add the last-super advisory lock key beside the protected-privilege keys, and update the lock-order comment (D5).
  - Verified by 2.3's table.
- [x] 2.3 Add a fixture table covering 2.1–2.2 at the statement level:
  - a super role, a non-super role, an unknown role;
  - look-alikes that must not match: a letter-case variant, surrounding whitespace, a non-ASCII look-alike;
  - holders: primary super, non-primary super only, future-dated, expired, inactive user, deleted user, blank role name;
  - no holder at all.
  - Red: the table runs against stub statements returning the opposite of each row's expectation, so every row fails.
  - Verified by `(cd test && go test -race -count=1 -run TestGuardStatements ./sqlstore/...)`.

## 3. The write-guard conformance suite in `test/admin`

- [x] 3.1 Add the fixture interface `GuardFixture` beside `ProtectionFixture`, with `WithGuards`, and the barrier hooks `HoldRole(ctx, name, mode)` and `HoldLastSuper(ctx)`, modelled on `ProtectedFixture.HoldProtection`. Add the entry point `RunWriteGuardSuite`, separate from `RunConformanceSuite`. A fixture without `GuardFixture` fails `RunWriteGuardSuite` before any case with `ErrHookUnsupported`; `RunConformanceSuite` is unchanged.
  - Red: `TestGuardSuiteNeedsHook` and `TestConformanceSuiteIgnoresGuardHook` (toy fixture without the hook).
  - Verified by `go test -tags admin_stub -run 'TestGuardSuiteNeedsHook|TestConformanceSuiteIgnoresGuardHook' ./test/admin/...`.
- [x] 3.2 Implement the guards in the `admin_stub` toy store (test-only), with lock emulation for the barrier hooks, so the suite passes against it before any mutation is applied.
  - Red: the suite from 3.3 run against the toy store fails on its assertions until the toy guards exist.
  - Verified by `go test -tags admin_stub -run TestAdminSuiteIsLoadBearing/baseline ./test/admin/...`.
- [x] 3.3 Add the sequential cases of `RunWriteGuardSuite`, one per spec scenario:
  - `super-actor`: one case per write method of the `UserStore`, `ImportStore`, `RoleStore`, `GrantStore`, `AssignmentStore`, `GroupStore` and `OrganizationStore` ports, listed from the interfaces with gopls, except `PurgeUsernameReservations`; no active role; blank role; unknown role; look-alike role; dormant super role; switched super role; demoted before the write; storage failure reading the role; a non-super actor on an unknown id;
  - `self`: update, password, activation, deletion, assignment, import; own record with a stale version; non-super first; own role allowed;
  - no actor on a direct port call; system actor not judged by `super-actor` or `self`; purge not judged;
  - identity-port writes not judged; an identity-port role sync refused by last super;
  - last super: deactivate, delete, unassign, re-mark primary, add primary, clear super flag, force delete, import under a system actor; another holder remains; no holder yet (logged); an unrelated change does not wait;
  - reads not judged; default off;
  - `CheckTarget`: no actor, non-super, self, unknown, system actor existence only, allowed.
  - Red: the suite runs against `sqlstore` with a compiling stub `WithWriteGuards` that judges nothing (added first, in 4.1's file), and each case fails on its assertion.
  - Verified by the run's failure list.
- [x] 3.4 Add the race cases, each repeated `raceRounds` times with the `together` helper in `test/admin/conformance.go`, each with a barrier from 3.1:
  - a display-name update (no advisory lock) racing the clearing of the actor's role's super flag, with a second super holder on another role;
  - two writes each removing one of the last two super-role holders;
  - two super actors updating each other's role descriptions (no `40P01`);
  - two super actors on one role updating its description (no `40P01`).
  - Verified red as in 3.3.
- [x] 3.5 Add toy-store mutations to `TestAdminSuiteIsLoadBearing`, each of which must fail at least one case:
  - `defectTrustsPrincipalFlag` (judges the principal's super flag, not the stored one);
  - `defectFoldsActorRole` (matches the role name ignoring case);
  - `defectUnlockedActorRead` (reads the actor's role without a row lock);
  - `defectShareThenUpgrade` (locks a role `FOR SHARE` it then updates);
  - `defectShareLockFirst` (locks the actor's role before another role, out of name order);
  - `defectUnjudgedWrite` (one port write method skips the guard);
  - `defectNoLastSuper` (no last-super protection);
  - `defectNoSelf` (skips `self`);
  - `defectNoActorTrusted` (a bare context is not refused).
  - Verified by `go test -tags admin_stub -run TestAdminSuiteIsLoadBearing ./test/admin/...`.

## 4. sqlstore

- [x] 4.1 Add `WithWriteGuards()`, an identity-only option kind; any other constructor refuses it. Implement `GuardReporter` and `TargetChecker`. (Starts as the stub 3.3 needs.)
  - Red: `TestWithWriteGuardsOnlyOnIdentityStore` and `TestIdentityStoreReportsGuards`.
  - Verified by `go test -run 'TestWithWriteGuards|TestIdentityStoreReportsGuards' ./store/sqlstore/...`.
- [x] 4.2 Extend the judged-write path (D2–D5):
  1. decide the actor (`ErrNoActor`, system actor, principal);
  2. take the protection and last-super advisory locks in key order, only for writes that can remove a holder;
  3. lock role rows in stored-name order, the actor's included, each once in the strongest mode the write needs;
  4. judge `super-actor`, then `self`, before existence and version;
  5. check super holders, write, check again;
  6. roll back with `LastSuperHolderError()` on a loss.

  Route every write method of the administration ports through it when the guards are on, except `PurgeUsernameReservations`; route identity-port updates that name roles through last super only. Implement `CheckTarget`.
  - Red: task 3's suite through `test/sqlstore` (`TestAdminWriteGuardConformance`, on a database of its own).
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestAdminLastHolderConformance' ./sqlstore/...)`.
- [x] 4.3 Run `RunLastHolderSuite` against a store with both the guards and protection on, under a super system context, so the settled last-holder behaviour (including "unrelated change does not wait") is unchanged with the guards.
  - Red: the wrapper `TestAdminLastHolderWithGuardsConformance` fails until 4.2 takes advisory locks only for holder-removing writes.
  - Verified by `(cd test && go test -race -count=1 -run TestAdminLastHolderWithGuardsConformance ./sqlstore/...)`.
- [x] 4.4 Add store-specific tests:
  - a storage error while reading the actor's role refuses the write and does not judge it;
  - a role name with a NUL byte is refused as `super-actor`, not a storage error;
  - `ErrIsolationTooStrong` inside a caller's REPEATABLE READ transaction.
  - Verified by `(cd test && go test -race -count=1 -run TestIdentityStore_WriteGuards ./sqlstore/...)`.

## 5. pgxstore and gormstore

These two can run as parallel lanes after 4.2, because they share no files.

- [x] 5.1 pgxstore: carry 4.1–4.4 over to `store/pgxstore`, with its wrappers `TestAdminWriteGuardConformance`, `TestAdminLastHolderWithGuardsConformance` and `TestIdentityStore_WriteGuards`.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestAdminLastHolder|TestIdentityStore_WriteGuards' ./pgxstore/...)` and `(cd store/pgxstore && go test -race -count=1 ./...)`.
- [x] 5.2 gormstore: the same for `store/gormstore`, tracing the `writeAssignment` callers first so every assignment path is judged.
  - Verified by `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestAdminLastHolder|TestIdentityStore_WriteGuards' ./gormstore/...)` and `(cd store/gormstore && go test -race -count=1 ./...)`.

## 6. Documentation

- [x] 6.1 Write the godoc:
  - each option names its default (off) and what it judges;
  - `admin` package doc: who the actor is, the super-only rule and why, exact role-name matching, `self`, last-super protection and recovery under a system actor, what is not judged (reads, purge, identity port), the D1 two-instance pattern, the accepted gaps from the failure table, that removing the guards is the only way to loosen them, and that `admin-delegation` will add non-super administrators;
  - correct `ErrLastHolder`'s godoc (`admin/errors.go:101-119`) for the last-super refusal;
  - `GuardReporter`: a wrapper must report what it does;
  - an `Example` for wiring the guards.
  - Verified by `go test -run Example ./admin/...` and `go vet ./admin/...`.

## 8. Review follow-ups (whole-branch code and security review)

- [x] 8.1 Add `CheckActor(ctx) error` to `admin.TargetChecker` (D7) and implement it in the three identity stores; make `CheckTarget` and `CheckActor` read only the actor's role flag (no holder count). Every service constructor refuses a store that reports guards on without `TargetChecker`.
  - Red: `TestServicesGuardPreRead` covers `CheckActor` through the services (no actor; refusal passed through; system actor; guards off) with mockgen doubles; `TestServicesReportGuards` refuses guards-on without the port for every service; store cases in `TestIdentityStore_WriteGuards` (each store) for `CheckActor`.
  - Verified by `go test -run 'TestServicesGuardPreRead|TestServicesReportGuards' ./admin/` and `(cd test && go test -race -count=1 -run TestIdentityStore_WriteGuards ./sqlstore/... ./pgxstore/... ./gormstore/...)`.
- [x] 8.2 Under the guards, every service call that reads its target before writing (a rename; any call with an audit sink) first calls `CheckTarget` (user targets) or `CheckActor` (role, grant, group and organization targets), listed with gopls (D2).
  - Red: service tests with mockgen doubles: non-super actor on an unknown user and on a stale version with an audit sink gives `super-actor`; super actor renaming or deactivating themselves with a stale version gives `self`; a role update with an audit sink by a non-super actor gives `super-actor`; and a guarded refusal emits no event. Plus one service-over-real-store test in `test/sqlstore` (audit sink, guards on) for the spec scenario "Audited service call", own email and own password.
  - Verified by `go test -run 'Guard|CheckTarget' ./admin/` and `(cd test && go test -race -count=1 -run TestAdminServicesWithGuards ./sqlstore/...)`.
- [x] 8.3 Coverage: sqlstore and gormstore `TestWithWriteGuardsOnlyOnIdentityStore` list every other store constructor, the session store included.
  - Verified by `go test -run TestWithWriteGuardsOnlyOnIdentityStore ./store/sqlstore/` and `(cd store/gormstore && go test -run TestWithWriteGuardsOnlyOnIdentityStore .)`.

## 7. Integration

- [ ] 7.1 Run the scoped verification above in full, then the change's final gate, `make check` and `make spec-check`. The main session reads the output.
  - Verified by both commands passing, with their output read after the last code edit.

## Workflow follow-up

- Whole-branch review against every requirement in `specs/` before archive.
- Archive before `admin-endpoints` is applied. `admin-endpoints` compiles against `GuardReport`, `CheckTarget`, `ErrEscalation`, `RuleSuperActor`, `RuleSelf`, `LastSuperHolderError` and the accessors.
