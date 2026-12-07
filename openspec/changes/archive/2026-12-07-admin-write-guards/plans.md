# Admin Write Guards Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an identity store built with `WithWriteGuards()` judges every administrative write made under a principal, inside its own transaction: only an actor whose active role is a stored super role administers (`super-actor`), never on their own record (`self`), and no change removes the last super-role holder. A write with no actor is refused.

**Architecture:**
- The existing judged-write path (`atomicallyJudged` → `(*protection).judge`) is extended: decide the actor; take advisory locks only for holder-removing writes; lock role rows once each in stored-name order and the strongest needed mode; judge `super-actor` then `self`; check super holders, write, check again.
- `internal/pgschema` gains the actor-role and super-holder statements.
- `admin` gains the errors, `IsSystemActor`, the report and target-check ports, accessors and `Users.CheckTarget`.
- A separate conformance entry point, `RunWriteGuardSuite`, proves it on every store, with toy-store mutations showing the suite bears load.

**Tech Stack:** Go 1.27; PostgreSQL (oldest and newest supported) through the testcontainers helpers; sqlstore, pgxstore, gormstore; `test/admin` with `together`, `raceRounds` and barrier hooks; mockgen.

**Spec:**
- `openspec/changes/admin-write-guards/specs/security-administration/spec.md`
- `openspec/changes/admin-write-guards/specs/default-identity-store/spec.md`
- `openspec/changes/admin-write-guards/design.md`: D1–D8, the Decided list and the failure table.

## Global Constraints

- **Off by default.** Without `WithWriteGuards()` no extra statement runs and behaviour is today's.
- **Actor:** a principal with an id is judged; else a system actor (`admin.IsSystemActor`) is not judged by `super-actor`/`self`; else `admin.ErrNoActor`, before anything is written.
- **`super-actor`:** `strings.TrimSpace(principal.ActiveRole) != ""` and `scrty_roles.super_role` of the role whose stored name equals it **exactly**, read under a row lock in the write's transaction. No row, or a name the driver cannot bind (NUL, invalid UTF-8), is `super-actor`. A storage error fails the write unjudged.
- **Judged writes:** every method of `UserStore`, `ImportStore`, `RoleStore`, `GrantStore`, `AssignmentStore`, `GroupStore`, `OrganizationStore`, except `PurgeUsernameReservations`. Identity-port writes get last-super only.
- **Order:** `super-actor`, then `self`, both before existence and version.
- **`self`:** update, active flag, delete, password set, assignment writes, `ImportUser`; ids compared canonically.
- **Last super:** holder = active, undeleted user whose first primary assignment in force has a non-blank role with `a.super_role`. Applies to every call, system actor and identity port included. No holder before: not blocked, logged. Refusal: `admin.LastSuperHolderError()`, text `admin: the change would remove the last super-role holder`, wraps `ErrLastHolder`.
- **Locks:** advisory keys in key order, only for holder-removing writes; then role rows in `ORDER BY name`, each once, `FOR UPDATE` if written else `FOR SHARE`.
- **Errors:** `ErrEscalation`, `EscalationError{Rule}`, `RuleSuperActor = "super-actor"`, `RuleSelf = "self"`. Text names the rule only.
- **Reports:** `GuardReport{Enabled bool; Protected []ProtectedPrivilege}` (defensive copy); `NewUsers` refuses guards-on without `TargetChecker`.
- Test-first; the red step fails on an assertion. Git is the main session's job; no discarding git commands.

## Review Focus

1. **An actor whose `ActiveRole` is `" ops "` while `ops` is super.** Expected: `super-actor` (exact match, no trimming of the looked-up name). Row in 2.3 and 3.3.
2. **A super actor deleting a role they do not hold while another write locks it.** Expected: completes or fails stale, never `40P01`. Row in 3.4.
3. **`ImportUser` of a new user (no existing id) by a super actor.** Expected: not `self`, not refused. Row in 3.3.
4. **Clearing the super flag of a role nobody holds as primary.** Expected: allowed. The suite asserts only that it is allowed; whether it skips the advisory lock is an implementation choice (D4 lists clearing a super flag among the changes that can remove a holder). Row in 3.3.
5. **`CheckTarget` with a non-canonical spelling of the actor's own id.** Expected: refused, never allowed: `self`, or `ErrNotFound` where the store accepts only canonical ids (D3). Row in 1.5 and 3.3.

---

### Task 1 (tasks 1.1–1.6): `admin` types, accessors and `CheckTarget`

**Files:** `admin/errors.go`, `admin/actor.go`, `admin/guards.go` (new), `admin/users.go`, `admin/roles.go`, `admin/assignments.go`, their `_test.go` files; mockgen doubles for `GuardReporter`, `TargetChecker`, the password policy.

**Interfaces (produces):**
- `var ErrEscalation`; `type EscalationRule string`; `type EscalationError struct{ Rule EscalationRule }` with `Error()` and `Unwrap() error` (→ `ErrEscalation`); `RuleSuperActor`, `RuleSelf`; `func LastSuperHolderError() error`
- `func IsSystemActor(ctx context.Context) bool`
- `type GuardReport struct{ Enabled bool; Protected []ProtectedPrivilege }`; `type GuardReporter interface{ WriteGuards() GuardReport }` (store port, design D6); `type TargetChecker interface{ CheckTarget(ctx context.Context, user identity.UserID) error }`
- `Guards() GuardReport` on every service (Users, Roles, Assignments, Grants, Groups, Organizations, Importer); `(*Users).RevokesSessions() bool`, `(*Users).RevokesGrants() bool`; `(*Users).CheckTarget(ctx, user) error`

- [ ] **Step 1: Write** the six tests named in tasks 1.1–1.6, with Review Focus 5 in `TestUsersCheckTarget`.
- [ ] **Step 2: Run** `go test -run 'TestErrEscalation|TestIsSystemActor|TestServicesReportGuards|TestUsersReportsRevocation|TestUsersCheckTarget|TestUsersSetPasswordChecksTargetFirst' -count=1 ./admin/`. Expect each to FAIL on its assertion (stubs compile).
- [ ] **Step 3: Implement.** `SetPassword` calls `CheckTarget` before the policy only when `Guards().Enabled`.
- [ ] **Step 4: Run** the same command. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(admin): escalation errors, guard reports and target check`.

### Task 2 (tasks 2.1–2.3): statements

**Files:** `internal/pgschema/guards.go` (new), `internal/pgschema` lock-key file and lock-order comment; `test/sqlstore/guard_statements_test.go`.

**Interfaces (produces):**
- `type LockMode` (`LockUpdate` zero value, `LockShare`); `func ActorRoleSuper(lock LockMode) string` — args `($1 role name)`, returns one `bool` row or none.
- `func SuperHoldersExist() string` — args `($1 at timestamptz)`, returns `bool`; reuses the holder statement's assignment order and window.
- `const LastSuperLockClass int32` and the statement `LockLastSuper` (two-key advisory lock, class distinct from the protected-privilege and import classes; taken after every protected-privilege lock and before the import lock)

- [ ] **Step 1: Write** `TestGuardStatements` (table) with the rows in task 2.3 and Review Focus 1.
- [ ] **Step 2: Run** it against stubs returning the opposite: `(cd test && go test -race -count=1 -run TestGuardStatements ./sqlstore/...)`. Expect every row to FAIL.
- [ ] **Step 3: Implement** the statements.
- [ ] **Step 4: Run** the same. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(pgschema): actor-role and super-holder statements`.

### Task 3 (tasks 3.1–3.5): the conformance suite and the toy store

**Files:** `test/admin/guard_fixture.go`, `test/admin/write_guard_suite.go`, `test/admin/write_guard_races.go`, `test/admin/stub_guards.go` (`admin_stub` tag), `test/admin/load_bearing_test.go`.

**Interfaces (produces):**
- `type GuardFixture interface { WithGuards() (Fixture, error) }`, mirroring `ProtectionFixture.WithProtection`; the returned fixture also implements `GuardedFixture` with `HoldRole(ctx context.Context, name string, mode RoleLockMode) (ProtectionHold, error)` and `HoldLastSuper(ctx context.Context) (ProtectionHold, error)`, mirroring `ProtectedFixture.HoldProtection` (`conformance_last_holder.go:32-55`).
- `func RunWriteGuardSuite(t *testing.T, f Fixture)`; fails with `ErrHookUnsupported` before any case when `f` is not a `GuardFixture`.

- [ ] **Step 1 (3.1): Write** `TestGuardSuiteNeedsHook` and `TestConformanceSuiteIgnoresGuardHook`; **run** (FAIL); **implement** the fixture and entry point; **run** (PASS).
- [ ] **Step 2 (3.2–3.3): Write** the sequential cases listed in 3.3, plus Review Focus 1, 3, 4 and 5. List the port write methods with gopls, not grep. **Implement** the toy guards. **Run** `go test -tags admin_stub -run TestAdminSuiteIsLoadBearing/baseline ./test/admin/...` (FAIL before the toy guards, PASS after).
- [ ] **Step 3 (3.4): Write** the four race cases with `together` and `raceRounds`, barriers from 3.1, and Review Focus 2. **Run** against the toy store (PASS).
- [ ] **Step 4 (3.5): Add** the nine mutations named in 3.5. **Run** `go test -tags admin_stub -run TestAdminSuiteIsLoadBearing ./test/admin/...`. Expect every mutation to fail at least one case, and the baseline to pass.
- [ ] **Step 5: Hand back to commit:** `test(admin): write-guard conformance suite`.

### Task 4 (tasks 4.1–4.4): sqlstore

**Files:** `store/sqlstore/options.go`, `store/sqlstore/identity_guards.go` (new), the judged-write path (`atomicallyJudged`, `(*protection).judge`), `store/sqlstore` user/role/assignment/group/organization/import writers; `test/sqlstore` wrappers.

**Interfaces:**
- Consumes: Task 1 ports and errors; Task 2 statements; Task 3 suite.
- Produces: `func WithWriteGuards() Option` (the store's `Option`, `options.go:77`), refused with `ErrConfig` by every constructor but the identity store's; the identity store implements `admin.GuardReporter` and `admin.TargetChecker`.

- [ ] **Step 1 (4.1): Write** `TestWithWriteGuardsOnlyOnIdentityStore` and `TestIdentityStoreReportsGuards`; **run** (FAIL); **implement** the option as a stub that judges nothing; **run** (PASS).
- [ ] **Step 2 (4.2): Add** `TestAdminWriteGuardConformance` (own database) calling `RunWriteGuardSuite`. **Run** `(cd test && go test -race -count=1 -run TestAdminWriteGuardConformance ./sqlstore/...)`. Expect the cases to FAIL on assertions against the stub. **Implement** the six D2–D5 steps listed in 4.2. **Run** with `TestAdminLastHolderConformance` too. Expect PASS.
- [ ] **Step 3 (4.3): Add** `TestAdminLastHolderWithGuardsConformance`; **run**; it must pass only with advisory locks limited to holder-removing writes.
- [ ] **Step 4 (4.4): Write** `TestIdentityStore_WriteGuards` (storage error unjudged; NUL role name is `super-actor`; `ErrIsolationTooStrong` under REPEATABLE READ); **run** (FAIL), fix, **run** (PASS).
- [ ] **Step 5: Hand back to commit:** `feat(sqlstore): write guards`.

### Task 5 (tasks 5.1, 5.2): pgxstore and gormstore — two parallel lanes

- [ ] **Step 1:** pgxstore lane carries Task 4 over, with the three wrappers; verified by the two commands in 5.1.
- [ ] **Step 2:** gormstore lane, after tracing `writeAssignment` callers with gopls; verified by the two commands in 5.2.
- [ ] **Step 3: Hand back to commit** per lane: `feat(pgxstore): write guards`, `feat(gormstore): write guards`.

### Task 6 (task 6.1): documentation

- [ ] **Step 1: Write** the godoc listed in 6.1 and `ExampleWithWriteGuards`.
- [ ] **Step 2: Run** `go test -run Example ./admin/...` and `go vet ./admin/...`. Expect PASS.
- [ ] **Step 3: Hand back to commit:** `docs(admin): write guards`.

### Task 8 (tasks 8.1–8.3): review follow-ups

**Files:** `admin/guards.go`, `admin/users.go`, `admin/roles.go`, `admin/assignments.go`, `admin/grants.go` (and any other service with a pre-read, found with gopls), their `_test.go` files and regenerated `targetchecker_mock_test.go`; `internal/pgschema/guards.go` (an unlocked actor-flag statement); `store/{sqlstore,pgxstore,gormstore}/identity_guards.go` and their `identity_guards_test.go`; `test/{sqlstore,pgxstore,gormstore}/write_guards_test.go`; a new `test/sqlstore/admin_services_guards_test.go`.

**Interfaces:**
- Consumes: Tasks 1–5 (`TargetChecker`, `CheckTarget`, the stores' guarded path, `ActorRoleSuper`).
- Produces:
  - `type TargetChecker interface { CheckTarget(ctx context.Context, user identity.UserID) error; CheckActor(ctx context.Context) error }`
  - `CheckActor`: no actor → `admin.ErrNoActor`; principal → `EscalationError{RuleSuperActor}` unless the stored role of exactly `ActiveRole.Name` has the super flag (no row lock, no holder count; unbindable name → `super-actor`; other storage error → that error); system actor → nil.
  - `pgschema.ActorRoleSuperUnlocked()` (or a `LockNone` mode of `ActorRoleSuper`): `SELECT super_role FROM scrty_roles WHERE name = $1::text`, used by `CheckTarget` and `CheckActor`.
  - Every service constructor (`NewUsers`, `NewRoles`, `NewAssignments`, `NewGrants`, `NewGroups`, `NewOrganizations`, `NewImporter`) returns `ErrConfig` for a store reporting guards on without `TargetChecker`.

- [ ] **Step 1 (8.1): Write** `CheckActor` rows in `TestServicesGuardPreRead` (no actor → `ErrNoActor` before the port is called; port refuses `super-actor` → passed through; system actor → nil; guards off → nil), every-service rows in `TestServicesReportGuards`, and `CheckActor` cases in each store's `TestIdentityStore_WriteGuards` (non-super, look-alike `OPS`, unknown role, NUL name → `super-actor`; super → nil; system actor → nil; no actor → `ErrNoActor`).
- [ ] **Step 2: Run** `go test -run 'TestServicesGuardPreRead|TestServicesReportGuards' -count=1 ./admin/` and the store cases; expect assertion failures against compiling stubs.
- [ ] **Step 3: Implement** `CheckActor` in the port and the three stores; switch `CheckTarget`'s actor read to the unlocked flag statement.
- [ ] **Step 4 (8.2): Write** service tests (mockgen): with an audit sink, a non-super actor deactivating an unknown id and a stale version → `super-actor`, the store's pre-read never called; a super actor renaming or deactivating themselves with a stale version → `self`; a non-super actor updating a role with an audit sink → `super-actor`; a guarded refusal emits no event. Write `TestAdminServicesWithGuards` in `test/sqlstore` over a real guarded store with an audit sink: "Audited service call", "Own email", "Own password" (password history unchanged).
- [ ] **Step 5: Run** them; expect `not found` / `stale update` where `super-actor` / `self` is asserted.
- [ ] **Step 6: Implement**: under `Guards().Enabled`, each pre-reading call runs `CheckTarget(ctx, user)` (user targets) or `CheckActor(ctx)` (role, grant, group and organization targets) before its first read.
- [ ] **Step 7 (8.3): Add** the session store and every other constructor to sqlstore's and gormstore's `TestWithWriteGuardsOnlyOnIdentityStore`; show one row failing when pointed at `NewIdentityStore`, then restore.
- [ ] **Step 8: Run** the commands in tasks 8.1–8.3 plus the scoped verification above. Expect PASS.
- [ ] **Step 9: Hand back to commit:** `fix(admin): judge before service pre-reads under the guards`.

### Task 7 (task 7.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`, then `make check` and `make spec-check`. Expect PASS, with the output read after the last edit.
