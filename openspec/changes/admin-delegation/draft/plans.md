# Admin Write Guards Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** an identity store built with `WithWriteGuards()` judges every administrative read and write made under a principal, inside its own transaction, against the rules in design.md D4. A refusal is `admin.EscalationError{Rule}`, or `admin.ErrNotFound` for scope, and changes nothing.

**Architecture:**
- The existing judged-write path (`atomicallyJudged` → `(*protection).judge`) is extended. After the last-holder locks it:
  1. loads the actor's active-role privileges in the transaction;
  2. runs the before checks;
  3. writes;
  4. runs the after checks.
- Scoped reads use one statement with the organization as a condition.
- `admin` gains the error, the constants, the report and check ports, and accessors.

**Tech Stack:** Go 1.27; PostgreSQL 15 and 18 through the testcontainers helpers; sqlstore, pgxstore and gormstore; `test/admin` with its `together`, `raceRounds` and barrier helpers; mockgen.

**Spec:**
- `openspec/changes/admin-write-guards/specs/security-administration/spec.md`
- `openspec/changes/admin-write-guards/specs/default-identity-store/spec.md`
- `openspec/changes/admin-write-guards/design.md`: D1–D10, the failure table, and *Decisions awaiting confirmation*.

## Global Constraints

- **Off by default.** Without `WithWriteGuards()` no extra statement runs, and behaviour is byte-for-byte today's.
- **Only principal calls are judged.** The actor is `identity.PrincipalFromContext(ctx)`. A system actor (`admin.WithSystemActor`) is never judged.
- **What the actor holds:** the grants of `principal.ActiveRole`, read in the write's transaction. A super active role holds everything at `all`. A nil or blank active role holds nothing.
- **What the target holds:** the union of every assignment in force at `$at` (store clock), primary or not. Any super assignment makes the target super.
- **Scope order:** `all` covers `own`. An empty scope reads as `all`. Names fold with the existing `asciiFold*` SQL.
- **Error text** names the rule only, never a user, role holder or value.
- **Scope refusal** is `admin.ErrNotFound`, from the same single statement as an unknown id.
- **Lock order** is unchanged from `admin-last-holder`. `AddAssignment` and `SetPrimary` add `FOR SHARE` on the role row, in the role-row position.
- **Test-first:** the red step fails on an assertion, never on compilation.
- **Git is the main session's job.** Dispatches do not commit or run discarding git commands.
- **Prerequisite:** the design's "awaiting confirmation" rows are confirmed before Task 3.

## Review Focus

1. **A target who holds the same privilege twice, at `own` through one role and `all` through another.** Expected: judged at `all`. Test row in 2.4 and 3.2.
2. **An actor whose `ActiveRole` names a role that no longer exists in the store.** Expected: holds nothing, so `privilege` refuses. Never a storage error that reads as success. Test row in 3.2.
3. **`ReplaceGrants` that only removes privileges.** Expected: never refused by the `grants` holder check. Removal makes holders weaker; last holder still applies. Test row in 3.2.
4. **An own-scoped actor's `UpdateUser` that names their own organization explicitly.** Expected: no `move` refusal, because the organization did not change. Test row in 3.2.
5. **A guarded write inside a caller's READ COMMITTED transaction, after other statements.** Expected: judged correctly, with the locks taken as the savepoint's first statements. Test row in 4.3.

---

### Task 1 (tasks 1.1–1.5): `admin` types, accessors and `CheckTarget`

**Files:**
- Modify: `admin/errors.go`, `admin/records.go`, `admin/ports.go`, `admin/users.go`, `admin/users_options.go`, and each service file (`roles.go`, `grants.go`, `assignments.go`, `groups.go`, `organizations.go`) for `Guards()`.
- Create: `admin/resources.go`.
- Test: `admin/errors_test.go`, `admin/resources_test.go`, `admin/guards_test.go`, `admin/users_test.go`.

**Interfaces (produces):**
- `var ErrEscalation = errors.New("admin: the change exceeds what the actor may do")`
- `type EscalationError struct{ Rule string }`, with `Error()` and `Unwrap() error` (returning `ErrEscalation`)
- Rule constants: `RulePrivilege="privilege"`, `RuleSelf="self"`, `RuleTarget="target"`, `RuleSuperRole="super-role"`, `RuleGrants="grants"`, `RuleValidity="validity"`, `RuleTenant="tenant"`, `RuleMove="move"`, `RuleOrganization="organization"`, `RuleNoOrganization="no-organization"`
- Group and resources: `Group="scrty"`, `ResourceUsers="admin.users"`, `ResourceRoles="admin.roles"`, `ResourceAssignments="admin.assignments"`, `ResourceSessions="admin.sessions"`
- Privileges: `PrivilegeRead="read"`, `PrivilegeWrite="write"`, `PrivilegeDelete="delete"`, `PrivilegeMove="move"`, `PrivilegeForceDelete="force-delete"`
- `type GuardReport struct{ Enabled bool; Protected []ProtectedPrivilege }`
- `type GuardReporter interface{ WriteGuards() GuardReport }`
- `type TargetChecker interface{ CheckTarget(ctx context.Context, id identity.UserID) error }`
- `func (*Users|*Roles|*Grants|*Assignments|*Groups|*Organizations) Guards() GuardReport`
- `func (u *Users) RevokesSessions() bool`, `func (u *Users) RevokesGrants() bool`
- `func (u *Users) CheckTarget(ctx context.Context, id identity.UserID) error`

- [ ] **Step 1: Write the failing tests**
  - `TestErrEscalation`:
    - `errors.Is(EscalationError{RuleTarget}, ErrEscalation)`;
    - `!errors.Is(…, X)` for every other reason, `ErrLastHolder` and `ErrConfig` included;
    - `Error()` contains `target`.
  - `TestAdministrationResources` pins each constant's value.
  - `TestServicesReportGuards` (table, mockgen `GuardReporter`): a reporting store passes through `Enabled` and `Protected` (a copy, so mutating it does not change the store's). A non-reporting store gives `GuardReport{}`.
  - `TestUsersReportsRevocation` (table): none, sessions, grants, both.
  - `TestUsersCheckTarget` (table): no port → nil; allow → nil; `EscalationError{RuleTarget}` passed; `ErrNotFound` passed; a storage error wrapped and matching no admin reason.
- [ ] **Step 2: Run** `go test -run 'TestErrEscalation|TestAdministrationResources|TestServicesReportGuards|TestUsersReportsRevocation|TestUsersCheckTarget' -count=1 ./admin/`. Expect assertion failures against compiling stubs.
- [ ] **Step 3: Implement** the interfaces above. Add `//go:generate` mockgen directives for `GuardReporter` and `TargetChecker`, per `use-mockgen`.
- [ ] **Step 4: Run** the same command. Expect PASS. Then `go vet ./admin/...`.
- [ ] **Step 5: Hand back to the main session to commit:** `feat(admin): escalation error, admin resource names, guard report and target check`.

### Task 2 (tasks 2.1–2.4): `internal/pgschema` statements

**Files:**
- Create: `internal/pgschema/admin_guards.go`.
- Modify: the lock-order comment in `internal/pgschema/admin_holders.go`.
- Test: `test/sqlstore/guard_statements_test.go` (it needs PostgreSQL).

**Interfaces (produces):**
- `const ActorPrivileges`: `$1` role. It returns rows `(group_f, resource_f, privilege_f, scope)` for granted rows, folded, with the scope normalized to `all|own`, plus one row `('*','*','*','all')` when the role is super.
- `const TargetExceeds`: `$1` at, `$2` user id, `$3` actor role name, `$4` actor super flag. It returns one `bool`: exists an in-force assignment of the user that is super while `$4` is false, or grants `(g,r,p,scope)` not covered by the actor role's rows.
- `const RoleHolderExceeds`: `$1` at, `$2` role, `$3` actor role, `$4` actor super. It returns one `bool` over every live holder of `$2`.
- `const AdminUserByIDInOrganization`: the same columns as `AdminUserByID`, plus `AND organization_id = $2`.
- `const LockRoleShared`: `SELECT 1 FROM scrty_roles WHERE name = $1 FOR SHARE`.

- [ ] **Step 1: Write `TestGuardStatements`** (table) against a schema fixture. Assert the boolean or row result for:
  - own versus all;
  - a non-primary assignment;
  - a future-dated assignment (not counted);
  - an expired assignment (not counted);
  - a super target versus a non-super actor;
  - a super actor;
  - `"Update\t"` folding to `update`;
  - `"Ｕpdate"` not folding;
  - Review Focus 1 (the same privilege at own and all).
- [ ] **Step 2: Run** `(cd test && go test -count=1 -run TestGuardStatements ./sqlstore/...)`. Expect FAIL against constants that return false or no rows.
- [ ] **Step 3: Implement** the statements from the existing `asciiFold*` expressions. Validity follows `admin-last-holder` D2: start inclusive, end exclusive.
- [ ] **Step 4: Run** the same command. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(pgschema): statements for the admin write guards`.

### Task 3 (tasks 3.1–3.4): the write-guard conformance suite

**Files:**
- Create: `test/admin/conformance_write_guards.go`.
- Modify: `test/internal/adminfix/protection.go` (add `WithGuards`), `test/admin/conformance_guard_test.go` (mutations), `test/admin/toystore_*` (toy guards).

**Interfaces:**
- Produces:
  - `func RunWriteGuardSuite(t *testing.T, newFixture Factory)`
  - `type GuardFixture interface{ WithGuards(t *testing.T) GuardedFixture }`
  - `GuardedFixture` adds `HoldRoleRow(t, role string) (release func())` as the race barrier, and `AsPrincipal(ctx, p *identity.Principal) context.Context`.
- Consumes: Task 1's constants and errors.

- [ ] **Step 1: Write the cases.** One subtest per D4 rule row and per spec scenario, plus Review Focus 2, 3 and 4. Also:
  - "system actor not judged";
  - "guards off judges nothing";
  - `CheckTarget`;
  - the race `AssignmentVersusReplaceGrants`, 50 `raceRounds`, asserting one of the two serial outcomes;
  - toy mutations `defectGuardOutsideTx`, `defectNoAfterCheck`, `defectPrimaryOnlyTarget` and `defectUnionActor`, each listed in `TestAdminSuiteIsLoadBearing` with the case it must fail.
- [ ] **Step 2: Run red:**
  - `go test -tags admin_stub -run 'TestGuardSuiteNeedsHook|TestAdminSuiteIsLoadBearing' ./test/admin/...`. Expect the hook-unsupported failure, and each mutation caught once the toy implements guards.
  - `(cd test && go test -count=1 -run TestAdminWriteGuardConformance ./sqlstore/...)` with the wrapper added. Expect every case to fail on its assertion.
- [ ] **Step 3: Implement** the toy store's reference guards, enough for the load-bearing check to pass.
- [ ] **Step 4: Run** the toy suite. Expect PASS. The sqlstore wrapper stays red until Task 4.
- [ ] **Step 5: Hand back to commit:** `test(admin): write-guard conformance suite`.

### Task 4 (tasks 4.1–4.3): sqlstore

**Files:**
- Modify: `store/sqlstore/options.go`, `store/sqlstore/protected.go` (extend `judge`, or add `guard.go`), `store/sqlstore/admin_users.go`, `store/sqlstore/admin_roles.go`, `store/sqlstore/identity.go`.
- Create: `store/sqlstore/guard.go`.
- Test: `test/sqlstore/admin_test.go` (`TestAdminWriteGuardConformance`, on a database of its own), `test/sqlstore/write_guards_test.go` (`TestIdentityStore_WriteGuards`).

**Interfaces (produces):**
- `func WithWriteGuards() Option` (identity-only kind)
- `func (s *IdentityStore) WriteGuards() admin.GuardReport`
- `func (s *IdentityStore) CheckTarget(ctx context.Context, id identity.UserID) error`
- Internally, `judge` takes a `guardCall{op string; resource, privilege string; target identity.UserID; role string; change any}` built at each call site. Every user write becomes judged when the guards are on.

- [ ] **Step 1: Add** `TestWithWriteGuardsOnlyOnIdentityStore`, `TestIdentityStoreReportsGuards` and `TestIdentityStore_WriteGuards`. The last covers:
  - a storage error loading the actor → the write refused, nothing written;
  - `ErrIsolationTooStrong` under REPEATABLE READ;
  - the same single statement for an unknown and an out-of-scope id, recorded by a harness statement hook;
  - Review Focus 5.
- [ ] **Step 2: Run** `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards' ./sqlstore/...)`. Expect FAIL.
- [ ] **Step 3: Implement** the option, report and `CheckTarget`. Then the D4 ordering inside `judge`, and the call sites:
  - `UpdateUser`, `SetActive`, `DeleteUser` and `SetPassword` judged when guards are on;
  - `CreateUser` (`organization`);
  - role writes;
  - assignment writes with `LockRoleShared`.

  Scope `ListUsers`, `CountUsers`, `GetUser` and role user counts.
- [ ] **Step 4: Run** the Step 2 command and `go test -race -count=1 ./store/sqlstore/...`. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(sqlstore): admin write guards`.

### Task 5 (tasks 5.1, 5.2): pgxstore and gormstore, as two parallel lanes

**Files:** the same set in `store/pgxstore/` or `store/gormstore/`, plus `test/<store>/admin_test.go` and `test/<store>/write_guards_test.go`. The gorm lane first traces the `writeAssignment` callers (`store/gormstore/admin_roles.go:680`) with gopls.

**Interfaces:** the same exported names as Task 4.

- [ ] **Step 1: Add** the wrappers `TestAdminWriteGuardConformance` and `TestIdentityStore_WriteGuards` to the store's test package.
- [ ] **Step 2: Run** `(cd test && go test -race -count=1 -run 'TestAdminWriteGuardConformance|TestIdentityStore_WriteGuards' ./<store>/...)`. Expect FAIL.
- [ ] **Step 3: Implement**, mirroring Task 4.
- [ ] **Step 4: Run** the Step 2 command and `(cd store/<store> && go test -race -count=1 ./...)`. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `feat(<store>): admin write guards`.

### Task 6 (task 6.1): documentation

**Files:** `admin/doc.go`, the option godoc in each store, and `admin/example_guards_test.go` (`ExampleWithWriteGuards`).

- [ ] **Step 1: Write the `Example`.** It builds a catalogue with the `scrty` admin resources and an identity store with the guards, and prints `Guards().Enabled` (`// Output: true`).
- [ ] **Step 2: Run** `go test -run Example ./admin/`. It fails until the wiring exists.
- [ ] **Step 3: Write the godoc** per task 6.1.
- [ ] **Step 4: Run** `go test -run Example ./admin/` and `go vet ./admin/...`. Expect PASS.
- [ ] **Step 5: Hand back to commit:** `docs(admin): write guards`.

### Task 7 (task 7.1): integration gate (main session)

- [ ] **Step 1: Run** every scoped command in `tasks.md`. Expect PASS.
- [ ] **Step 2: Run** `make check` and `make spec-check`. Expect PASS, with the output read after the last code edit.
