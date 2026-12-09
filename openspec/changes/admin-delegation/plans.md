# Admin Delegation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a guarded identity store, and optionally the admin endpoints, serve non-super administrators within the `scrty` administration privileges their active role grants, under the target, grants, super-role, validity, tenant and organization-scope rules, recording every delegated change and refusal.

**Architecture:**
- `admin` defines the names, the `Call` table, the call mark, the organizations memo, the ports, the errors and the event fields.
- `internal/delegation` holds the rules as pure functions.
- `internal/pgschema` adds scoped statements and leaves the existing ones byte-identical.
- Each store runs a refuse-only pre-check before its locks, then the authoritative judgement inside the guarded transaction, with the holder check last.
- `httpsec` asks the store through `admin.Users.CheckCall`.
- `test/admin`'s `RunDelegationSuite` and its toy-store mutations are the red step for every store.

**Tech Stack:** Go 1.27 workspace; PostgreSQL through database/sql (sqlstore), pgx (pgxstore) and gorm (gormstore); testcontainers (test module only); mockgen.

**Spec:** `openspec/changes/admin-delegation/`: `proposal.md`, `design.md` (D1–D11), the four spec deltas, and `tasks.md`. Plan tasks are numbered on their own. Each one names the `tasks.md` items it covers.

## Global Constraints

- **Delegation off changes nothing.** Existing statement texts stay byte-identical, no new statement runs, and every existing test passes.
- **Names** (D2):
  - group `scrty`;
  - resources `admin.users`, `admin.roles`, `admin.assignments`, `admin.sessions`;
  - privileges `read`, `write`, `delete`, `move`, `force-delete`, `reset-password`.
- **Rules:** `privilege`, `target`, `grants`, `super-role`, `validity`, `tenant`, `organization`, `no-organization`, `move` (D5).
- **The gate** checks each mapped call's privilege at any scope. User deletion maps to two calls (D2, D8).
- **What the actor holds** (D3):
  - granted rows only, names folded, scopes exact;
  - an undefined scope is never held;
  - nothing at all unless the actor is active, not deleted, and has an in-force assignment of the active role.
- **What a target holds** (D4): every assignment not yet ended, in any state, dangling assignments included. Administrators and super holders are beyond every non-super actor.
- **Organizations** (D6):
  - the default is the actor's stored organization;
  - a consumer hook is memoized per service call;
  - `MaxDelegatedOrganizations = 1024`;
  - `DelegatedOrganizationsError` has the fixed text `admin: the actor's organizations could not be decided`, has no `Unwrap`, and is recognised first by `httpsec`'s `lookup`;
  - a done context returns `ctx.Err()`;
  - other failures are held and raised only for an own-scoped actor on a call that uses the set.
- **Scoped lists and counts** use separate texts with an unconditional `= ANY($n)`. Single-row loads use `(NOT $scoped OR … = ANY($orgs))`. An empty or NULL set matches nothing (D7).
- **No new lock.** Checks and reads run unlocked, in `REPEATABLE READ READ ONLY` on their own, or in the caller's transaction (D3, D9).
- **Events**, with delegation on only: `ActorRole` and `ActorScope` on change events, reported by the store through `admin.ReportBasis`; and `AdminChangeRefused` for a refused service call (D11).
- **Project rules bind every dispatch:**
  - test-first, `table-test`, `use-mockgen`, `use-testcontainers`;
  - `library-design.md`, `defensive-coding.md`, `defect-claims.md`;
  - never read, copy or cite `.claude/.legacy`;
  - never edit `openspec/`;
  - never run a git command that discards work.

## Review Focus

1. **An offboarded actor whose session survives** (deactivated, deleted, moved, unassigned) holds nothing on the next call. Pinned by the 5.2 offboarding cases and 4.2's actor rows.
2. **A super actor while the hook fails** succeeds. Pinned in 5.2.
3. **A user with no organization** is out of every set. Pinned in 4.2 and in the spec scenario "User with no organization".
4. **A scoped list on a connection whose cached plan is generic** still uses the index. Pinned in 4.2 (`TestScopedListUsesIndexUnderGenericPlan`).
5. **A consumer audit sink that reads through the call's context** is judged as itself, never as the call. Pinned in 2.3 and 5.2.

---

## File structure

| Path | Responsibility | Dispatch |
|---|---|---|
| `admin/delegation.go`, `admin/call_mark.go`, `admin/delegated_organizations.go` (new); `admin/errors.go`; tests in `admin/delegation_test.go`, `admin/delegated_organizations_test.go`, `admin/guards_test.go` | names, `Call`, mark, memo, rules, hook types | 1 |
| `admin/guards.go`, `users.go`, `roles.go`, `assignments.go`, `grants.go`, `groups.go`, `organizations.go`, `importer.go`, `events.go`, `audit.go`, `doc.go`, mocks; `event/event.go`; tests in `admin/guards_test.go`, `admin/users_check_test.go`, `admin/guards_preread_test.go`, `admin/events_test.go` | port, checks, pre-reads, recording | 2 |
| `internal/delegation/*` (new) | pure rules | 3 |
| `internal/pgschema/delegation.go` (new); `test/sqlstore/delegation_statements_test.go`, `test/sqlstore/delegation_bench_test.go` | statements, statement tests, benchmark | 4 |
| `test/admin/{guard_fixture.go,conformance_delegation.go,toystore_guards_test.go}` | suite, hook, mutations | 5 |
| `store/sqlstore/{options.go,identity.go,identity_guards.go,identity_delegation.go,admin_users.go,admin_roles.go}`; `test/sqlstore/admin_test.go` | sqlstore | 6 |
| the same files in `store/pgxstore`, `test/pgxstore` | pgxstore | 7a |
| the same files in `store/gormstore`, `test/gormstore` | gormstore | 7b |
| `httpsec/{admin.go,admin_options.go,admin_construction.go,admin_gate.go,admin_handlers.go,admin_sessions.go,admin_password_reset.go,errors.go}`; `httpsec/prblmsec/mapper.go` | endpoints, status mapping, problems | 8 |
| `test/admin_endpoints_adapters_test.go`; `httpsec` godoc | parity, docs | 9 |
| `test/admin_e2e_test.go` | end to end | 10 |

## Dispatch order, models and verification

| # | Tasks | After | Model (reason) | Reviewer |
|---|---|---|---|---|
| 1 | 1.1–1.4 | — | Sonnet (signatures and tests given) | Sonnet |
| 2 | 2.1–2.6 | 1 | Opus (refusal routing, mark stripping, event contract) | Opus |
| 3 | 3.1–3.4 | 2 | Opus (security refusal logic, first time) | Opus |
| 4 | 4.1–4.3 | 2, 3 | Opus (refusal SQL, plan shapes, benchmark) | Opus |
| 5 | 5.1–5.4 | 2, 3 | Opus (races, statement counting, mutations) | Opus |
| 6 | 6.1–6.3 | 4, 5 | Opus (pre-check and guarded ordering) | Opus |
| 7a, 7b | 7.x, 8.x | 6 | Sonnet each (lane 6's pattern; escalate on a race failure) | Opus |
| 8 | 9.1–9.4 | 2 | Opus (security gate, status mapping) | Opus |
| 9 | 9.5–9.6 | 7a, 7b, 8 | Sonnet | Sonnet |
| 10 | 10.1 | 9 | Sonnet | Sonnet |
| — | 10.2, 10.3 | 10 | main session; Opus whole-branch reviewer | — |

**Ordering.**
- 3 waits for 2, because it compiles against `admin`.
- 4 and 5 run in parallel after 2 and 3. They own disjoint files.
- 8 runs in parallel with 4 and 5. While 4 or 5 is open, it verifies only `./httpsec/...` and the `prblmsec`, `fibersec` and `ginsec` modules, then the full set once 4 and 5 land.
- 7a and 7b run in parallel.

**Scoped commands** (see the top of `tasks.md`):
- dispatch 2: the `event` set, because it changes `event`;
- dispatches 1 and 4: the `admin`/`pgschema` set;
- dispatch 3: `./internal/delegation/...`;
- dispatch 5: the `admin_stub` run and `(cd test && go test -race -count=1 ./admin/...)`;
- dispatches 6 and 7: the `admin`/`pgschema` set restricted to the store's own module and its dependents. For sqlstore that is the root set plus the test-module set;
- dispatch 8: as above;
- dispatches 9 and 10: the test-module set;
- every dispatch: `go vet` and `gofmt -l` over the touched packages.

---

### Task 1: Names, call table, mark and hook types (tasks 1.1–1.4)

**Interfaces, produced:**

```go
const Group = "scrty"
const ( ResourceUsers = "admin.users"; ResourceRoles = "admin.roles"; ResourceAssignments = "admin.assignments"; ResourceSessions = "admin.sessions" )
const ( PrivilegeNameRead = "read"; PrivilegeNameWrite = "write"; PrivilegeNameDelete = "delete"
        PrivilegeNameMove = "move"; PrivilegeNameForceDelete = "force-delete"; PrivilegeNameResetPassword = "reset-password" )
type Call int
const ( CallUnknown Call = iota; CallListUsers; CallCountUsers; CallGetUser; CallCheckTarget;
        CallCreateUser; CallUpdateUser; CallSetActive; CallSetPassword; CallDeleteUser;
        CallListRoles; CallGetRole; CallGetGrants; CallCreateRole; CallUpdateRole; CallReplaceGrants; CallDeleteRole;
        CallListAssignments; CallAddAssignment; CallRemoveAssignment; CallSetPrimary;
        CallListSessions; CallResetPassword; callEnd )
func (c Call) String() string
func (c Call) Requirement() (resource, privilege string, ok bool)
func (c Call) NeedsAllScope() bool
func (c Call) MoveOnOrganizationChange() bool
func (c Call) ForceDeleteWhenForced() bool
func (c Call) UsesOrganizations() bool
func (c Call) HandsOverAccount() bool
type CallTarget struct{ User identity.UserID; Role string }
func CallFrom(ctx context.Context) (Call, CallTarget, bool)
func ReportBasis(ctx context.Context, role, scope string)
var ErrOrganizationsReentered = errors.New("admin: the organizations hook read the store it is deciding for")
func CatalogueResources() []authorize.CatalogueResource
const ( RulePrivilege EscalationRule = "privilege"; RuleTarget EscalationRule = "target"; RuleGrants EscalationRule = "grants"
        RuleSuperRole EscalationRule = "super-role"; RuleValidity EscalationRule = "validity"; RuleTenant EscalationRule = "tenant"
        RuleOrganization EscalationRule = "organization"; RuleNoOrganization EscalationRule = "no-organization"; RuleMove EscalationRule = "move" )
type DelegatedOrganizationsFunc func(ctx context.Context, actor *identity.Principal) ([]string, error)
const MaxDelegatedOrganizations = 1024
func NewDelegatedOrganizationsError(ctx context.Context, logger *slog.Logger, cause error) *DelegatedOrganizationsError
func MemoizedOrganizations(ctx context.Context, compute func() ([]string, error)) ([]string, error)
// unexported: withCall(ctx, c, target), withoutCall(ctx), withMemo(ctx)
```

- [ ] **Step 1: Write the failing tests** named in 1.1–1.4, against stubs that return zero values.
- [ ] **Step 2: Run** `go test -run 'TestCall|TestCatalogueResources|TestErrEscalation|TestDelegatedOrganizationsErrorMatchesNoReason|TestMemoizedOrganizations|TestReportBasis' -count=1 ./admin/`. Expected: FAIL on assertions.
- [ ] **Step 3: Implement** the declarations above.
- [ ] **Step 4: Run** the `admin` set. Expected: PASS.

### Task 2: Port, checks, pre-reads, recording (tasks 2.1–2.6)

**Interfaces.** Consumes Task 1. Produces:

```go
// GuardReport gains: Delegation bool
type DelegationChecker interface {
    CheckCall(ctx context.Context, c Call) error
    CheckCallTarget(ctx context.Context, c Call, user identity.UserID) error
}
func (u *Users) CheckCall(ctx context.Context, c Call) error
func (u *Users) CheckCallTarget(ctx context.Context, c Call, user identity.UserID) error
// event.Event gains ActorRole, ActorScope string; const event.AdminChangeRefused = "scrty_admin_change_refused"
// admin.Change gains ActorRole, ActorScope string
// the store reports the basis with admin.ReportBasis; the services read it from the call memo
```

- [ ] **Step 1: Write the failing tests** named in 2.1–2.5. They use mockgen doubles, with `Times(0)` assertions after refusals, and assert that consumer ports receive unmarked contexts.
- [ ] **Step 2: Run** `go test -run 'TestServicesReportGuards|TestUsersCheckCall|TestPreReadsAskTheirCall|TestChangeEventsCarryBasis|TestServicesRecordRefusals' -count=1 ./admin/`. Expected: FAIL on assertions.
- [ ] **Step 3: Implement.**
  - Rename `requireTargetChecker` to `requireGuardPorts` and update every caller.
  - The helpers take a `Call`.
  - Each service method sets its mark and memo, and strips them before calling a port.
  - `emit` and `change()` copy the basis.
  - The refusal path emits `AdminChangeRefused`.
- [ ] **Step 4: Write the docs (2.6).** Then run the `event` set. Expected: PASS.

### Task 3: Pure rules (tasks 3.1–3.4)

**Interfaces.** Consumes Task 1 and `admin.Grant`. Produces:

```go
func Holds(actor []admin.Grant, group, resource, privilege string, scope identity.Scope) bool
type ActorInput struct { Call admin.Call; Actor []admin.Grant; Forced bool; UsesOrganizations bool; Organizations []string; OrganizationsErr error }
func JudgeActor(in ActorInput) error
type TargetFacts struct { ID identity.UserID; Grants []admin.Grant; Super, Administrator, HasAssignments bool; Ends time.Time }
type RoleFacts struct { Grants []admin.Grant; SuperBefore, SuperAfter bool }
type ChangeInput struct {
    Call admin.Call; ActorID identity.UserID; Actor []admin.Grant; ActorEnds time.Time
    Organizations []string; Target *TargetFacts; Role *RoleFacts; AssignmentEnds time.Time
    NamedOrganization *string; OrganizationChanges, HandsOver bool
}
func JudgeChange(in ChangeInput) (placeIn string, err error)
type HoldersFacts struct { Beyond, HasHolders, AdministersBefore, AdministersAfter bool }
func JudgeHolders(in HoldersFacts) error
func NormalizeOrganizations(ctx context.Context, ids []string, valid func(string) bool) ([]string, error)
```

A zero `time.Time` means open-ended throughout.

- [ ] **Step 1: Write the failing tests** named in 3.1–3.4.
- [ ] **Step 2: Run** `go test -run 'TestHolds|TestJudgeActor|TestJudgeChange|TestJudgeHolders|TestNormalizeOrganizations' -count=1 ./internal/delegation/`. Expected: FAIL on assertions.
- [ ] **Step 3: Implement**, in D5's order, returning on the first refusal.
- [ ] **Step 4: Run** `./internal/delegation/...`. Expected: PASS.

### Task 4: Statements, statement tests, benchmark (tasks 4.1–4.3)

**Interfaces.** Produces the `pgschema` constants:
- `ActorAssignment` (`$1` user, `$2` role, `$3` at), which returns `ends`, `organization_id`, or no row;
- `RoleGrants` (`$1` role);
- `TargetGrants` (`$1` user, `$2` at), which returns grant rows plus `super`, `administrator`, `ends`;
- `HoldersBeyond` (`$1` role, `$2` at, `$3..$6` folded `text[]` arrays of group, resource, privilege, scope);
- `AdminUserByIDScoped`, `LockAdminUserScoped`, `AssignmentsOfUserScoped` (`$1` id, `$2` boolean scoped, `$3` `uuid[]`);
- `ListAdminUsersScoped` and `CountAdminUsersScoped`, which take the existing filter's parameters plus `$orgs` after them;
- `ListAdminRolesScoped` and `AdminRoleByNameScoped`, with `$orgs` first, or NULL with `$scopeAll` for user read at `all`, or a constant 0 when the actor lacks user read. The exact positions are fixed by the dispatch and stated in the statement godoc.

Existing constants are unchanged.

- [ ] **Step 1: Write the failing tests** named in 4.2, against valid stub SQL that returns no rows. Record the existing statement texts for the **pin**.
- [ ] **Step 2: Run** `(cd test && go test -run 'TestDelegationStatements|TestDelegationComparisonGrid|TestScopedListUsesIndexUnderGenericPlan' -count=1 ./sqlstore/)`. Expected: FAIL on the first assertion.
- [ ] **Step 3: Implement** the statements, reusing the package's ASCII-fold fragments.
- [ ] **Step 4: Run** the `admin`/`pgschema` set, then the benchmark of 4.3. Report the p50, and stop for a decision if it exceeds 50 ms.

### Task 5: Conformance (tasks 5.1–5.4)

**Interfaces.** Produces `func RunDelegationSuite(t *testing.T, fixture Fixture)` and `type DelegationFixture interface { WithDelegation(orgs admin.DelegatedOrganizationsFunc) (Fixture, error) }`. The returned fixture must be a `GuardedFixture`. Case names follow `Delegation/<Requirement>/<Scenario>`. The statement-counting cases use the fixture's existing statement log when one is available, and a `DBTX` wrapper in the toy store.

- [ ] **Step 1: Write the failing tests** named in 5.1–5.4.
- [ ] **Step 2: Run** `go test -tags admin_stub -run 'TestDelegationSuiteNeedsHook|TestWriteGuardSuiteIgnoresDelegation|TestDelegationSuiteCatchesDefects' -count=1 ./test/admin/`. Expected: FAIL.
- [ ] **Step 3: Implement** the toy-store delegation and the variants.
- [ ] **Step 4: Run** the `admin_stub` run and `(cd test && go test -race -count=1 ./admin/...)`. Expected: PASS, with each variant failing exactly its case.

### Task 6: sqlstore (tasks 6.1–6.3)

**Interfaces.** Produces `WithDelegation() Option` and `WithDelegatedOrganizations(fn admin.DelegatedOrganizationsFunc) Option`. The store implements `admin.DelegationChecker`.

- [ ] **Step 1: Write the failing tests:** `TestIdentityStoreDelegationOptions`, `TestAdminDelegationConformance` and `TestDelegationCheckInReadOnlyTx`.
- [ ] **Step 2: Run** the 6.1 and 6.2 commands. Expected: FAIL on assertions.
- [ ] **Step 3: Implement** `judged` in D5's order:
  1. the hook through the memo, recovering a panic;
  2. the unlocked pre-check, which only refuses;
  3. the locks;
  4. the authoritative judgement;
  5. the holder check, last;
  6. the write;
  7. the after-checks;
  8. the basis, reported back for events.

  Reads and checks run unlocked, in `REPEATABLE READ READ ONLY` on their own, or in the caller's transaction when there is one. A call mark is honoured only for the call's own reads and target. The hook gets a stripped, deciding context.
- [ ] **Step 4: Run** dispatch 6's commands. Expected: PASS, the super-only cases included.

### Task 7: pgxstore and gormstore (tasks 7.x, 8.x)

These mirror Task 6 file for file in their own modules, with the commands of `tasks.md` 7.1–8.2.

### Task 8: Endpoint gate and status mapping (tasks 9.1–9.4)

**Interfaces.** Consumes Task 2. Produces `WithAdminDelegation() AdminOption` and the unexported `adminDelegatedCalls map[string][]admin.Call`.

- [ ] **Step 1: Write the failing tests** named in 9.1–9.4.
- [ ] **Step 2: Run** `go test -run 'TestAdminDelegationConstruction|TestAdminDelegatedGate|TestAdminDelegatedCallsCoverEveryOperation|TestAdminCheckOrder|TestAdminSessionsDelegated|TestAdminPasswordResetDelegated|TestAdminDeniedCauses|TestStatusForErrorDelegatedOrganizations' -count=1 ./httpsec/` and `(cd httpsec/prblmsec && go test -run TestAdminEscalationRuleMember -count=1 ./...)`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - Regenerate the mocks.
  - Under delegation, `judge` calls `CheckCall` once per mapped call.
  - `lookup` recognises the organizations error before any `As`.
  - Widen `escalationOf` and the `prblmsec` allow-list.
- [ ] **Step 4: Run** dispatch 8's commands. Expected: PASS.

### Task 9: Parity and docs (tasks 9.5–9.6)

Add the rows to `TestAdminEndpointsAdapters`: red, then green with `(cd test && go test -run TestAdminEndpointsAdapters -count=1 .)`. Then write the godoc.

### Task 10: End to end (task 10.1)

`TestAdminDelegationEndToEnd`, with the setup in 10.1. It is red against a server without `WithAdminDelegation`, where every delegated call answers 403 `super-actor`, and green with it.

---

## Self-review

- **Coverage.**
  - Every scenario of the four deltas maps to Task 5's cases, run by every store, and to Tasks 8–10 over HTTP.
  - Construction is covered in Tasks 2, 6 and 8.
  - Statement-level guarantees and plan shapes are covered in Task 4.
  - Recording is covered in Task 2 and in Task 5's event cases.
- **Types.** `Call` with its methods, `CallFrom`, `MemoizedOrganizations`, `DelegatedOrganizationsFunc`, `DelegatedOrganizationsError`, `DelegationChecker`, `JudgeActor`, `JudgeChange`, `JudgeHolders`, `RunDelegationSuite` and `DelegationFixture` match `tasks.md` and `design.md`.
- **Scope.** Nothing here goes beyond `tasks.md`. Task 4's parameter positions are left to the dispatch and recorded in the statement godoc, because the decision they encode (separate scoped texts) is in D7.
