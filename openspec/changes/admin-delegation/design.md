# Design

## Context

See `proposal.md` for the motivation and `specs/` for the requirements. Current state on main (`873d09d1`):

- **The guards, as `admin-write-guards` shipped them.**
  - `WithWriteGuards()` is honoured only by `NewIdentityStore` (`store/{sqlstore,pgxstore}/identity_guards.go:107`, `store/gormstore/identity_guards.go:112`). Other constructors refuse it through `applies` (`options.go:68-70`).
  - The guarded path is `judged` → `guard` → `judgeActor` (sqlstore `identity_guards.go:233`, `:311`, `:376`).
    - Writes that can remove a super holder (deactivate, delete, primary assignment, forced role delete) take `LockLastSuper` before any judgement (`:323-326`, `internal/pgschema/guards.go:77`).
    - Writes that can remove a protected holder (`ReplaceGrants`, forced delete) take the protected-privilege advisory locks.
  - `judgeActor` reads the super flag of the role named exactly by `ActiveRole.Name` through `ActorRoleSuper(mode)` (`guards.go:29`). It locks every role row a write touches once, in name byte order: `FOR UPDATE` for a changed or deleted role, `FOR SHARE` for the actor's role, `FOR KEY SHARE` for a granted one.
  - Checks read without a lock (`checkSuperActor`, `identity_guards.go:585-600`, `ActorRoleSuperUnlocked`).
  - `ReplaceGrants` locks its role `FOR UPDATE` (`store/sqlstore/admin_roles.go:361-367`).
  - The SQL is shared through `internal/pgschema`. The Go flow is written out in each store.
- **Ports and helpers.**
  - `admin.GuardReport{Enabled, Protected}` and `GuardReporter` (`admin/guards.go:18-39`).
  - `TargetChecker` (`CheckTarget`, `CheckActor`, `:58`).
  - `requireTargetChecker` (`:111`), called by every service constructor.
  - `checkTargetFirst` and `checkActorFirst` (`:141`, `:154`), which the services call before their pre-reads: `users.go:608` (`readAt`), `:1066-1070` (`setPassword`), `:1225` (`auditBefore`); `roles.go:255-258`; `grants.go:159`; `assignments.go:209-213`; `groups.go:351` and its organization twin.
- **Errors and statuses.**
  - `EscalationError{Rule EscalationRule}` (`admin/errors.go:183`) maps to 403 (`httpsec/errors.go:430`).
  - `httpsec.StatusForError` and `LookupStatus` walk the chain with `errors.As` (`errors.go:730-790`, `lookup` at `:858`).
  - `prblmsec` copies the `rule` member only for allow-listed rules (`mapper.go:450-468`). `escalationOf` passes through only `super-actor` and `self` (`httpsec/admin_handlers.go:131-141`).
  - The pattern for a consumer hook's error is `usernameRefusedError` (`admin/username_policy.go:124-147`).
- **Events.**
  - Committed changes emit `event.Event{Name, At, Outcome, User, Actor, Target, Changed}` and hand an `admin.Change{Actor, Action, Target, Before, After}` to the audit sink (`admin/events.go:35-70`, `admin/audit.go:31`).
  - Refusals are recorded only on the HTTP path, as `event.AdminAccessDenied` (`event/event.go:567-579`).
- **Grants and assignments.**
  - Grant rows carry `granted` and `scope`. `Grants.Replace` stores refused rows.
  - The default authorizer holds only granted rows, compares scopes exactly (`ALL` and `team` are undefined and never held, `authorize/scope.go:52-80`), and compares names with an ASCII fold and trim (`authorize/privilege.go:105`).
  - Assignments copy the role's super flag (`a.super_role`). The identity port writes it from the caller (`internal/pgschema/identity.go:159-164`), so an assignment can carry the flag with no stored role behind it.
  - Nothing makes an assignment unique per user and role (`store/migrate/identity/20261201000000_identity.sql:75-88`).
  - Soft delete keeps a user's assignments (`store/sqlstore/admin_users.go:640-642`).
- **Statements and indexes.**
  - The user list and count share `adminUserFilter` (`$1`–`$7`, plus `$8`–`$11` for the list; `internal/pgschema/admin.go:58-90`). Its `($6 IS NULL OR …)` form already gives a generic plan no index condition on the organization.
  - Role user counts are a column subquery in `adminRoleColumns` (`admin_roles.go:69-71`). The assignment list is `AssignmentsOfUser` (`:198`).
  - The only in-force window, `activeGrantsCTE` (`admin_holders.go:52-61`), filters active users and primary assignments.
  - The existing indexes are `scrty_users_organization_live` (migration `20261202…`, line 22), `assigned_roles(user_id)`, `assigned_roles(role_name)` and `resource_privileges(role_name)`.
  - pgx caches server-prepared statements by default. database/sql prepares per call. In both, PostgreSQL may switch to a generic plan after five executions.
- **Endpoints.**
  - `EnableAdminEndpoints(AdminDeps{Users, Roles, Assignments})` refuses services that report guards off (`admin_construction.go:101-106`).
  - The super gate is `isSuperActor` (`admin_gate.go:260`), which runs no SQL.
  - There are 18 operation ids (`endpoints.go:413-452`).
  - `DELETE /admin/users/{id}` calls `Users.Deactivate`, then `Users.Delete` (`admin_users.go:352-372`).
  - The session view and the reset trigger call `CheckTarget` (`admin_sessions.go:175`, `admin_password_reset.go:90-94`).
- **Conformance.**
  - Suite entry point: `RunWriteGuardSuite` (`test/admin/conformance_write_guards.go:57`), with hooks `GuardFixture` and `GuardedFixture.HoldRole`/`HoldLastSuper` (`guard_fixture.go:18,46`).
  - Store wrappers: `TestAdminWriteGuardConformance`.
  - Statement tests: `test/sqlstore/guard_statements_test.go`.
  - Framework parity: `TestAdminEndpointsAdapters` (`test/admin_endpoints_adapters_test.go:1236`).
  - End-to-end tests: `test/admin_e2e_test.go`.

## Goals / Non-Goals

**Goals:**

- With delegation on, no sequence of calls made under a principal, concurrent or not, lets a non-super actor:
  - act on a user stronger than themselves, on another administrator, or on a super-role holder;
  - take over an account that would outlive their own role;
  - grant more than they hold, or appoint an administrator;
  - touch a super role;
  - leave their organizations;
  - keep any delegated power once they are deactivated, deleted, unassigned or moved.
- The store is the one source of truth for "may this actor make this call". The gate and the services ask it.
- Every delegated change and every refusal of one is recorded with what it rested on.
- With delegation off, nothing changes: no new statement, no changed statement text.
- No delegated actor can make the store do work out of proportion to their request while it holds installation-wide locks.

**Non-Goals:**

- Delegating groups, organizations or imports.
- Mirroring a consumer's own authorizer or comparer (accepted in `admin-write-guards` D2).
- Consumer-added rules.
- Equal timing between a scoped miss and a found user (`enumeration-timing-equalization`).
- Recording delegated reads. They are not recorded today for super actors either.

## Decisions

### D1. Two opt-ins

**Choice.**

- `WithDelegation() Option`, in each store module, is honoured only by `NewIdentityStore` and only with `WithWriteGuards()`. It is reported in `GuardReport.Delegation`.
- `WithDelegatedOrganizations(fn admin.DelegatedOrganizationsFunc) Option` is a configuration error without `WithDelegation()` or with a nil `fn`.
- `httpsec.WithAdminDelegation() AdminOption` fails construction unless every `AdminDeps` service reports `Delegation`.

**Default:** off. **Override:** the options. No rule can be removed one by one. Two options, because enabling delegation in-process must not silently widen who HTTP serves.

### D2. Names and the call table

**Choice.** `admin` exports:

- `Group = "scrty"`;
- `ResourceUsers`, `ResourceRoles`, `ResourceAssignments`, `ResourceSessions`;
- `PrivilegeNameRead`, `PrivilegeNameWrite`, `PrivilegeNameDelete`, `PrivilegeNameMove`, `PrivilegeNameForceDelete`, `PrivilegeNameResetPassword`;
- the nine `EscalationRule` constants (D5);
- `CatalogueResources() []authorize.CatalogueResource`, fresh on each call, declaring `own` and `all` for every privilege.

It also exports `Call`:

- an enum whose zero value is `CallUnknown`, closed by an unexported `callEnd`, with `String()`;
- its table is unexported and read through methods: `Requirement() (resource, privilege string, ok bool)`, `NeedsAllScope()`, `MoveOnOrganizationChange()`, `ForceDeleteWhenForced()`, `UsesOrganizations()`, `HandsOverAccount()`.

| Call | Gate privilege (any scope) | All scope (`tenant`) | Uses the set | Hands over the account | Further store rules |
|---|---|---|---|---|---|
| `CallListUsers`, `CallCountUsers`, `CallGetUser` | `admin.users:read` | | yes | | scope |
| `CallCheckTarget` | `admin.users:write` | | yes | | scope, `self`, `target` |
| `CallCreateUser` | `admin.users:write` | | yes | | `organization` |
| `CallUpdateUser` | `admin.users:write` | | yes | when username or email changes | scope, `self`, `move` (any change of organization, clearing included), `validity`, `target` |
| `CallSetActive` | `admin.users:write` | | yes | when reactivating | scope, `self`, `validity`, `target` |
| `CallSetPassword` | `admin.users:write` | | yes | yes | scope, `self`, `validity`, `target` |
| `CallDeleteUser` | `admin.users:delete` | | yes | | scope, `self`, `target` |
| `CallListRoles`, `CallGetRole` | `admin.roles:read` | | for user counts only | | |
| `CallGetGrants` | `admin.roles:read` | | | | |
| `CallCreateRole`, `CallUpdateRole`, `CallReplaceGrants` | `admin.roles:write` | yes | | | `super-role`, `grants` |
| `CallDeleteRole` | `admin.roles:delete` | yes | | | `super-role`; `admin.roles:force-delete` when forced; `grants` (holders) when forced |
| `CallListAssignments` | `admin.assignments:read` | | yes | | scope |
| `CallAddAssignment`, `CallSetPrimary` | `admin.assignments:write` | | yes | | scope, `self`, `super-role`, `grants` (role and appointment), `tenant` (role scope), `validity`, `target` |
| `CallRemoveAssignment` | `admin.assignments:write` | | yes | | scope, `self`, `target` |
| `CallListSessions` | `admin.sessions:read` | | yes | | scope, `self`, `target` |
| `CallResetPassword` | `admin.users:reset-password` | | yes | yes | scope, `self`, `validity`, `target` |

**The HTTP delete route** makes two service calls, a deactivation and then a deletion (Context). The gate therefore asks for both `CallSetActive` and `CallDeleteUser`. An actor needs `admin.users:write` and `admin.users:delete`, and is refused at the gate otherwise. This is stated in the endpoint spec.

**Why the gate checks at any scope.** `all` scope, a forced delete and a move are facts of the target or the payload. The store judges them, so the two layers name the same rule.

**A write does not need read; the call mark.**
- A service call marks its context with its own call and target through an unexported key. Each service method sets a fresh mark, which replaces any inherited one.
- The stores read the mark with `admin.CallFrom(ctx) (Call, CallTarget, bool)`, where `CallTarget{User identity.UserID; Role string}` names the user, or the role for a role call. They honour it only for reads the call itself makes, and only on its own target:
  - the target's record;
  - its assignments (for an assignment call);
  - the named role (for a role call).
- Such a read is judged as the call. Any other read on a marked context is judged as itself.
- Before the service calls a consumer port (audit sink, revokers, policies), it removes the mark and the memo from the context it passes.
- The store calls the organizations hook with a context that has no mark and no memo, and that is flagged as deciding. Any judged call through that context, a store read or a service call, fails at once with `admin.ErrOrganizationsReentered`. The flag is checked before the memo, and a service's fresh mark does not clear it, so a hook that reads the store, directly or through a service, cannot recurse or deadlock on the memo. A hook needing user data must read it through its own unguarded path.
- There is no exported setter.

**Override:** none. A consumer narrows with `WithAdminOperation`. Replaceable names would let the layers disagree (library-design rule 4).

**Why reset-password is separate:** a help desk with `admin.users:write` could set a user's email to its own and send itself the link.

### D3. What the actor holds

**Choice.**

- **A super active role.** Judged as `admin-write-guards` D2 judges it; it holds everything at `all`.
- **Otherwise, under delegation,** inside the write's transaction and after that `FOR SHARE` lock, two statements run:
  - `ActorAssignment` joins `scrty_users`. It returns the actor's in-force assignment of the active role only while the user is **active and not deleted**, together with the assignment's end date and the user's stored `organization_id`. When several are in force, an open end wins, otherwise the latest. With none, the actor holds nothing.
  - `RoleGrants` reads the granted rows of the named role, by exact name.
- **Comparisons.**
  - Names compare as `ascii.EqualFold(ascii.TrimSpace(·))`.
  - Scopes are read through `EffectiveScope` and compared exactly.
  - An undefined scope is never held by the actor.
  - The Go side uses `admin.Grant`.
- **Checks and reads** (`CheckCall`, `CheckCallTarget`, judged reads, the pre-check) read the actor's flag with `ActorRoleSuperUnlocked`, because PostgreSQL refuses `FOR SHARE` in a read-only transaction.
  - On their own, they run in a `REPEATABLE READ READ ONLY` transaction, so one snapshot serves every statement.
  - Inside a caller's transaction, including the transaction `InAuditedTx` opens under `WithAuditRequired`, they run in that transaction at its isolation, as every other store statement does. They therefore see rows the caller wrote earlier in it.
  - gormstore with a transaction resolver behaves the same way.

**Why the user row.** Deactivation and deletion are the usual ways to offboard someone, and both keep assignment rows. Without the join, a session that outlives them would keep administering.

**Accepted:** without switchable roles, moving `is_primary` to another role leaves the old assignment in force but dormant. It still counts, because under switchable roles the user could switch back to it. To demote, the operator removes or ends the assignment. The godoc says so.

### D4. What a target holds

**Choice.**

- `TargetGrants` reads the granted rows of every assignment of the target that has **not ended**, started or not, primary or not, whatever the user's `active` flag. It LEFT JOINs roles, so an assignment with no stored role still counts through `a.super_role`.
- It reports the target as:
  - super, when any such assignment's copy or role has the flag;
  - an administrator, when any such role grants `scrty/admin.*`, with group and resource folded as in D3;
  - whether it holds any such assignment (a column of its own, `has_assignment`, so a NULL end can mean open-ended), and the latest end among them, or open-ended. A target with no assignment has no end to compare, so it never triggers the handover `validity` refusal.
- An undefined scope reads as `all` on the target and in a role's grants. That is the safe reading.

**Why these assignments** (decided 2026-12-08): a scheduled super role would turn a takeover today into a super takeover later. Assignments that have ended do not count.

**Why administrators are off-limits** (decided 2026-12-08): peers with equal grants could otherwise take each other's organization set or longer validity.

### D5. The rules and their order

Own-scoped means holding the call's privilege only at `own`. The rules are `RulePrivilege`, `RuleTarget`, `RuleGrants`, `RuleSuperRole`, `RuleValidity`, `RuleTenant`, `RuleOrganization`, `RuleNoOrganization` and `RuleMove`. Every refusal is `EscalationError{Rule}`, except scope, which answers `ErrNotFound`.

**Pure functions in `internal/delegation`:**

- `JudgeActor(ActorInput) error`, in order:
  1. `privilege` on the gate privilege;
  2. `privilege` on `force-delete` when forced;
  3. `tenant` when the call needs `all` and the actor is own-scoped;
  4. for a call that uses the set by an own-scoped actor: the held hook failure (D6), then `no-organization` on an empty set. Whether a call uses the set, and at which privilege's scope, is an input the store computes: the call's own privilege, except a role read, whose user counts use the set when `admin.users:read` is held only at `own` (`ActorInput.UsesOrganizations`).
- `JudgeChange(ChangeInput) (placeIn string, err error)`, in order: `self`, `move`, `organization`, `super-role`, `grants` on the role's own grants (including the appointment rule), `tenant` on the role's scopes, `validity`, `target`.
- `JudgeHolders(HoldersFacts) error`: the holder part of `grants`, judged last. It refuses when the role has a holder and either a holder holds beyond the actor, or the role grants `scrty/admin.*` before or after the change. A delegated actor therefore cannot demote peer administrators through their role (audit, 2026-12-09).

**Order in the guarded transaction** (delegation on, non-super actor):

0. **Before the advisory locks:**
   - the unlocked pre-check in a read-only transaction: the actor's flag, `ActorAssignment`, `RoleGrants`, `JudgeActor`;
   - for a user call, the scoped existence probe (D7).

   It only refuses, and never decides a pass. An actor without the privilege, or naming an out-of-scope or unknown id, is refused here without taking `LockLastSuper` or the protected-privilege locks. A super actor skips it.
1. Locks, as today.
2. `ActorAssignment`, `RoleGrants` (the actor's role), then `JudgeActor` again under the lock, which is authoritative.
3. The scoped target load, then `TargetGrants`. For an assignment call, `RoleGrants` on the assigned role.
4. `JudgeChange`.
5. Only if every rule above passed, for `ReplaceGrants` and a forced `DeleteRole`: `HoldersBeyond`, then `JudgeHolders`.
6. The write.
7. The after-checks: scope of the result (rolled back as not found), then last-holder and last-super protection.

**Why.**
- An actor without the privilege learns nothing.
- Cheap refusals come before the holder check, which is the expensive step and runs under installation-wide locks. An own-scoped role write gets `tenant` without running it.
- `JudgeActor` comes before existence. `JudgeChange` comes after the scoped load and before the version check.

**`validity`** refuses, besides an assignment that outlives the actor:
- a call that hands over the account (the table's column): password set, username or email change, reactivation, reset trigger;
- when the target holds an assignment not yet ended that ends later than the actor's, or never ends while the actor's does (decided 2026-12-09).

Ordinary edits and deactivation are unaffected.

**`super-role`** refuses any write to a role that is super before or after, and assigning or marking primary a super role.

**Appointing administrators.** `grants` refuses assigning or marking primary a role that grants `scrty/admin.*` (decided 2026-12-08).

**The holder check.**
- `HoldersBeyond` first reads the distinct roles of the holders' assignments not yet ended, then the granted rows once per distinct role.
- The actor's grants are folded once in Go and passed as arrays of folded names.
- The comparison is an equality anti-join on the folded group, resource and privilege, plus a scope predicate, so the planner can hash it. It stops at the first holder found beyond.
- It runs once, before the write. `JudgeHolders` also takes, from the change's payload, whether the new grants include `scrty/admin.*`. Holders cannot change meanwhile (D9), so no run after the write is needed.

**Groups, organizations and imports** answer `super-actor` to a non-super actor.

**Reads by a non-super principal:**
- a read the service makes inside a call is judged as that call (D2);
- `ListUsers`, `CountUsers`, `GetUser` and `ListAssignments`: `privilege`, then `no-organization`, then the scoped statement (D7);
- `ListRoles`, `GetRole` and `GetGrants`: `privilege` on `admin.roles:read`;
- user counts:
  - all users at `all` scope of `admin.users:read`;
  - only the set at `own`, which raises the held failure and `no-organization` as any call using the set does;
  - the constant 0 without `admin.users:read`, with no subquery.

### D6. The organizations of an own-scoped actor

**Choice.**

```go
type DelegatedOrganizationsFunc func(ctx context.Context, actor *identity.Principal) ([]string, error)
const MaxDelegatedOrganizations = 1024
type DelegatedOrganizationsError struct{ cause error }
func NewDelegatedOrganizationsError(ctx context.Context, logger *slog.Logger, cause error) *DelegatedOrganizationsError
```

- **Default:** with no hook, the set is the actor's **stored** organization, read by `ActorAssignment` (D3) on every call. It is never the principal's copy. A move takes effect on the actor's next call.
- **A consumer hook** (`WithDelegatedOrganizations`) replaces the default:
  - it runs before the store's transaction, or before the guard's first statement inside a caller's transaction;
  - it runs for any principal under delegation, because whether the actor is super is known only after the lock;
  - the godoc asks for a hook that answers from current data.
- **One answer per service call.** The service installs an empty memo beside its call mark. The store, which owns the hook, fills it on first use through `admin.MemoizedOrganizations(ctx, compute func() ([]string, error)) ([]string, error)` and reads it afterwards. Without a memo in the context, for example on a direct store call, it computes the set each time. The memo keeps the normalised set or the held failure. The pre-read check, the pre-reads and the write of one service call use that answer. The gate's `CheckCall` is a service call of its own, with its own memo. The hook can therefore run several times per HTTP request: twice for a write (gate and call), and four times for the delete route. Each step is judged on its own answer, so a changing answer refuses at worst and never widens.
- **Validation.**
  - Duplicates and blanks are dropped.
  - More than 1024 entries, or an entry that is not a canonical lower-case UUID, is a failure.
- **Failure.**
  - A done context returns `ctx.Err()` as it is.
  - Anything else is held, and raised by `JudgeActor` step 4 only for an own-scoped actor on a call that uses the set. It is raised as `*DelegatedOrganizationsError`, built with `NewDelegatedOrganizationsError`, which follows `usernameRefusedError`:
    - a cause sanitised through `porterr.SanitizeTo`;
    - fixed text `admin: the actor's organizations could not be decided`;
    - no `Unwrap`;
    - `Is` matching nothing else;
    - `As` reaching the cause except reason types (`EscalationError`, `*AlreadyExistsError`, the last-holder types);
    - `Cause()`.
  - The store logs the cause's type, never its text.

**Accepted:**
- A hook inside a caller's transaction can wait on that transaction's locks. The caller's deadline ends it, and the godoc warns about it.
- A hook's answer reflects the moment it ran, once per service call.

### D7. Scoped statements

**Choice.**

- **Lists and counts get separate scoped texts:** `ListAdminUsersScoped`, `CountAdminUsersScoped`, and a scoped user-count column for the role statements. Each has an unconditional `u.organization_id = ANY($n::uuid[])`, which the `scrty_users_organization_live` index can serve in any plan. An empty array matches nothing.
  - The unscoped statements stay byte-identical, so delegation off changes no statement text and no plan.
  - A statement test forces `plan_cache_mode = force_generic_plan` and asserts the index is used.
- **New single-row loads, used only under delegation:** `AdminUserByIDScoped`, `LockAdminUserScoped`, `AssignmentsOfUserScoped`. With delegation off the existing loads run, unchanged. They are driven by the primary key, so the plan is the same either way. They use `(NOT $scoped OR u.organization_id = ANY($orgs))`, where scoped with an empty or NULL array matches nothing, and a user with no organization never matches. An out-of-scope id and an unknown id use the same text and plan.
- **The scoped existence probe** of D5 step 0 is `AdminUserByIDScoped`, run without a lock.
- The after-check reads the written row's `organization_id` in the transaction.

**Ownership:** the lane that adds these statements also updates any existing caller it touches. The unscoped statements do not change.

### D8. Ports, services and the gate

**Choice.**

```go
type DelegationChecker interface {
    CheckCall(ctx context.Context, c Call) error
    CheckCallTarget(ctx context.Context, c Call, user identity.UserID) error
}
```

- `CallUnknown` returns `ErrInvalidInput`. The checks run as in D3.
- `NewUsers`, `NewRoles`, `NewAssignments` and `NewGrants` refuse a store reporting `Delegation` without this port, or without `Enabled` (`requireGuardPorts`). Groups, organizations and the importer keep today's check.
- **`Users.CheckTarget`** under delegation is `CheckCallTarget(CallCheckTarget)`, which needs `admin.users:write`.
- **HTTP preconditions.** `*` and a missing `If-Match` answer 428 before anything else, as settled (`httpsec/admin_request.go:108-110`). For two or more strong tags, the helper `currentMatching` (`admin_handlers.go:286-306`) calls `rec.check` and then `rec.read`; for weak tags only, or `"0"`, `rec.judge` runs the check alone for users and assignments, and `Roles.Get` for roles, which have no check (`admin_roles.go:236-249`).
  - Under delegation, the `userRecord` and `grantsRecord` closures (`admin_users.go:381`, `admin_assignments.go:130`) call `CheckCallTarget` with the operation's own call. The delete route uses `CallSetActive`, its first call.
  - `rec.read` is a separate service read (`Users.Get`, `Assignments.List`) and needs the read privilege. Several strong tags therefore need read as well.
  - A role write with any precondition other than one strong tag needs `admin.roles:read`.
  - A single strong tag needs no read. The godoc of `WithAdminDelegation` and the endpoint spec say so.
- **Pre-reads:** each service call asks the port for its call, then marks its context (D2). This covers `readAt`, `auditBefore`, `setPassword`, `Roles` update and delete, `Grants.Replace` and the assignment calls. Groups and organizations keep `CheckActor`.
- **The gate** (`WithAdminDelegation`) calls `Users.CheckCall` for each call the operation maps to: two for `DELETE /users/{id}`, one otherwise. The table is `adminDelegatedCalls map[string][]admin.Call`. `WithAdminOperation` runs after. The session view and the reset trigger call `CheckCallTarget`.
- **Status mapping.** `httpsec`'s `lookup` recognises `*admin.DelegatedOrganizationsError` as a dependency failure (500, ok) before any `errors.As`, so a hook cause can never change the status in any handler. The admin handler maps it to 500 with no `AdminAccessDenied`. A cancellation answers as any cancelled request does.
- **Rule names.** `escalationOf` and `prblmsec`'s allow-list take every rule constant, and any other rule maps to `escalation`. Not found emits nothing.

**Cost, stated honestly.**
- A delegated non-super request pays:
  - at the gate, one read-only transaction of about 3 statements;
  - per service call, one pre-check of about 5 statements before the locks, and about 4 statements inside the write;
  - for an audited write, its marked reads, which are judged as the call and cost the scoped variants.
- An audited HTTP deactivation therefore costs about 16 more statements than today, in 4 transactions, with one hook call per service call.
- A super caller under `WithAdminDelegation` pays one read-only transaction at the gate, where `isSuperActor` ran no SQL before.

Administration is rare, and every statement is index-driven (P3 benchmark in tasks).

### D9. Locks

**Choice.** No new lock:

- the actor's role is locked `FOR SHARE`;
- a role being assigned is locked `FOR KEY SHARE`, which conflicts with `ReplaceGrants`'s `FOR UPDATE`;
- the target user keeps its existing `FOR UPDATE`.

The pre-check of D5 step 0 takes no lock and decides nothing.

**Accepted** (each is equivalent to committing first):
- a role the target holds gains grants between `target` and commit;
- the actor's assignment is removed after `ActorAssignment` read it.

### D10. Conformance

**Choice.**

- The suite is `RunDelegationSuite(t, Fixture)`. `RunWriteGuardSuite` is unchanged.
- The hook is `DelegationFixture { WithDelegation(orgs admin.DelegatedOrganizationsFunc) (Fixture, error) }`, where `nil` means the default.
  - A fixture without the hook fails the run before any case.
  - A returned fixture that is not a `GuardedFixture` also fails before any case, because the race cases need `HoldRole` and `HoldLastSuper`.
- **Cases:** one per spec scenario, plus:
  - the races in D9;
  - a statement-counting check that an own-scoped `ReplaceGrants` is refused `tenant` without running `HoldersBeyond`.
- **Toy-store mutations:**
  - judges the target by primary assignments only;
  - by active users only;
  - by started assignments only;
  - skips the after-check;
  - reads actor grants before the role lock (through `HoldRole`);
  - omits the holder check;
  - counts refused grants;
  - folds the actor's role name;
  - unwraps the hook error;
  - widens scope on an empty set;
  - ignores the actor's `active` flag;
  - takes the organization from the principal;
  - honours a call mark for another target;
  - assigns without `FOR KEY SHARE` on the assigned role.
- "Same statement" and the plan shapes are pinned in `test/sqlstore/delegation_statements_test.go`.

### D11. Recording delegated use (decided 2026-12-09)

**Choice.** Both parts apply only with delegation on, so a guarded store without delegation keeps today's events exactly. The settled "Every administrative change emits an event" and `security-events` requirements are modified accordingly.

- **Change events and audit records** carry the basis of the change:
  - `event.Event` gains `ActorRole string` and `ActorScope string`;
  - `admin.Change` gains `ActorRole string` and `ActorScope string`;
  - `ActorScope` is `super`, `all` or `own`;
  - both fields are empty for a system actor.

  Added fields are not a breaking change.
- **How the basis reaches the service.** The store reports it with the exported, store-facing `admin.ReportBasis(ctx context.Context, role string, scope string)`, which writes into the call's memo; without a memo it does nothing. The services read the memo after the call.
  - Every judged write reports it, groups, organizations and imports included (as `super`, since they stay super-only).
  - A refusal by `privilege` reports the role with an empty scope.
  - A consumer store that does not call it leaves the fields empty, and the godoc of `DelegationChecker` says a delegating store must.
- **In-process refusals** are recorded. When a write is refused by an escalation rule, `ErrNotFound` from scope excepted, the service emits `event.AdminChangeRefused` (`scrty_admin_change_refused`). Refused reads and checks (`CheckCall`, `CheckCallTarget`, the plain target check) emit nothing: reads are not recorded, and an HTTP check refusal already emits `AdminAccessDenied`. The event carries `Outcome` failure, `Actor`, `ActorRole`, `ActorScope`, `Target`, the call's name in `Operation`, and the rule in `Cause`. It never carries a value. `Operation`'s and `Cause`'s docs, `event.Names()` and their tests (`TestEventOperationField`, the name-list test) are updated with it. `Operation` carries `Call.String()`, whose form is `scrty.admin.<resource>.<verb>` (for example `scrty.admin.users.set-password`), matching the endpoint operation ids where one exists.
- **Over HTTP** both events fire for a store refusal: `AdminAccessDenied` names the request, and `AdminChangeRefused` names the service call. The event godoc says so, and the tests assert both.
- **Reads** are not recorded (Non-Goals).

**Override:** the consumer's event sink filters as it already can.

**Why:** NIST SP 800-53 AC-6(9) asks that the use of privileged functions be logged. Without the basis, an auditor cannot tell delegated use from super use. Without the service event, refusals of calls made outside HTTP leave no trace.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Delegated actor acts on a stronger user (any assignment not ended, primary or not, active or not, dangling or not) | Handled, tested | `target`, nothing written |
| …on an administrator or a super-role holder, scheduled or not | Handled, tested | `target` |
| Takeover of an account whose roles outlive the actor's | Handled, tested (D5) | `validity` |
| Assigning a role beyond the actor, or appointing an administrator | Handled, tested | `grants` |
| `ReplaceGrants` or forced delete affecting a stronger or administrator holder | Handled, tested | `grants` |
| Any write to a super role, or assigning one | Handled, tested | `super-role` |
| Assignment outliving the actor | Handled, tested | `validity` |
| Own-scoped role write or `all`-scoped role assignment | Handled, tested, refused before the holder check | `tenant` |
| Out-of-scope user, their assignments, or a user with no organization | Handled, tested | `ErrNotFound`, same statement as unknown |
| Move, including clearing the organization | Handled, tested | `move` before the write; `ErrNotFound` and rollback after |
| Create outside the set, or naming none with several | Handled, tested | `organization` |
| Own-scoped actor with an empty set | Handled, tested | `no-organization` |
| Actor without the privilege, including on an unknown id | Handled, tested, refused before the global locks | `privilege` |
| Actor deactivated, deleted, unassigned, assignment ended or shortened | Handled, tested (D3) | `privilege` or `validity` on the next call |
| Actor moved to another organization | Handled, tested (D6 default) | New organization on the next call |
| Dormant assignment of a non-switchable deployment | Accepted (D3) | Still held until removed or ended |
| Role refused, unknown, blank, a case variant; refused grant; undefined scope | Handled, tested | Not held |
| Actor's grants replaced in flight | Handled, tested (D3 lock) | Judged before or after |
| Assignment races grant replacement | Handled, tested (D9) | The later one is judged against the earlier |
| Target's role gains grants between `target` and commit; actor's assignment removed in flight | Accepted (D9) | Same as committing first |
| Target strengthened between `CheckCallTarget` and a reset or session listing | Accepted, as in `admin-write-guards` D7 | Acts once; the next call is refused |
| Scope array empty or NULL | Handled, tested (D7) | Matches nothing |
| Scoped list under a generic plan | Handled, tested (D7) | Index used |
| Hook error, panic, oversized, non-canonical | Handled, tested | Own-scoped: `DelegatedOrganizationsError`, 500. Others: unaffected |
| Hook returns a reason, or a status-carrying cause | Handled, tested (D6, D8) | Matches no reason; 500 in every handler |
| Cancellation during the hook | Handled, tested | `ctx.Err()` |
| Slow hook | Handled (D6 memo): one wait per service call | Latency |
| Hook waits on the caller's own transaction | Accepted, documented | The caller's deadline |
| Call mark reused by a consumer port or for another target | Handled, tested (D2) | Judged as itself |
| Delete route without `admin.users:write` | Handled, tested (D2) | 403 `privilege` at the gate |
| Wiring mistakes (D1, D8) | Handled, tested | Configuration error |
| Unknown `Call` | Handled, tested | `ErrInvalidInput` |
| Catalogue lacks the administration resources | Handled (safe refusal) | `ErrUnknownPrivilege` on grant |
| Storage error reading grants or assignments | Handled, tested | That error; nothing written |
| Read-only check needing a lock | Handled (D3: unlocked reads) | — |
| Go and SQL comparisons drift | Handled, tested (grid) | Grid fails |
| Unique username or email conflict across organizations | Accepted, documented | Conflict, as today |
| `target` refusal tells the actor the user is stronger | Accepted | The actor already passed privilege and scope |
| Role metadata edits on roles held by administrators; own-scoped actors seeing every role | Accepted, documented | Roles are installation-wide, and their metadata is the consumer's |
| Combining duties in one delegated role (AC-5) | Accepted, documented | The consumer's role design; the library enforces `self` and no self-appointment |
| Holder check cost under the global locks | Handled (D5: last, once, hashed; P3 benchmark) | Bounded to permitted writes |
| Refused attempts holding `LockLastSuper` | Handled (D5 step 0) | Refused before the lock |
| Delegated use unrecorded | Handled, tested (D11) | Basis on events; refusal event in-process |
| Consumer delegating store that does not report the basis | Accepted, documented (D11) | Basis fields empty |
| Hook reads the store through its context | Handled, tested (D2) | `ErrOrganizationsReentered`, surfaced as a hook failure |
| Pre-check or check inside a caller's transaction (`WithTx`, `InAuditedTx` under `WithAuditRequired`, a gorm resolver) | Handled, tested in every store (D3) | Runs in that transaction; sees the caller's rows |
| Hook holds the caller's pool connection while it runs | Accepted, documented | One connection per running hook |
| Delegated actor demotes peer administrators through their role | Handled, tested (D5) | `grants` |
| Several strong tags, or a weak tag on a role write, without read | Handled, documented, tested (D8) | 403 `privilege` |
| Consumer authorizer differs from the store's fold | Accepted (as `admin-write-guards` D2) | Both must pass |
| Out-of-scope miss timed against a found user | Accepted; `enumeration-timing-equalization` | Same statement; the out-of-scope row pays one heap fetch |
| Delegation off | Handled, tested | Byte-identical statements; every existing case passes |

## Risks / Trade-offs

- **[Only super actors manage or appoint administrators]** → An organization administrator cannot build their own help desk (decided 2026-12-08).
- **[Temporary administrators cannot hand over longer-lived accounts]** → They can still edit and deactivate them (decided 2026-12-09).
- **[About 16 more statements per audited delegated HTTP write]** → Administration is rare and every statement is index-driven. Task 4.3 benchmarks a role with 100k holders. If an index proves needed, a migration task is added through `/opsx:update`, and the Migration Plan changes.
- **[The pre-check before the locks doubles the reads of the actor's facts]** → It keeps refused attempts out of the installation-wide locks, which matters more.
- **[Two events for one HTTP refusal]** → They name different things, and both are documented.

## Migration Plan

1. Release in the next minor. The change is additive and opt-in. No schema migration is needed, pending the task 4.3 benchmark.
2. To adopt:
   - add `admin.CatalogueResources()` to the grant service's catalogue;
   - grant the administration privileges;
   - pass `WithDelegation()`, and optionally `WithDelegatedOrganizations`;
   - enable `httpsec.WithAdminDelegation()` to serve over HTTP.
3. Rollback: remove the options. The grants become inert.

## Open Questions

Deferrable, none changing the specs or tasks:

- Consumer-added rules.
- Delegating groups, organizations and imports.
- Letting organization administrators manage their own staff.

## References

### Researched (accessed 2026-12-08)

- **D4, target and administrators off-limits:** [Microsoft Entra, privileged roles and permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions). Lesser administrators reset only users who hold no administrator role. Whether an eligible role that has not been activated is protected could not be verified.
- **D5, grants and the holder check:** [Kubernetes, RBAC good practices](https://kubernetes.io/docs/concepts/security/rbac-good-practices). Roles with more rights than the creator holds are refused, except through `escalate` and `bind`.
- **D6, administrators over sets of units:** [Microsoft Entra, administrative units](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/administrative-units).

### Researched (accessed 2026-12-09)

- **D3, D6, changes applied immediately (8.3.2); D7, cross-tenant (8.4.1); D2, function- and data-level checks (8.2.1, 8.2.2); D1, layered administrative interfaces (8.4.2):** [OWASP ASVS 5.0, V8 Authorization](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x17-V8-Authorization.md). V8 states no separate "deny by default" requirement. This design's deny-by-default stance rests on 8.2.1 and 8.2.2.
- **D11, AC-6(9), logging the use of privileged functions; D4, AC-6(5) and AC-6(10):** [NIST SP 800-53 Rev. 5, AC-6, via csf.tools](https://csf.tools/reference/nist-sp-800-53/r5/ac/ac-6/). A secondary site, used because the NIST publication was not fetched directly.
- **Failure modes, AC-5 separation of duties:** NIST SP 800-53 Rev. 5 AC-5. Cited from memory; the page could not be fetched, so this is unverified.

### Researched (accessed 2026-12-02)

- **D2, D8 (authorization at function and object level):** [OWASP API Security Top 10 2023, API5](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization) and [API1](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization).
- **D5, D7 (out of scope answers not found):** [RFC 9110, 15.5.4-15.5.5](https://www.rfc-editor.org/rfc/rfc9110.html).
- **D6 (binding an administrator to a tenant):** [Okta roles guide](https://developer.okta.com/docs/api/openapi/okta-management/guides/roles/); [Zitadel API introduction](https://zitadel.com/docs/apis/introduction).

### Primary documentation

- **D3, D9:** [PostgreSQL 18, Explicit Locking: Row-Level Locks](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS). `FOR KEY SHARE` and `FOR SHARE` conflict with `FOR UPDATE`. Row locks are refused in a read-only transaction (confirmed on PostgreSQL 15.3 by the audit, 2026-12-09).
- **D7:** [PostgreSQL 18, PREPARE: plan_cache_mode and generic plans](https://www.postgresql.org/docs/18/sql-prepare.html).
- **D6:** [pkg.go.dev/context](https://pkg.go.dev/context).
- **D3, D4:** reasoned from scrty's own settled specs: `authorization`, `http-security-chain` and `security-administration`.
