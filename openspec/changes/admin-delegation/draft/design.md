# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`):

- **The judged write.**
  - `atomicallyJudged(ctx, op, judged, fn)` runs in each of the three stores: `store/{sqlstore,pgxstore}/protected.go:155`, `store/gormstore/protected.go:157`.
  - With protection configured it first checks the isolation (`requireReadCommittedAmbient`, which refuses a stricter one with `ErrIsolationTooStrong`).
  - It then runs `(*protection).judge`:
    1. advisory locks per protected privilege, in key order;
    2. `holdersExist` at the store clock;
    3. the write;
    4. the check again;
    5. `admin.LastHolderError` on a loss, then roll back.
  - Its inputs are `judged`, `now`, `write`, `ctx` and the transaction. It sees no actor and no target.
- **Judged call sites**, in all three stores:
  - `UpdateRole`, `DeleteRole`, `ReplaceGrants`;
  - `AddAssignment`, `RemoveAssignment`, `SetPrimary`;
  - `SetActive`, `DeleteUser`, `ImportUser`;
  - the identity port's `Update`.

  The archived `admin-last-holder` design (D4) lists when each one is judged.
- **The actor.**
  - `admin.ActorFrom(ctx)` (`admin/actor.go:41`) returns the principal's id, else `"system:<name>"` from `WithSystemActor`, else `ErrNoActor`.
  - The store never reads it. `identity.PrincipalFromContext(ctx)` is available to it.
- **The principal.**
  - `identity.Principal` has `ID`, `Roles`, `ActiveRole *AssignedRole`, `Organization *Organization` and `Kind`.
  - `AssignedRole` has `Name`, `Primary`, `SuperRole`, `StartDate`, `ValidUntil` and `ValidAt(at)`.
  - Under `httpsec.WithSwitchableRoles` (`httpsec/options.go:437`), `ActiveRole` is the role the session switched to, while it is still in force. Otherwise it is the first in-force primary grant (`identity.PrincipalFromDetailsAt`).
- **Grants.**
  - Rows are stored in `scrty_resource_privileges`: role, group, resource, privilege, granted, scope.
  - Scope is `identity.ScopeAll = "all"` or `ScopeOwn = "own"`; empty reads as all.
  - Names fold as the default authorizer folds, using the ASCII-fold SQL in `internal/pgschema/admin_roles.go`.
- **Users.**
  - `scrty_users.organization_id` holds the organization.
  - `UserChange.Organization **identity.Organization` moves a user.
  - `admin.UserFilter.Organization` filters listings only.
  - `GetUser` loads by id alone (`pgschema.AdminUserByID`), and no organization-scoped single-user load exists.
- **Accessors.** `admin.Users` exposes neither its session revoker nor its grant revoker (`admin/users_options.go:317`, `:374`). The stores expose no protection report.
- **Conformance.**
  - The last-holder suite is `test/admin/conformance_last_holder.go`, with `RunLastHolderSuite` and per-store wrappers on a database of their own.
  - The toy-store mutations are in `test/admin/conformance_guard_test.go`.

## Goals / Non-Goals

**Goals:**

- Through a guarded store, no sequence of administrative calls made under a principal, concurrent or not, lets an actor:
  - act on a stronger user;
  - grant what they do not hold;
  - leave their organization's scope.
- One configuration point, honoured by every write and read path of the identity store.
- The rules judge with the same data the default authorizer uses, at the store's clock time.

**Non-Goals:**

- **Authorizing the HTTP request.** The endpoints' privilege check stays in `admin-endpoints`. The guard repeats it as a backstop (D4, rule "privilege"), but it is not the authorizer.
- **Mirroring a consumer's own authorizer, comparer or role loader**, as `admin-last-holder` D2 already accepts.
- **Guarding writes that bypass the store**, or a system actor's calls.
- **An in-memory implementation.**
- **Events for refusals.** A refused write emits nothing, as today. The endpoints add the refusal event (`admin-endpoints`, choice 9).

## Decisions

### D1. Opt-in on the identity store, beside last-holder protection

**Choice.**
- Each shipped store module gets `WithWriteGuards() Option`, honoured only by `NewIdentityStore`, like `WithProtectedPrivileges`. Any other constructor refuses it with the configuration error.
- When on, every judged write and every scoped read below applies the rules to calls made under a principal.

**Default:** off. The store behaves exactly as today.

**Override:** the option itself. No rule can be switched off one by one (D4).

**Why opt-in.**
- scrty is tagged (v0.7.0). Turning the guards on by default would refuse calls existing consumers make today: an application's own profile page calling `Users.Update` for the signed-in user would hit the "self" rule.
- The safe default is still reached where it matters. `admin-endpoints` refuses to build over a store without the guards, through the accessor in D7.

**Alternative considered:** on by default, with `WithoutWriteGuards()`. This is safer for direct service users, but it is a breaking change after a tag. It is listed under *Decisions awaiting confirmation* (W1).

### D2. The actor is the principal; what they hold is their active role, read in the transaction

**Choice.**
- The guard takes the actor from `identity.PrincipalFromContext(ctx)`. A context with no principal is judged as follows:
  - **system actor** (`admin.WithSystemActor`): not judged; trusted in-process automation;
  - **neither**: the service already refuses it with `ErrNoActor` before the store is reached.
- What the actor *holds* is the grants of `principal.ActiveRole`, loaded inside the write's transaction from `scrty_resource_privileges`:
  - a super `ActiveRole` holds every privilege at `all` scope;
  - a nil or blank `ActiveRole` holds nothing.
- The principal's role *name* and super flag are trusted, because the chain built them at request time. Its grants are not cached: they are read under the write's transaction, so a grant replaced a moment ago is judged as stored.

**Why the active role** (decision A, R9): it is what the default authorizer checks (`authorize/privilege.go:128`). Under `WithSwitchableRoles` the session's switched role is what the request ran under. The store cannot see the session, and does not need to, because the principal carries the choice.

**Alternatives considered:**
- **Sum of every role the actor holds.** Rejected: a dormant role would let the actor grant powers they cannot use themselves.
- **Primary grant only.** Rejected: under `WithSwitchableRoles` an actor switched to a weaker role could still grant the primary role's powers.

### D3. What a target holds: every in-force assignment

**Choice.** A target user's *effective privileges* are the union of the grants of every assignment in force at the store's clock time, primary or not. Any super-role assignment makes the target super.

**Why all assignments.** The target can switch to any role they hold (`WithSwitchableRoles`), or have it made primary later. Judging only the primary grant would let a weaker actor take over a user whose dormant role is stronger.

**Accepted:** a target with a future-dated assignment is judged without it. The assignment is judged when it is made, by the rule that applies then.

### D4. The rules

"Holds `p` at scope `s`" means the actor's active role grants `p` with scope `all` (covers both), or with scope `own` when `s` is `own`. Names fold as the default authorizer folds. Each rule refuses with `admin.EscalationError{Rule: <name>}`, except scope, which refuses as not found.

| Rule | Applies to | Refused when |
|---|---|---|
| `privilege` | every judged write and scoped read, mapped to its `scrty` administration resource and privilege (D6) | the actor does not hold it |
| `self` | `UpdateUser`, `SetActive`, `DeleteUser`, `SetPassword`, assignment writes | the target is the actor |
| `target` | the same writes, plus the read-only target check (D8) | the target is super and the actor is not, or the target holds a privilege the actor does not hold at the same or a wider scope |
| `super-role` | `CreateRole`/`UpdateRole` setting the super flag; `AddAssignment`/`SetPrimary` of a super role | the actor's active role is not super |
| `grants` | `AddAssignment`, `SetPrimary`, `ReplaceGrants` | the actor does not hold every privilege the role grants after the write. For `ReplaceGrants`, also when a current holder of the role would fail `target` against the actor after the write |
| `validity` | `AddAssignment` | the assignment has no end date, or ends later, while the actor's active role has an end date |
| `tenant` | role writes; `AddAssignment`/`SetPrimary` by an `own`-scoped actor | a role write by an actor whose `admin.roles` privilege is only `own`; or an `own`-scoped actor assigning a role that grants anything at `all` scope |
| `scope` (not found) | every user read and write by an actor whose privilege is only `own` | the target's organization is not the actor's, before the write or after it |
| `move` | `UpdateUser` changing the organization | the actor does not hold `admin.users:move` at `all` |
| `organization` | create by an `own`-scoped actor | an organization other than the actor's is named. An omitted one is set to the actor's |
| `no-organization` | any call by an `own`-scoped actor | the actor has no organization |

**Ordering inside the transaction**, after the last-holder locks:
1. Load the actor's privileges.
2. Run the before checks: `privilege`, `no-organization`, `scope`, `self`, `move`, `organization`, `super-role`, `tenant`, `validity`, `target`, and the `grants` part that needs no write.
3. Write.
4. Run the after checks: `scope` on the result, the `grants` holder check for `ReplaceGrants`, and last holder.

**Why `scope` answers not found.** An out-of-scope user must be indistinguishable from an unknown one (RFC 9110 15.5.4-15.5.5). The before check therefore reads the user with the organization in the same single statement (D5).

**No consumer override for the rules.** A rule that can be removed is a rule an option can silently degrade (library-design rule 4). Consumers who want fewer rules leave the guards off. Adding rules is listed as deferrable (Open Questions).

**Alternatives considered:**
- **Choice 1:** a protected list instead of `target`.
- **Choice 3:** a before-only check, or a self-edit allowance.

Both are listed under *Decisions awaiting confirmation*.

### D5. Scoped reads, in one statement

**Choice.** With the guards on and an `own`-scoped actor:
- `ListUsers` and `CountUsers` force `organization_id = <actor's>`. A different `UserFilter.Organization` yields an empty result, never an error.
- Role user counts count only that organization.
- `GetUser` and every judged write load the target with `WHERE id = $1 AND organization_id = $2 AND deleted_at IS NULL`. This is a new `pgschema` statement, so an out-of-scope id and an unknown id are the same miss, from the same statement and plan.

**Why one statement** (R17, decision D): the deferred `enumeration-timing-equalization` is not there to equalize the paths. Two statements, or a load followed by a compare, would answer an out-of-scope id at a different cost from an unknown one.

**Override:** none for the filter. A consumer's own tenancy hook belongs to `admin-endpoints`, which passes the resolved organization in. See Open Questions.

### D6. Administration resource names

**Choice.** `admin` gains constants:
- the group: `Group = "scrty"`;
- the resources: `ResourceUsers = "admin.users"`, `ResourceRoles = "admin.roles"`, `ResourceAssignments = "admin.assignments"`, `ResourceSessions = "admin.sessions"`;
- the privileges: `PrivilegeRead`, `PrivilegeWrite`, `PrivilegeDelete`, `PrivilegeMove`, `PrivilegeForceDelete`.

The guard maps each judged write to one of them, for example `SetActive` → `admin.users:write` and `DeleteRole(force)` → `admin.roles:force-delete`.

**Why here:** the guard needs them to judge scope and the `privilege` backstop, and `admin-endpoints` declares the same names. One definition stops the two from drifting.

**Override:** none. These are the names scrty's administration resources answer to. A consumer catalogue must contain them to use the guards. The godoc says so, and `admin-endpoints` checks it at construction.

### D7. Accessors

**Choice.**
- An optional interface `admin.GuardReporter` with `WriteGuards() admin.GuardReport` (`Enabled bool`, `Protected []ProtectedPrivilege`), implemented by the three identity stores.
- Each service gains `Guards() GuardReport`. It reports the zero value when its store does not implement the interface.
- `admin.Users` gains `RevokesSessions() bool` and `RevokesGrants() bool`.

**Why** (R8): `admin-endpoints` refuses at construction a store without the guards, a `Users` without session revocation and, beside the provider, without grant revocation (decision B). None of these is visible today.

### D8. A read-only target check

**Choice.**
- `admin.Users.CheckTarget(ctx, userID) error` runs, in a short read transaction:
  - `privilege` on `admin.users:read`;
  - `no-organization`;
  - `scope`;
  - `self`;
  - `target`.
- It returns the same errors as a judged write. Without the guards it returns nil.
- The store side is an optional port, `admin.TargetChecker`.

**Why:** the reset trigger and the session view act on a user without writing the identity store, yet choice 1 says the target rule covers them.

**Accepted:** the check and the later action are not atomic. A target strengthened in between is acted on once more. The window is one request, and the actions are a reset link sent to the user's own verified address and a read of session metadata.

### D9. Locks

**Choice.**
- Judged writes keep `admin-last-holder`'s lock order: protected-privilege locks, import lock, group, organization and role rows, user rows in id order, then identifier locks.
- The guard adds no advisory lock. Two orderings make the rules hold under concurrency:
  - `ReplaceGrants` already locks the role row `FOR UPDATE`;
  - `AddAssignment` and `SetPrimary` gain `SELECT … FOR SHARE` on the role row they name, taken in the role-row position.

  An assignment racing a grant replacement on the same role is therefore judged after it, against the new grants.
- The actor's own role grants are read without a lock.

**Accepted:** an actor whose own role loses a privilege while their write is in flight is judged against what was committed when their statement ran. This is the same as a request authorized a moment before a revocation.

### D10. Errors

**Choice.**
- `admin.ErrEscalation = errors.New("admin: the change exceeds what the actor may do")`.
- `admin.EscalationError{Rule string}` wraps it. Rule names are exported constants, `RuleTarget` etc.
- Text names the rule and never a user, role holder or value.
- `scope` returns `admin.ErrNotFound`. A rolled-back after-check returns `ErrNotFound` too.
- The error-reasons requirement is modified to list the escalation reason.

**Archive order:** whichever change that edits that requirement block archives second rebases onto the other.

## Decisions awaiting confirmation

These come from the Claude Doc "scrty Admin Endpoints: Open Decisions". The specs and tasks follow the recommended option. A different choice changes the named requirements and tasks, through `/opsx:update`.

| Id | Question | Recommended (written into the specs) | Alternatives and what changes |
|---|---|---|---|
| Choice 1 | Which users may an administrator act on? | **Target rule**: only users whose effective privileges are a subset of the actor's (D3, D4 `target`) | **Protected list only**: replace `target` with a named list, like `ProtectedPrivilege`. Changes the target requirement and tasks 3.x. **No check**: drop `target`. The takeover in the Claude Doc stays open behind only the 24 h cool-down |
| Choice 3 | Is organization scope checked after the write too? | **All four rules**: before and after check, forced organization on create, `move` at `all`, no self-edit (D4 `scope`, `organization`, `move`, `self`) | **Allow self-edit of the name**: adds a per-field exception to `self`. **Before only**: drops the after-check and `move`, leaving the three escapes open |
| Choice 5 + decision A | What does the actor "hold"; who writes roles? | **The role the request is authorized under** (D2); role writes need `all` scope (D4 `tenant`) | **Every role held**: D2 reads all assignments, which lets a dormant role grant. **Primary only**: ignores switched roles |
| W1 (new) | Guards on by default? | **Opt-in** (`WithWriteGuards`), required by `admin-endpoints` (D1) | **On by default** with `WithoutWriteGuards`: breaking after v0.7.0, and refuses consumers' own self-service calls through `admin` |
| W2 (new) | What does a target hold? | **Every in-force assignment** (D3) | **Primary only**: cheaper, but a dormant stronger role is unprotected |
| W3 (new) | Is a system actor judged? | **No**: in-process automation is trusted, as `ErrNoActor` already distinguishes it | **Judge it as holding nothing**: every system write would be refused, which breaks imports and migrations |

Decided already, and recorded here for completeness:
- **Choice 4 (2026-12-03):** the rules run inside the store's transaction, as this change.
- **Choice 2 (2026-12-03):** the field allowlist, never accepting `email_verified_at`, and the 24 h cool-down. It belongs to `admin-endpoints` and `admin-password-reset-trigger`, not here.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Help-desk actor edits, deactivates, deletes or unassigns a stronger user | Handled, tested | `EscalationError{target}`; nothing written |
| Target holds a dormant stronger role (non-primary assignment) | Handled, tested (D3) | `EscalationError{target}` |
| Actor switched to a weaker role tries to grant the primary role's privilege | Handled, tested (D2) | `EscalationError{grants}` |
| Actor assigns a role granting a privilege they lack, or at a wider scope | Handled, tested | `EscalationError{grants}` |
| `ReplaceGrants` makes an existing holder stronger than the actor | Handled, tested | `EscalationError{grants}`; grants unchanged |
| Assignment races a grant replacement on the same role | Handled, tested (race suite, D9 `FOR SHARE`) | The later one is judged against the earlier's result |
| Non-super actor sets a super flag or assigns a super role | Handled, tested | `EscalationError{super-role}` |
| Assignment outlives the actor's own role | Handled, tested | `EscalationError{validity}` |
| `own`-scoped actor writes a role, or assigns an `all`-scoped role | Handled, tested | `EscalationError{tenant}` |
| Actor edits their own record or assignments | Handled, tested | `EscalationError{self}` |
| `own`-scoped actor reads or writes a user of another organization | Handled, tested | `ErrNotFound`, same statement as an unknown id |
| `own`-scoped actor moves a user, or themselves, to another organization | Handled, tested | `EscalationError{move}` (before); `ErrNotFound` and rollback (after-check backstop) |
| `own`-scoped actor creates a user in another organization | Handled, tested | `EscalationError{organization}` |
| `own`-scoped actor has no organization | Handled, tested | `EscalationError{no-organization}` |
| Actor lacks the administration privilege the write maps to | Handled, tested | `EscalationError{privilege}` |
| Out-of-scope id answers at a different cost than an unknown id | Handled, tested: one statement for both (D5); timing measured in `admin-endpoints` with the existing harness | Same miss |
| Actor's role loses a privilege while the write is in flight | Accepted (D9) | Judged against the state committed when the statement ran |
| Target strengthened between `CheckTarget` and the reset or session read | Accepted (D8) | The action runs once; the next call is refused |
| Context has no principal but a system actor | Accepted (W3) | Not judged |
| Consumer's own authorizer, comparer or role loader differs | Accepted, documented, as in `admin-last-holder` D2 | Guard and request-time judgement may differ |
| Guard option on a non-identity store | Handled, tested | Configuration error at construction |
| Several store instances configured differently | Accepted, documented | Only writes through the guarded instance are judged |
| Write inside a caller's transaction at REPEATABLE READ or stricter | Handled, tested (existing `requireReadCommittedAmbient`) | `ErrIsolationTooStrong` |
| Write inside a caller's READ COMMITTED transaction holding earlier locks | Accepted, documented, as in `admin-last-holder` | Possible `40P01` as a storage error |
| Storage error while loading the actor's privileges | Handled, tested | Storage error; nothing written; never treated as "holds nothing" or "holds all" |
| `ReplaceGrants` holder check over a role with very many holders | Accepted: one `EXISTS` statement, not a per-user loop; administrative and rare | Slower grant replacement |
| A consumer store without the guard port | Accepted: `Guards()` reports disabled; `admin-endpoints` refuses it at construction | `ErrConfig` there |

## Risks / Trade-offs

- **[Extra statements per judged write]** → The actor's privilege set is one indexed read by role name. The target's is one statement over their in-force assignments. Administrative writes are rare.
- **[A user with unusual privileges can only be managed by someone holding them all]** → This is the intended cost of choice 1. A super-role holder can always act. The godoc tells consumers to give help-desk roles the privileges ordinary staff hold.
- **[Guards off by default leaves direct service users unprotected]** → This is documented in the package doc and the option godoc. `admin-endpoints` requires the guards.

## Migration Plan

1. Release in the next minor. The change is additive and opt-in. No schema migration is needed: every statement reads existing columns.
2. To adopt:
   - pass `WithWriteGuards()` to every identity store that writes;
   - add the `scrty` administration resources to the catalogue;
   - map `admin.ErrEscalation` to 403.
3. Rollback: remove the option.

## Open Questions

Deferrable. None of them changes the specs or tasks:
- **Extra rules from the consumer.** Should a consumer be able to add escalation rules, never remove them? A hook could run after the built-in rules inside the transaction.
- **Empty list instead of 403.** Should an `own`-scoped actor with no organization see an empty list instead of 403? The 403 is kept for now as a misconfiguration signal.
- **Group-scoped administrators.** A hook that maps the actor to a set of organizations or a group. Its shape is decided in `admin-endpoints`, which owns the tenancy override.

## References

### Researched (accessed 2026-12-02)

- **D4 `target`, `grants` (function-level authorization against the user hierarchy):** [OWASP API Security Top 10 2023, API5 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization). It reviews functions against the hierarchy, roles and groups.
- **D4 `scope`, D5 (object-level checks):** [OWASP API Security Top 10 2023, API1 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization). It requires object-level checks and prescribes no status.
- **D4 `scope`, D5 (404 hides existence):** [RFC 9110, 15.5.4-15.5.5](https://www.rfc-editor.org/rfc/rfc9110.html). A server may answer 404 to hide that a forbidden resource exists.
- **D4 `scope` (cross-tenant controls):** [OWASP ASVS 5.0, V8 Authorization](https://raw.githubusercontent.com/OWASP/ASVS/master/5.0/en/0x17-V8-Authorization.md), 8.4.1 (L2).
- **D4 `scope` (how products bind an administrator to a tenant):**
  - [Okta management API, roles guide](https://developer.okta.com/docs/api/openapi/okta-management/guides/roles/): role plus resource set;
  - [Zitadel API introduction](https://zitadel.com/docs/apis/introduction): organization header, defaulting to the caller's own.

### Primary documentation

- **D2, D3 (what a principal holds):** reasoned from scrty's own settled specs: `authorization` (active role, primary grant, validity window, super role, scope, name comparison) and `http-security-chain` (switchable roles). The established design had no administrative escalation rules, so every rule here is new design, not a departure.
- **D9 (locks):** [PostgreSQL 18 documentation, Explicit Locking: Row-Level Locks](https://www.postgresql.org/docs/18/explicit-locking.html#LOCKING-ROWS). `FOR SHARE` conflicts with `FOR UPDATE`.
