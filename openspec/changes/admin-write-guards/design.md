# Design

## Context

See proposal.md for the motivation. Current state on main (`dbbf3d5a`):

- **The judged write.**
  - `atomicallyJudged(ctx, op, judged, fn)` runs in each of the three stores: `store/{sqlstore,pgxstore}/protected.go:155`, `store/gormstore/protected.go:157`.
  - With protection configured it first checks the isolation (`requireReadCommittedAmbient`, which refuses a stricter one with `ErrIsolationTooStrong`).
  - It then runs `(*protection).judge` (`store/sqlstore/protected.go:179`):
    1. advisory locks per protected privilege, in key order;
    2. `holdersExist` at the store clock;
    3. the write;
    4. the check again;
    5. `admin.LastHolderError` on a loss, then roll back.
  - Its inputs are `judged`, `now`, `write`, `ctx` and the transaction. It sees no actor and no target.
- **Calls judged by last-holder protection**, in all three stores:
  - `UpdateRole`, `DeleteRole`, `ReplaceGrants`;
  - `AddAssignment`, `RemoveAssignment`, `SetPrimary`;
  - `SetActive`, `DeleteUser`, `ImportUser`;
  - the identity port's `Update`.

  The archived `admin-last-holder` design (D4) lists when each one is judged. A change that cannot remove a holder is not judged and does not wait on the protection (settled `security-administration`, "Every administrative change that can remove a holder is judged").
- **What a holder is.** `admin.ProtectedPrivilege`'s godoc and the settled spec (`security-administration`, "A holder is judged as the default privilege authorizer judges a request"): a user is active and not deleted, and the first primary assignment in force at the store's clock time has a non-blank role that is a super role or grants the privilege at scope all. Role names compare exactly. The holder statement reads the super flag from the assignment's copy, `a.super_role` (`internal/pgschema/admin_holders.go:61-79`), which the store keeps equal to `scrty_roles.super_role` on every write it makes (`copySuperRole`, `admin_users.go:953`).
- **Role names** are unique byte for byte (`store/migrate/identity/20261201000000_identity.sql:33`), and every role statement matches `name = $1` exactly (`internal/pgschema/admin_roles.go:88,93,108`). `Ops` and `ops` can be two roles.
- **The actor.**
  - `admin.ActorFrom(ctx)` (`admin/actor.go:41`) returns the principal's id, else `"system:<name>"` from `WithSystemActor`, else `ErrNoActor`. A principal with an empty id falls through to the system actor.
  - The system-actor key is unexported (`admin/actor.go:12`); a store cannot tell a system actor apart today.
  - `Users.PurgeExpiredReservations` (`admin/reservation.go:99-106`) names no actor. It runs from `UsernameReservationExpiryTask`, usually on a bare context.
- **The principal.**
  - `identity.Principal` has `ID`, `Roles`, `ActiveRole *AssignedRole`, `Organization *Organization` and `Kind`.
  - `AssignedRole` has `Name`, `Primary`, `SuperRole`, `StartDate`, `ValidUntil` and `ValidAt(at)`.
  - Under `httpsec.WithSwitchableRoles` (`httpsec/options.go:437`), `ActiveRole` is the role the session switched to, while it is still in force. Otherwise it is the first in-force primary grant (`identity.PrincipalFromDetailsAt`).
- **The default authorizer** (`authorize/privilege.go:134-151`) refuses a role name that is blank after `strings.TrimSpace`, then trusts the principal's `SuperRole` flag without asking the store.
- **Self-service writes through the identity port** run under the user's own principal: password rehash (`authenticate/password/rehash.go:50`), password reuse (`authenticate/password/reuse.go:351`), password reset (`authenticate/passwordreset/ports.go:28`), OIDC broker provisioning (`authenticate/oidc/broker.go:49`).
- **`Users.SetPassword`** (`admin/users.go:763-820`) runs the password policy, which hashes the new password and records the current hash in the history, before it calls the store.
- **Accessors.** `admin.Users` exposes neither its session revoker nor its grant revoker (`admin/users_options.go:317`, `:374`). The stores expose no protection report.
- **Conformance.**
  - The last-holder suite is `test/admin/conformance_last_holder.go`, with `RunLastHolderSuite`, `ProtectionFixture`/`ProtectedFixture` (including `HoldProtection`, `:43-60`), and per-store wrappers on a database of their own.
  - The toy store and its mutations are in `test/admin/conformance_guard_test.go` (`admin_stub` tag); `TestAdminSuiteIsLoadBearing` runs them. `together` and `raceRounds = 8` are in `test/admin/conformance.go`.

## Goals / Non-Goals

**Goals:**

- Through a guarded store, no write of the administration ports made under a principal, concurrent or not, succeeds unless the actor's active role is a super role at the time of the write.
- No administrator changes their own record or assignments through the administration ports.
- No change leaves an installation that had a super-role holder without one.
- One configuration point, honoured by every administration-port write of the identity store.

**Non-Goals:**

- **Administrators who are not super** (decided 2026-12-06). Privilege-based administrators, the target rule, grant limits and organization scope belong to `admin-delegation`, an opt-in to come.
- **Authorizing the HTTP request.** The endpoints check the super role themselves (`admin-endpoints`). The guard repeats it as a backstop.
- **Judging reads.** See D2.
- **Judging the identity port's writes** with `super-actor` or `self` (D2). They are self-service and sign-in, not administration. Only last-super applies to them.
- **Mirroring a consumer's own authorizer or role loader**, as `admin-last-holder` D2 already accepts.
- **Guarding writes that bypass the store**, or a system actor's calls, except the last-super rule (D4).
- **An in-memory production implementation.** The `admin_stub` toy store implements the guards for the suite's mutation tests only.
- **Events for refusals.** A refused write emits nothing, as today. The endpoints add the refusal event (`admin-endpoints` D11).

## Decisions

### D1. Opt-in on the identity store, beside last-holder protection (decided 2026-12-06)

**Choice.**
- Each shipped store module gets `WithWriteGuards() Option`, honoured only by `NewIdentityStore`, like `WithProtectedPrivileges`. Any other constructor refuses it with the configuration error.
- When on, every judged write (D2) applies the rules, and the last-super rule (D4) applies to every call that can remove a super-role holder.

**Default:** off. The store behaves exactly as today.

**Override:** the option itself. No rule can be switched off one by one: a rule that can be removed is a rule an option can silently degrade (library-design rule 4). Consumers who want fewer rules leave the guards off.

**Why opt-in.**
- scrty is tagged (v0.7.0). Turning the guards on by default would refuse calls existing consumers make today: an application's own profile page calling `Users.Update` for the signed-in user would hit the `self` rule, and any non-super caller the `super-actor` rule.
- The safe default is still reached where it matters. `admin-endpoints` refuses to build over a store without the guards, through the accessor in D6.

**Recommended pattern, documented.** An application that also uses `admin.Users` for its own non-administrative writes builds those services over a second, unguarded identity store instance. Only writes through the guarded instance are judged.

**Alternative considered:** on by default, with `WithoutWriteGuards()`. Safer for direct service users, but breaking after a tag.

### D2. Only a super-role holder administers (decided 2026-12-06)

**Who the actor is.** The store decides from the context, with `ActorFrom`'s precedence:
1. a principal with a non-empty id: judged;
2. otherwise, a system actor (`admin.WithSystemActor`): not judged by `super-actor` or `self`; trusted in-process automation. A new exported `admin.IsSystemActor(ctx) bool` lets the store tell, mirroring `ActorFrom`;
3. otherwise: the write is refused with `admin.ErrNoActor` before anything is written. A consumer calling the store port directly with a bare context is refused, never judged as trusted.

**Rule `super-actor`.** A judged write is refused with `admin.EscalationError{Rule: RuleSuperActor}` unless the actor's active role is a super role **as stored at the time of the write**:
- a nil `ActiveRole`, or one whose name is blank after `strings.TrimSpace` (as the default authorizer judges it), is refused;
- otherwise the guard reads `scrty_roles.super_role` of the role whose stored name **equals `ActiveRole.Name` exactly**, as every role statement matches (Context). Nothing is folded or trimmed for the lookup, so a look-alike role (`OPS` beside the super role `ops`) never matches it;
- the read runs inside the write's transaction, after the advisory locks, with a row lock (D5);
- a role that is not stored, or is stored without the super flag, is refused;
- a role name the store cannot even bind (a NUL byte, invalid UTF-8) is refused as `super-actor`, not reported as a storage error;
- any other storage error while reading it fails the write with that error, unjudged: never treated as "super" or "not super".

**What is trusted.** The principal's role name, because the chain built it at request time. Whether the user still holds an in-force assignment of that role, or is still active, is not re-read.

**Which writes are judged.** Every write method of the administration store ports (`UserStore`, `ImportStore`, `RoleStore`, `GrantStore`, `AssignmentStore`, `GroupStore`, `OrganizationStore`), listed from the interfaces with gopls, except:
- `PurgeUsernameReservations`: maintenance that deletes only reservations that have already ended, run by a scheduled task that names no actor;
- the identity port's writes (`Provision`, `Update`, and the credential, MFA and lockout writes). They are sign-in and self-service under the user's own principal. Judging them with `super-actor` or `self` would break login on a guarded store. Last-super still applies to an `Update` that names roles (D4).

When the guards are on, every judged write runs through the store's guarded path (the actor decided first, then the locks and rules below); `atomicallyJudged` stays the path with the guards off.

**The services judge before they read.** Some service calls read the target before writing: a rename (to revoke sessions under the old name) and every call with an audit sink (to record the before state). Under the guards, those calls first ask the store (D7): `CheckTarget` for a call on a user, `CheckActor` for a call on a role, its grants, a group or an organization. Without it, the read would answer stale-update or not-found before the store could judge, telling a non-super actor whether a target exists and giving a super actor editing themselves stale-update instead of `self`. Calls with no pre-read are judged by the store alone.

**Order.** `super-actor` runs first, then `self` (D3), both before the write's existence and version checks. A non-super actor always learns only that they are not super; a super actor editing themselves with a stale version gets `self`, not stale-update (relied on by `admin-endpoints` D4).

**Reads are not judged.** Listing and reading users, roles and assignments change nothing and grant nothing. The endpoints gate them at the HTTP layer, and judging them in the store would refuse an application's own non-super reads through a guarded store for no protection the write rule does not already give.

**`SetPassword` judges before it hashes.** Under the guards, `Users.SetPassword` calls `CheckTarget` (D7) before the password policy runs, so a refused call writes no history row and spends no hashing work. The store judges again inside the write.

**Why re-read the flag rather than trust the principal.** The principal was built when the request began. A super flag cleared while the request is in flight would otherwise still administer. The row lock serializes the write with a concurrent `UpdateRole` that clears the flag: the write commits before the clearing, or is judged after it.

**Alternatives considered:**
- **Trust the principal's flag**, as the default authorizer does. No statement, but a demotion in flight is not seen, and the backstop judges nothing the HTTP layer has not already judged.
- **Judge in the `admin` services instead of the store.** Covers consumer stores with no port, but runs outside the write's transaction, so a demotion in flight passes.

### D3. No administrative write to one's own record

**Choice.** Rule **`self`**: `UpdateUser`, `SetActive`, `DeleteUser`, `SetPassword`, assignment writes and `ImportUser` whose target user is the actor are refused with `admin.EscalationError{Rule: RuleSelf}`. For `ImportUser` the target is the payload's user id. Ids compare as the store identifies users; the shipped stores accept only canonical lower-case UUIDs (`internal/storekit/storekit.go:260-266`), so a differently spelled id cannot slip past. A consumer store implementing the port must compare its own canonical form.

**Why** (decided 2026-12-06): an administrator's own email, password and roles go through the self-service flows, which prove ownership of a new address and require re-authentication. An administration write would skip both. It also stops an administrator deactivating or unassigning themselves by mistake.

**Not covered:** role writes are not "self", even on a role the actor holds. Clearing one's own role's super flag is judged by D4.

### D4. The last super-role holder cannot be removed

**Choice.** With the guards on, the store also protects the last super-role holder, through the last-holder machinery:
- **Holder:** a user who is active and not deleted, and whose first primary assignment in force at the store's clock time has a non-blank role whose assignment copy of the super flag (`a.super_role`) is set. This is the super half of the existing holder definition, read by the same statement logic.
- **Judged changes:** those that can remove such a holder: clearing a role's super flag, a forced role delete, removing or re-marking an assignment, adding a primary assignment, deactivating or deleting a user, import, and an identity-port update that names roles.
- **Mechanism:** a transaction-scoped advisory lock with a key of its own, taken in key order with the protected-privilege locks, **only by those changes**; holders checked before and after the write; a loss refused with `admin.LastSuperHolderError()`, then rolled back. Its text is fixed: `admin: the change would remove the last super-role holder`. It wraps `admin.ErrLastHolder` and names no role or user.
- **Applies to every call**, a system actor's and an identity-port update's included, as last-holder protection does.
- **An installation with no super-role holder is not blocked**, and the store logs it as `reportNoHolder` does for a protected privilege.

**Why built in** (decided 2026-12-06): under super-only, losing the last super-role holder locks every administrator out. A consumer could approximate it by protecting a privilege only super roles hold, but that is easy to forget.

**Override:** none, as for every rule (D1).

**Accepted:**
- Holders count by primary assignment only. A user who holds a super role only as a non-primary assignment can administer after switching to it, but does not count. The protection therefore refuses in some cases where an administrator would remain, never the reverse.
- Holders are counted by the assignment's copy of the flag; `super-actor` reads the role's own flag. They agree while every write goes through the store. A write made outside the store that sets one and not the other is not mirrored.
- An OIDC broker sign-in whose role sync would demote the last super-role holder is refused with `ErrLastHolder`, so that sign-in fails. The consumer keeps another super-role holder, or one whose role is not synchronised from claims.
- One advisory lock serializes every super-holder-removing write in the installation. Administrative writes are rare.

**Recovery.** With the guards on and no super-role holder, no principal can administer. A system actor still can: create or restore a super administrator under `admin.WithSystemActor`, in-process.

### D5. Locks

**Choice.**
- Judged writes keep `admin-last-holder`'s lock order: protected-privilege and last-super advisory locks (only for writes that can remove a holder), import lock, group, organization and role rows, user rows in id order, then identifier locks.
- **A write that cannot remove a holder takes no advisory lock**: only the actor's role-row lock below, so the settled "unrelated change does not wait" still holds for the protection.
- The actor's role row is locked in the role-row position. **Every role row a judged write locks, the actor's included, is locked once, in stored-name byte order, in the strongest mode the write needs on it:** `FOR UPDATE` where the write changes or deletes that role, `FOR SHARE` for the actor's role, `FOR KEY SHARE` for a role the write grants.
- **Accepted:** byte order can differ from the database collation that `KnownRoles` reads in, on a write that is not judged (a system actor's or an identity-port write). No deadlock follows: such a write takes only `FOR KEY SHARE` role locks, which conflict only with `FOR UPDATE`, and a judged write holds `FOR UPDATE` on at most one role, so no wait cycle can form.
- `UpdateRole` and `DeleteRole` already take `FOR UPDATE` on their role. A write racing the clearing of the actor's super flag therefore waits for it, or makes it wait.

**Why one order and one mode per row.**
- Two administrators on different super roles, each updating the other's role, would otherwise each lock their own role and then wait for the other's: a deadlock (`40P01`). One order makes the second wait for the first.
- Two administrators on the same role, both updating it, would each take `FOR SHARE` and then need `FOR UPDATE`: a deadlock on the upgrade. Taking the strongest mode first makes the second wait.

### D6. Accessors

**Choice.**
- An optional interface `admin.GuardReporter` with `WriteGuards() admin.GuardReport` (`Enabled bool`, `Protected []ProtectedPrivilege`), implemented by the three identity stores. `Protected` is a defensive copy.
- Each service gains `Guards() GuardReport`. It reports the zero value when its store does not implement the interface.
- **Construction refuses partial wiring:** a store that reports guards on but does not implement `admin.TargetChecker` (D7) makes `admin.NewUsers` fail with the configuration error. Otherwise `CheckTarget` would answer nil and the routes that rely on it would skip every rule.
- `admin.Users` gains `RevokesSessions() bool` and `RevokesGrants() bool`.

**Why:** `admin-endpoints` refuses at construction a store without the guards, and a `Users` without session revocation and, beside the provider, without grant revocation. None of these is visible today.

**Accepted:** a consumer type that embeds a guarded store inherits `WriteGuards()` while it may override writes, so the report can say the guards are on when they are not judged. The godoc says a wrapper must report what it does.

### D7. A read-only target check

**Choice.**
- `admin.Users.CheckTarget(ctx, userID) error` takes the actor as D2 does, then, in a short read transaction:
  - no actor: `admin.ErrNoActor`;
  - a principal: `super-actor` (D2), without a row lock; then existence; then `self` (D3);
  - a system actor: existence only.
- Existence: an unknown or deleted user returns `admin.ErrNotFound`.
- It returns the same errors as a judged write. Without the guards it returns nil.
- `CheckActor(ctx) error` applies only the actor part: no actor gives `ErrNoActor`, a principal is judged by `super-actor` without a row lock, a system actor passes. The services use it before a pre-read of a role, its grants, a group or an organization (D2).
- Both read the actor's role flag alone, not the role's holder count.
- The store side is the optional port `admin.TargetChecker` (`CheckTarget` and `CheckActor`), required whenever the store reports guards on (D6); every service constructor refuses a store that reports guards on without it.

**Why:** the reset trigger and the session view act on a user without writing the identity store, yet they are administrative actions and need the same rules. `SetPassword` uses it to refuse before hashing (D2).

**Accepted:** the check and the later action are not atomic. An actor demoted in between acts once more. The window is one request, and the actions are a reset link sent to the user's own verified address and a read of session metadata. For `SetPassword` the later action is the judged write itself, which refuses a demoted actor; the password policy, which ran between the two, may by then have recorded the target's current hash in their password history. That entry is the target's own current password, and no new password is stored.

### D8. Errors

**Choice.**
- `admin.ErrEscalation = errors.New("admin: the change exceeds what the actor may do")`.
- `admin.EscalationError{Rule EscalationRule}` wraps it. `EscalationRule` is a named string type, as `password.Rule` is; rule names are its exported constants: `RuleSuperActor = "super-actor"`, `RuleSelf = "self"`. `admin-delegation` adds more.
- `admin.LastSuperHolderError()` wraps `admin.ErrLastHolder` (D4).
- `admin.IsSystemActor(ctx) bool` (D2).
- Text names the rule, or the fixed last-super text, and never a user, role holder or value.
- The error-reasons requirement is modified to list the escalation reason. `ErrLastHolder`'s godoc (`admin/errors.go:101-119`), which says no call returns it without protection configured, is corrected.
- The settled "Every administrative call names its actor" requirement, which says the services do not decide whether the actor may make the change, is modified: they do under the guards.

No other active change edits these two requirement blocks, so archive order does not matter for them. `admin-endpoints` modifies a different block (the audit port).

## Decided

All decided 2026-12-06:
- **Super-only administration.** The earlier escalation design (the target rule, organization scope, what an actor and a target hold) is kept for `admin-delegation`.
- **Checked at both layers**: the HTTP gate in `admin-endpoints`, and this backstop.
- **Opt-in**, required by `admin-endpoints` (D1).
- **A system actor is not judged**, except by the last-super rule (D2, D4).
- **`self` kept** under super-only (D3).
- **Last-super protection built in**, always on with the guards (D4).
- **The rules run inside the store's transaction** (decided 2026-12-03).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Non-super actor makes any judged write | Handled, tested (one case per port write method) | `EscalationError{super-actor}`; nothing written |
| Actor has no active role, or one blank after trimming | Handled, tested | `EscalationError{super-actor}` |
| Actor's active role names a role not stored | Handled, tested | `EscalationError{super-actor}` |
| Actor's active role is a look-alike of a super role (`OPS` beside `ops`) | Handled, tested (exact match) | `EscalationError{super-actor}` |
| Actor's role name cannot be bound (NUL, invalid UTF-8) | Handled, tested | `EscalationError{super-actor}` |
| Actor's role had its super flag cleared after the request began | Handled, tested | `EscalationError{super-actor}` |
| Clearing of the actor's super flag races the actor's write | Handled, tested (race suite, a write that takes no advisory lock, D5) | The write commits first, or is judged after and refused |
| Two super actors update each other's roles at once | Handled, tested (race suite, D5) | Both complete; no `40P01` |
| Two super actors update their shared role at once | Handled, tested (race suite, D5) | Both complete, or one gets stale-update; no `40P01` |
| Storage error while reading the actor's role | Handled, tested | Storage error; nothing written; never "super" or "not super" |
| Store port called with no principal and no system actor | Handled, tested | `ErrNoActor`; nothing written |
| Username-reservation purge on a bare context | Handled: not judged (D2) | Purges as today |
| Self-service or sign-in write through the identity port | Handled, tested: not judged by `super-actor` or `self` (D2) | Succeeds as today |
| OIDC broker role sync would demote the last super-role holder | Accepted (D4) | That sign-in fails with `ErrLastHolder` |
| Actor edits, deactivates, deletes, sets the password of, reassigns or imports themselves | Handled, tested | `EscalationError{self}` |
| Super actor edits themselves with a stale version | Handled, tested (D2 order) | `EscalationError{self}` |
| Refused `SetPassword` leaves a password-history row | Handled, tested (`CheckTarget` before the policy, D2) | Refused; nothing written |
| Actor demoted between `SetPassword`'s `CheckTarget` and its judged write | Accepted (D7) | Refused by the store; the target's current hash may already be in their password history; no new password stored |
| A service pre-read (rename, audit sink) runs before the store judges | Handled, tested (D2: `CheckTarget` / `CheckActor` first) | Non-super: `super-actor`; super actor on self: `self`, whatever the version |
| Actor demoted between a service's pre-read check and its read | Accepted (D7): the check and the read are not atomic | The demoted actor may see not-found or stale-update for that one call; the judged write still refuses them, so nothing is written |
| Non-super principal's holder-removing writes take the installation-wide advisory locks before being refused | Accepted: the locks must precede the role-row read that judges the actor (D5); the cost is contention for one short transaction, and administrative writes are rare | Refused; concurrent holder-removing writes may wait for it |
| Last super-role holder deactivated, deleted, unassigned or re-marked | Handled, tested | `ErrLastHolder` (last-super text); rolled back |
| Super flag cleared on, or force delete of, the only role held by the last super-role holder | Handled, tested | `ErrLastHolder`; rolled back |
| Two changes each removing one of the last two super-role holders | Handled, tested (race suite) | One commits, the other gets `ErrLastHolder` |
| Installation with no super-role holder yet | Handled, tested | Not blocked; logged |
| No super-role holder and the guards on | Accepted, documented (D4 recovery) | No principal administers; a system actor can restore one |
| A write that cannot remove a holder waits on the advisory lock | Handled, tested (D5; `RunLastHolderSuite` with guards on) | It does not wait |
| Last super-role holder's assignment end date passes | Accepted, documented as for last-holder protection | Nothing refuses it; keep one holder on an assignment with no end date |
| Super role held only as a non-primary assignment | Accepted (D4) | Not counted as a holder; protection refuses earlier, never later |
| Role flag and assignment copy diverge through a write outside the store | Accepted (D4) | Holder count and `super-actor` may disagree |
| Actor loses their role assignment, or is deactivated, while the write is in flight | Accepted (D2) | The name is trusted; the flag is judged as stored |
| Actor demoted between `CheckTarget` and the reset or session read | Accepted (D7) | The action runs once; the next call is refused |
| Store reports guards on but has no `TargetChecker` | Handled, tested (D6, D7) | `ErrConfig` at every service constructor |
| Wrapper embeds a guarded store and overrides writes | Accepted, documented (D6) | Report says on; overridden writes unjudged |
| Typed-nil store, or a wrapper embedding a nil `GuardReporter` or `TargetChecker` | Accepted: a consumer wiring bug, as for every other port the services take | Panic at `admin.NewUsers` or at the first `CheckTarget` |
| Store's report turns on after construction while it has no `TargetChecker` | Handled, tested | `ErrConfig` from `CheckTarget` and from the services' pre-read checks, never nil |
| Consumer's own authorizer or role loader differs | Accepted, documented, as in `admin-last-holder` D2 | Guard and request-time judgement may differ |
| Guard option on a non-identity store | Handled, tested | Configuration error at construction |
| Several store instances configured differently | Accepted, documented (D1 pattern) | Only writes through the guarded instance are judged |
| Write inside a caller's transaction at REPEATABLE READ or stricter | Handled, tested (existing `requireReadCommittedAmbient`) | `ErrIsolationTooStrong` |
| Identity-port update naming roles (OIDC role sync) inside a caller's REPEATABLE READ transaction, guards on | Handled: judged by last super, so the isolation check applies even without protected privileges | `ErrIsolationTooStrong`, as for a protected store today |
| Malformed input (bad identifier, unstorable text) from a principal, guards on | Handled: judged as `super-actor` first (D2 order), so the input refusal runs inside the guarded transaction, after the actor's role-row lock | A non-super or no-actor call learns only that; a super actor gets the input error, possibly after waiting on a concurrent `UpdateRole` of their role, or a storage error if the database fails first |
| Identifier generator fails on `CreateRole` or `AddAssignment` | Handled, tested: the identifier is minted inside the write, after judging | A refused call never reaches the generator; an allowed call gets the generator error, with nothing written. Without the guards, a database outage now surfaces before the generator error |
| A role named by a principal's write is created after the ordered role locks | Handled, tested: a role absent at the ordered pass is reported not found to that write, as if the write ran first | `ErrNotFound`; no role-row lock outside the ordered pass |
| Write inside a caller's READ COMMITTED transaction holding earlier locks | Accepted, documented, as in `admin-last-holder` | Possible `40P01` as a storage error |
| A consumer-registered gorm callback alters a guard statement's result (gormstore) | Accepted: the super-holder read refuses an empty result rather than reading it as "no holder" (fail closed), as the existing protection does; a consumer callback that rewrites the store's statements is outside what the store can defend | The write fails with a storage error |
| An identity database not in UTF8 | Handled (existing) | Storage error naming the encoding |
| A consumer store without the guard port | Accepted: `Guards()` reports disabled; `admin-endpoints` refuses it at construction | `ErrConfig` there |

## Risks / Trade-offs

- **[Every administrator holds full power]** → Accepted for installations run by one governance team (decided 2026-12-06). A stolen administrator session can do anything an administrator can. The endpoints' recency, key-bound tokens and audit (`admin-endpoints`) narrow it; `admin-delegation` will offer least privilege.
- **[Extra statements per judged write]** → One indexed read of the actor's role row, and for holder-removing writes the holder check that last-holder protection already runs. Administrative writes are rare.
- **[One installation-wide lock for super holders]** → Serializes holder-removing administrative writes. They are rare.
- **[Guards off by default leaves direct service users unprotected]** → Documented in the package doc and the option godoc. `admin-endpoints` requires the guards.

## Migration Plan

0. Before turning the guards on, make sure a super administrator exists, or create one under `admin.WithSystemActor`.
1. Release in the next minor. The change is additive and opt-in. No schema migration is needed: every statement reads existing columns.
2. To adopt:
   - pass `WithWriteGuards()` to every identity store that administration writes through;
   - give administrators a super role;
   - map `admin.ErrEscalation` to 403.
3. Rollback: remove the option.

## Open Questions

Deferrable. None of them changes the specs or tasks:
- **Delegated administration.** Non-super administrators with the escalation rules: `admin-delegation`.
- **Extra rules from the consumer.** Should a consumer be able to add rules, never remove them? A hook could run after the built-in rules inside the transaction.

## References

### Researched (accessed 2026-12-02)

- **D2 (administrative functions restricted to an administrative role, checked deny-by-default):** [OWASP API Security Top 10 2023, API5 Broken Function Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization). Its prevention advice is that administrative functions check the caller's role and deny by default. Super-only meets it; the least-privilege refinement it also motivates is deferred to `admin-delegation`.

### Primary documentation

- **D2, D3, D4 (what a principal holds, the super role, holders, exact role names):** reasoned from scrty's own settled specs: `authorization` (active role, super role), `http-security-chain` (switchable roles) and `security-administration` (last-holder protection, holder definition, actor naming). The established design had no administrative write guards, so every rule here is new design, not a departure.
- **D5 (locks and deadlocks):** [PostgreSQL 18 documentation, Explicit Locking](https://www.postgresql.org/docs/18/explicit-locking.html): row-level lock modes (`FOR SHARE` conflicts with `FOR UPDATE`) and deadlocks.
