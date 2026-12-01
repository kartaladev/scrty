# Design

## Context

See proposal.md for the motivation. The current state:

- **`Users.Update`** revokes after a committed rename (`admin/users.go:402-420`):
  - it calls `detach.Bounded` with `detach.RevocationTimeout` (10 s);
  - it reports `UserUpdated` first;
  - on a failure it returns the updated user with `fmt.Errorf("%w: %w", ErrSessionsNotRevoked, err)`.
- **`setActive`, `Delete` and `SetPassword`** commit, report their event (`UserArchived`, `UserDeleted`, `AuthnPasswordChange`) and return. They never touch the revoker.
- **`SessionRevoker`** (`admin/ports.go:170-180`) has one method, `DeleteByUser(ctx, user)`, which `*session.Sessions` satisfies. Deleting a user's sessions reports `EndUserSessions` to the manager's end observers. The OpenID Provider is one of them, and ends the grants of those sign-ins.
- **The actor.** `ActorFrom(ctx)` (`admin/actor.go:41`) returns the principal's user ID, or `system:<name>` from `WithSystemActor`, or `ErrNoActor`.
- **Every request already refuses an inactive user** (`httpsec/resolve.go:90`). What this change adds is removal: the sessions must not come back on reactivation, and the end must be reported to observers.

## Goals / Non-Goals

**Goals:**

- One rule for every account change that should sign a user out: commit, report, then revoke detached and bounded.
- No new option, port method or error. The existing opt-in simply covers the changes it should always have covered.

**Non-Goals:**

- **A default revoker.** `admin` does not import `session`. A consumer who wants revocation already passes one.
- **Ending the user's other sign-ins on a self-service password change** (D2).
- **Revocation on import.** `Importer` writes given values for migration and never signs anyone out. This is unchanged and documented.
- **Revoking provider grants directly.** The provider observes the session ends. A consumer without session-bound grants has nothing more to end.

## Decisions

### D1. Revoke after every committed deactivation, deletion and administrator's password set

**Choice.** With a revoker configured, each of the three calls runs the same post-commit step a rename runs. It is factored into one helper, `revokeAfterCommit(ctx, userID) error`, which:

- runs `r.DeleteByUser` on `detach.Bounded(ctx, detach.RevocationTimeout)`;
- maps a failure to `ErrSessionsNotRevoked` wrapping the cause, or the bound-reached variant.

The rename path moves onto the same helper without any change in behaviour.

```
  caller ---> Users.Deactivate / Delete / SetPassword / Update(rename)
                 |
                 | 1. ActorFrom(ctx)          (ErrNoActor -> stop, nothing written)
                 | 2. validate, policy        (refusal   -> stop, nothing written)
                 | 3. store write (version)   (stale     -> stop, nothing written)
                 | 4. report event + audit    (always once the write committed)
                 | 5. revoker configured AND revoking change?
                 |        no  -> return result
                 |        yes -> DeleteByUser on detached, bounded ctx
                 |                 ok   -> return result
                 |                 fail -> return result + ErrSessionsNotRevoked(cause)
                 v
  session manager ---> EndUserSessions ---> end observers (OpenID Provider ends grants)
```

**What counts as a revoking change:**

| Call | Revokes when |
|---|---|
| `Update` | the stored username changed (unchanged rule) |
| `Deactivate` | the flag went from active to inactive (a write happened) |
| `Delete` | the soft delete committed |
| `SetPassword` | the password was written and `ActorFrom(ctx) != userID` |
| `Reactivate`, `Importer.Import`, any other update | never |

**Why after the event, as rename does.** The change has committed. Its event and audit must be delivered whatever happens to the revocation. The same rule is pinned for renames by the requirement "Every administrative change emits an event".

**Alternatives considered:**
- **Revoke inside the store transaction.** Rejected: the session store may be another database, and a revocation failure would then undo an account change the administrator meant to make.
- **A new option per call.** Rejected: one opt-in that means "sign the user out when their account changes" is the generic contract. Separate switches would be sugar the user asked to avoid.

### D2. A self-service password set revokes nothing

**Choice.** When the actor is the target user, `SetPassword` revokes nothing.

**Why.** `DeleteByUser` would end the caller's own sign-in, the one making the change. `admin` cannot tell which session that is: it does not depend on `httpsec`, where the current session lives (`httpsec.SessionFromContext`). Ending the user's *other* sign-ins after a self-service change belongs to the flow that holds the current session: the consumer's handler or the chain's password-change endpoint, through `session.Sessions.EndOtherSignIns`. The `WithSessionRevocation` godoc states this.

**Alternatives considered:**
- **Revoke all, including the caller's.** Rejected: a user who changes their password would be signed out mid-flow.
- **Add `DeleteByUserExcept` to `SessionRevoker` and read the session from the context.** Rejected: it breaks every custom revoker and makes `admin` depend on a context key owned by `httpsec`.

### D3. `Delete` and `SetPassword` report a failed revocation the way `Update` does

**Choice.**
- `SetPassword` returns the updated user with the error.
- `Delete` returns only the error. `errors.Is(err, ErrSessionsNotRevoked)` means "committed, retry the revocation".
- The godoc of each method and of `ErrSessionsNotRevoked` says so.

**Override.** None needed. A consumer who must retry calls the revoker again with the user ID.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Revoker fails after a committed deactivation, deletion or administrator's password set | Handled, tested | Result (where the call returns one) plus `ErrSessionsNotRevoked` wrapping the cause; event emitted; change committed |
| Revoker hangs | Handled, tested | Return within the 10 s bound with `ErrSessionsNotRevoked` and `context.DeadlineExceeded` |
| Caller cancels after the commit | Handled, tested | Revocation still runs, detached |
| Stale version, refused password, missing actor, or repeat deactivation | Handled, tested | The usual error, or success with no write; revoker not called |
| Self-service password set | Handled, tested | No revocation; the user's other sign-ins stay until the self-service flow ends them |
| A consumer that wraps calls in its own transaction | Accepted, documented (unchanged) | The revoker runs when the store returns, not at the outer commit. Such a consumer leaves the option out and revokes after its own commit, as the godoc already says for renames |
| Revocation succeeds but an end observer fails | Accepted, out of scope | Reported by the session manager as today; best effort |

## Risks / Trade-offs

- **[Consumers already using `WithSessionRevocation` now see sign-outs on deactivation and password resets]** → this is the documented intent of the option. It is recorded under *Changed*.
- **[`Delete` callers that treat any error as failure]** → `Delete` now returns an error for a committed deletion whose revocation failed. Mitigation: godoc and changelog, and the sentinel lets a caller tell the two apart.
- **[System actors]** → a password set by `system:<name>` counts as an administrator's and revokes, because a system process is never the target user.

## Migration Plan

1. Release in the next minor, with the *Changed* entry.
2. Consumers who check `Delete`'s error should treat `ErrSessionsNotRevoked` as "deleted, revocation pending".
3. Rollback: leave `WithSessionRevocation` out, then revoke on rename yourself as described in its godoc.

## References

### Researched (accessed 2026-12-02)

- **D1: why account changes end sessions.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): sessions are renewed or invalidated after "password changes, permission changes", and all session IDs of one logical session are revoked together.
- **D2: why self-service keeps the current sign-in.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): after a change, either ask the user whether to end their other sessions or end them automatically. The flow that holds the current session makes that choice.

### Primary documentation

- **D1, D3.** Reasoned from scrty's own settled specs, `security-administration` ("A rename can end the user's sessions when the consumer opts in", "A rename's session revocation outlives its caller"), and from `sessions` ("The manager reports each explicit end of a sign-in to its end observers").
