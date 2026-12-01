# Design

## Context

See proposal.md for the motivation. The current state:

- **`Users.Update`** revokes after a committed rename (`admin/users.go:402-420`):
  - it uses `detach.Bounded` with `detach.RevocationTimeout`, a 10-second const (`internal/detach/detach.go:33`);
  - it reports `UserUpdated` first;
  - on a failure it returns the updated user with `fmt.Errorf("%w: %w", ErrSessionsNotRevoked, err)`.

  `TestUpdate_SessionRevocationDetached` proves the detachment with `testing/synctest`. No injectable bound exists.
- **`setActive`, `Delete` and `SetPassword`** commit, report their event (`UserArchived`, `UserDeleted`, `AuthnPasswordChange`) and return. They never touch a revoker. `setActive` returns early, with no write, when the flag already has the target value.
- **`SessionRevoker`** (`admin/ports.go:170-180`) has one method, `DeleteByUser(ctx, user)`, which `*session.Sessions` satisfies.
- **Grants.** `*oidcprovider.Provider.RevokeUserGrants(ctx, user identity.UserID, cause string) error` revokes every grant, offline included. Its `cause` is a plain string so that "a package declaring its own one-method port needs no import of this one". Ending a sign-in does not end an offline grant unless the client sets `EndGrantsWithSignIn` (`oidcprovider/endsignin.go`).
- **The actor.** `ActorFrom(ctx)` (`admin/actor.go:41`) returns the principal's user ID, or `system:<name>` from `WithSystemActor`, or `ErrNoActor`. It refuses a principal ID that begins with `system:`.
- **Requests from inactive users** are already refused (`httpsec/resolve.go:90`). What is missing is removal: the sessions must not revive, and the grants must end.

## Goals / Non-Goals

**Goals:**

- One rule for every account change that should sign a user out: commit, report, then revoke detached and bounded.
- Revocation that reaches offline provider grants, through a port that needs no import of `oidcprovider`.

**Non-Goals:**

- **A default revoker.** `admin` imports neither `session` nor `oidcprovider`.
- **Ending the user's other sign-ins on a self-service password set** (D2).
- **Revocation on import or rename.** Rename keeps its session rule; it revokes no grants, because grants belong to the user ID, not the username.
- **Retrying a failed revocation through the same call.** The caller calls the revoker again (D3).

## Decisions

### D1. One post-commit step for every revoking change

**Choice.** One helper, `endSignIns(ctx, userID, cause string, grants bool) error`, which:
1. runs `sessions.DeleteByUser`, when a session revoker is configured;
2. then runs `grants.RevokeUserGrants`, when a grant revoker is configured and `grants` is true;
3. runs both on one `detach.Bounded(ctx, detach.RevocationTimeout)` context;
4. joins their errors, wrapped in `ErrSessionsNotRevoked`, or in its bound-reached variant.

The rename path moves onto it, with `grants=false`, without any change in behaviour.

```
  caller ---> Users.Update(rename) / Deactivate / Delete / SetPassword
                 |
                 | 1. ActorFrom(ctx)          ErrNoActor        -> stop, nothing written
                 | 2. validate, policy        refusal           -> stop, nothing written
                 | 3. store write (version)   stale / not found -> stop, nothing written
                 | 4. report event + audit    always once committed
                 | 5. endSignIns (detached, 10 s bound)
                 |      sessions.DeleteByUser       (session revoker set)
                 |      grants.RevokeUserGrants     (grant revoker set, not rename)
                 |      ok   -> return result
                 |      fail -> return result + ErrSessionsNotRevoked(cause...)
                 v
  session manager -> EndUserSessions -> observers (provider ends sign-in grants)
  provider        -> every grant revoked, offline included, cause recorded
```

| Call | Sessions revoked when | Grants revoked when | Grant cause |
|---|---|---|---|
| `Update` | the stored username changed | never | – |
| `Deactivate` | active became inactive | the same | `admin_deactivation` |
| `Delete` | the soft delete committed | the same | `admin_deletion` |
| `SetPassword` | written, and the caller's principal is not the user | written, including a self-service set (D2, amended after review) | `admin_password_set` |
| `Reactivate`, import, other updates | never | never | – |

**Alternatives considered:**
- **Revoke inside the store transaction.** Rejected: the session or provider store may be another database, and a revocation failure would undo an account change the administrator meant to make.
- **One option governing both sessions and grants.** Rejected: one option never governs two subsystems (project rule). Recovery has the same split.

### D2. Self-service is "the caller's principal is the user"; a system actor never is

**Choice.**
- `SetPassword` skips revocation only when `identity.PrincipalFromContext(ctx)` yields a principal whose `ID` equals the target. IDs are compared exactly, since they are opaque.
- A system actor (`WithSystemActor`) never counts as the user, even for a target ID that begins with `system:`.

**Why.** `DeleteByUser` would end the caller's own sign-in. `admin` cannot tell which session that is: it does not depend on `httpsec`, where the current session lives. Ending the user's *other* sign-ins after a self-service change belongs to the flow that holds the current session, through `session.Sessions.EndOtherSignIns`.

**Consequence, documented.** A consumer job that sets a user's password under `WithSystemActor`, such as a recovery flow, now signs that user out.

**Amended after review (2026-12-02): grants are revoked on a self-service set too.** The reason above
concerns sessions only: `admin` cannot tell which session is the caller's. Grants carry no such
ambiguity, and a user who changes her password after a compromise expects an attacker's offline
refresh token to stop working. `session.Sessions.EndOtherSignIns` does not reach offline grants, so
skipping them would leave that token live with no library path to end it. A self-service
`SetPassword` therefore skips the session revoker and still calls the grant revoker. The user's own
relying-party sign-ins may need to consent again; that is the safe default (`library-design.md`), and
a consumer who wants otherwise omits `WithGrantRevocation` and revokes grants in its own flow.

### D3. `ErrSessionsNotRevoked` covers every revoking call

**Choice.**
- **Text.** It becomes `"admin: the user's sign-ins were not ended"`.
- **Godoc.** It now names every call, sessions and grants, and the detached context. The obsolete "or the context's when the context was cancelled after the commit" is removed.
- **What callers get:**
  - `SetPassword` and `Deactivate` return the updated user with the error;
  - `Delete` returns only the error, so `errors.Is(err, ErrSessionsNotRevoked)` means "committed, retry the revocation".
- **Retrying.** Calling the same method again revokes nothing: a repeat deactivation writes nothing, and a second delete is not found. The godoc says to call `SessionRevoker.DeleteByUser` and `GrantRevoker.RevokeUserGrants` directly.

### D4. The grant revoker port

**Choice.** `type GrantRevoker interface{ RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error }` in `admin/ports.go`, with `//go:generate mockgen -typed`. `WithGrantRevocation(revoker GrantRevoker) UsersOption`. A nil value, typed nil included, fails `NewUsers` with `ErrConfig`.

**Default:** none.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A slow session revoker uses the whole bound, leaving the grant revoker an expired context | Handled, tested (review fix): each revoker gets its own detached, bounded context | Grants are still revoked; a session failure is reported in `ErrSessionsNotRevoked` |
| A consumer revoker returns an error with a cyclic, panicking or over-wide unwrap chain | Handled, tested (review fix): each revoker error is sanitised (`porterr.SanitizeTo`) before it joins the chain | Walking the returned error's chain ends and does not panic |
| A consumer revoker returns an error whose own `Is` or `As` method panics | Accepted: sanitising walks `Unwrap` only, as `porterr` documents; the error's methods are the consumer's code | The panic surfaces where the caller calls `errors.Is`/`As` |
| A revocation fails after the change committed | Handled (review fix): logged at error level and reported as `event.GrantRevokeFailed` where grants failed, as the recovery flow does | The failure is visible to operators even when the caller discards the error |
| A revoker that sets its own bound (the OpenID Provider's 10 s revocation budget) | Accepted, documented: the library cannot shorten a bound the revoker sets for itself | The call can take up to the sum of both bounds |
| Session or grant revoker fails after a committed deactivation, deletion or administrator's password set | Handled, tested | Result (where returned) plus `ErrSessionsNotRevoked` wrapping the cause; event emitted; change committed |
| A revoker hangs | Handled, tested (`synctest`) | Return within the 10 s bound with `ErrSessionsNotRevoked` and `context.DeadlineExceeded`. Latency up to 10 s is accepted |
| Caller cancels after the commit | Handled, tested | Revocation still runs, detached |
| Stale version, refused password, missing actor, not found, repeat deactivation | Handled, tested | The usual error, or success with no write; no revoker called |
| Self-service password set | Handled, tested | No revocation; other sign-ins stay until the self-service flow ends them |
| System actor sets the user's own password | Handled, tested, documented | Signs the user out |
| Retrying through the same call after a failed revocation | Accepted, documented | No effect; call the revoker directly |
| A sign-in that loaded the user as active just before the deactivation commits creates a session after `DeleteByUser` | Accepted, documented | That session is refused on each request while the user is inactive, and revives on reactivation |
| Users deactivated before the upgrade | Accepted, documented | Their sessions stay stored. The consumer revokes them once by hand |
| Consumer wraps calls in its own transaction | Accepted, documented (unchanged) | Revocation runs when the store returns. Such consumers leave the options out and revoke after their own commit |
| Offline grants, with no grant revoker configured | Accepted, documented | They survive, as today. The godoc names `WithGrantRevocation` |

## Risks / Trade-offs

- **[More sign-outs for existing `WithSessionRevocation` users]** → the intended fix, recorded under *Changed*.
- **[`Delete` callers that treat any error as failure]** → the godoc and changelog explain it. The sentinel distinguishes the two.
- **[The requirement title still says "A rename's session revocation outlives its caller"]** → the title is kept so the delta matches the existing block. Its text now covers every revoking call.

## Migration Plan

1. Release in the next minor (*Changed* and *Added*).
2. Provider deployments add `admin.WithGrantRevocation(provider)`.
3. Callers that check `Delete`'s error treat `ErrSessionsNotRevoked` as "deleted, revocation pending".
4. Rollback: remove the options.

## References

### Researched (accessed 2026-12-02)

- **D1: why account changes end sessions.** [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html): sessions are renewed or invalidated after "password changes, permission changes", and all session IDs of one logical session are revoked together.
- **D2: why self-service keeps the current sign-in.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): after a change, end the other sessions or ask the user. The flow that holds the current session makes that choice.

### Primary documentation

- **D1, D3: the rules this extends.** Reasoned from scrty's own settled specs:
  - `security-administration`: rename revocation and its detachment;
  - `sessions`: end observers;
  - `account-recovery`: grant revocation after a security event, with separate session and grant options.
