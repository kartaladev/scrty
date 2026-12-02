# Design

## Context

- **The resolve endpoint's order today** (`httpsec/password_change.go` `resolve`, about lines 286–400):
  1. Require a session.
  2. Work out the resolution.
  3. Rotate the session cookie to a successor (unless rotation is turned off).
  4. Revoke the user's provider grants, if opted in. It runs before the change, and a failure fails the change.
  5. Run the consumer's `ChangePasswordFunc`.
  6. Emit events, raise `credential_changed`, clear lockout failures, save.
- **Who reaches it.** It accepts any signed-in session, not only one that owes a change. It is both the forced-change exit and a self-service change.
- **What ends sessions.** `session.Sessions.EndOtherSignIns(ctx, user, current)` (`session/signins.go:238`) ends every other session of the user. It refuses a nil, empty-ID or foreign `current`. It keeps `current`'s family, and when `current` is the family's current head it also ends that family's predecessors (the store contract, `session/store.go:449-462`). It sends one `EndReport` per call (`session/end_observer.go:200-211`) with `KeptFamily` set, which the OIDC provider turns into `EndSignIn` for the ended sign-ins.
- **The rotation's grace window.** The settled `browser-session` requirement "Privilege changes rotate the cookie session" keeps the arriving identifier valid for a grace window after the password-change rotation. Passing the rotated successor as `current` would delete the arriving session at once and break in-flight requests (reproduced in the audit). Passing the arriving session keeps both it and its family's head, the successor.
- **Settled precedent: every password-setting path ends sessions after the write.**
  - password reset: "After the password is written, every session of the user SHALL be ended … A failure … SHALL be logged and reported as an event, and SHALL NOT undo the password change" (`password-reset`);
  - an administrator's password set ends sessions after commit, detached (`security-administration`);
  - account recovery ends them after the reset (`account-recovery`).
- **Ending sessions without proof is gated elsewhere.** `DELETE /sessions` requires a recent authentication ("Ending sign-ins SHALL require a recent authentication", `http-security-chain`). The resolve endpoint does not ask for one, so ending sessions before a change succeeds would hand any holder of a session that power without proof.

## Goals / Non-Goals

**Goals:**
- After a successful password change, no other session survives, by default, including one signed in with the old password while the change ran.
- A refused change ends nothing.
- A failure to end sessions after the change is visible (logged and reported as a security event) and recoverable (the user ends them from session management), as password reset already does.

**Non-Goals:**
- **A per-request "keep" choice in the request body.** The body belongs to the consumer's `ChangePasswordFunc`, and the library does not interpret it (`library-design.md` rule 5). A consumer that wants to offer the choice turns the default off and calls `EndOtherSignIns` from its own function after reading its own field. The option's godoc shows this.
- **Revoking every provider grant by default.** That stays the existing opt-in. But ending the other sign-ins ends, with them, the grants those sign-ins hold without `offline_access`, exactly as the user's own "end other sessions" request does. The settled grants requirement is modified to say so (spec delta).

## Decisions

### D1. End other sessions after the consumer's function succeeds, by default

- **Mechanism.**
  - In `resolve`, after `ChangePasswordFunc` returns without error, call `g.sessions.EndOtherSignIns(ctx, s.UserID, gated)`, unless the opt-out is set. `gated` is the session the request arrived with, so the arriving session stays valid for its grace window and the rotated successor, its family's head, is kept too.
  - `ctx` is `detach.Bounded(ex.Context(), detach.RevocationTimeout)`: the password has changed, so a caller who hangs up must not leave the end undone.
  - **On success**, one `SignInEnded` security event is emitted when another sign-in ended (the caller's own older sessions the end removes are not counted), as session management does.
  - **On failure** (store error, bound exceeded, `ErrDeleteDidNotSettle`), the change stands and the answer is the change's normal success. The failure is logged and reported as a security event naming the user, the same way password reset reports it. Sessions an earlier delete pass removed stay removed, and since no `EndReport` is sent for a failed call, back-channel logout learns of them only when the user retries the end from session management.
- **Order inside `resolve`.** Rotation, grant revocation (opt-in, unchanged, still before the change), the consumer's function, then this end, then the existing events, `credential_changed`, lockout clearing and save.
- **Default:** on.
- **Override:** `WithoutPasswordChangeSessionRevocation()`. Its godoc:
  - names what it gives up: other sessions, including one signed in with the old password, outlive the change;
  - shows the pattern for a consumer-owned "keep" choice: opt out, then call `EndOtherSignIns` from the consumer's own function after reading its own field.

  Given without `WithPasswordChangeEndpoint`, it is a configuration error, since there would be no change to apply it to. That is the same rule as `WithPasswordChangeGrantRevocation`.
- **Why after, not before.** The owner chose "after" in the first round. The draft switched to "before"; the adversarial audit reversed that switch:
  - **ASVS says "after a successful change"** (4.0.3 V3.3.3, 5.0 V7.4.3).
  - **Every password-setting precedent ends sessions after the write** (Context). The "before" precedents cited in the draft were not password changes: passkey removal sits behind re-authentication, and grant revocation is opt-in.
  - **"Before" gives a stolen session a free sign-out-everywhere.** The endpoint asks for no recent authentication. An attacker holding a hijacked cookie submits a wrong or reused password; the change is refused, but the victim's other sessions are already gone, repeatably. Ending sign-ins without proof is exactly what the settled session-management requirement puts behind re-authentication.
  - **"Before" alone leaves a race.** A login with the old password that completes while the function runs survives a before-only end. An end after the write catches it.
  - The cost of "after" is a recoverable partial state when the end fails, which is the trade password reset already made and states.
- **Rejected:**
  - **Ending before the function:** the four reasons above.
  - **Before and after:** the before pass adds nothing an after pass doesn't, and keeps the sign-out-without-proof problem.
  - **An opt-in option**, like grants: it keeps the unsafe state as the default (`library-design.md` rule 1).

### D2. Documentation

- Godoc for `EnablePasswordChangeGate` (the order of steps), `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and the new option.
- The resolve endpoint's description in `httpsec/doc.go`.
- The README password-change section.
- The CHANGELOG gets `### Security` (F10) and `### BREAKING` entries. The breaking entry names both effects: other devices are signed out, and grants those sign-ins hold without `offline_access` end with them.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The consumer's function refuses (wrong current password, reused password) | Handled, tested (1.3) | Nothing is ended. The refusal is answered as today |
| A stolen session submits a refused change | Handled, tested (1.3) | Nothing is ended, so no sign-out without proof |
| Store fails while ending, after the change | Handled, tested (1.3) | The change succeeds; a security event reports that sessions were not ended, and the failure is logged |
| `ErrDeleteDidNotSettle`, or the bound expires between delete passes | Accepted, documented (D1) | Sessions removed by earlier passes stay removed; no end report is sent for them until the user ends sessions again from session management |
| Caller hangs up after the change | Handled, tested (1.3) | The end runs on a detached, bounded context and completes |
| A login with the old password completes while the function runs | Handled, tested (1.5) | Its session is ended by the after-change end |
| Rotation on, cookie delivery | Handled, tested (1.4) | The arriving session (`gated`) is kept and loads inside its grace window; the successor, its family's head, is kept and named by the cookie |
| Rotation off (`WithoutSessionRotation`) | Handled, tested (1.4) | The arriving session is `gated` and is kept |
| Bearer or session-reference delivery, where nothing rotates | Handled, tested (1.4) | The arriving session is kept; others end |
| An MFA-pending session at the endpoint | Handled (existing) | The second-factor gate refuses it first; nothing is ended |
| Recovery-pending session past its lowered deadline | Handled (existing) | Refused before rotation, so before any end |
| A renewal racing the end mints a successor of another session | Handled by `EndOtherSignIns` (settled `sessions` requirement) | That successor is ended with its family |
| Provider grants of the ended sign-ins | Handled, tested (1.6) | Those without `offline_access` end with their sign-ins; `offline_access` grants and the caller's own keep working, unless grant revocation is opted in |
| Slow end observers (back-channel logout delivery, signals) | Accepted, documented (D1) | They run inside the detached bound; the change has already succeeded, so the answer waits at most the bound |
| Session signals to other streams | Handled (existing observer path) | Other devices learn their sessions ended |
| Opt-out given with no change endpoint | Handled, tested (1.2) | `ErrConfig` |
| The arriving session is gone before the end runs (the consumer's function already ended other sessions with the rotated successor, or session management deleted it) | Handled, tested (review fix, reproduced) | The end keeps the session the response saves instead of the arriving session (the change's rotation, or the latest successor a role switch inside the function made, including a function that switches role and then ends other sessions itself), so it never asks the store to keep a session that no longer exists (which would end every session of the user). The change succeeds and the user stays signed in on the device they used |
| The consumer's function outlasts the arriving session's grace window | Handled, tested (review fix, reproduced) | Loading a superseded session past its grace window is treated as reuse and would revoke the whole family. The end therefore checks the arriving session only during the first half of the window, counted on the chain's clock from the creation of the session that replaced the arriving one (the rotation, or with rotation off a role switch's successor); later it keeps the successor without loading, and the arriving session ends at once (in-flight requests on it fail) |
| The arriving session is deleted between that check and the end | Accepted (D1) | The check and the end are two store calls, so in that narrow window the end keeps nothing and ends every session of the user, including the successor; the change answers with an error and the user signs in again. The settled store contract (a keep naming nothing ends all) is unchanged |
| The success event counts only other sign-ins: the caller's own older sessions the end removes are subtracted as an upper bound | Accepted (D1) | If such an older session was already removed by the consumer's function or another writer, and the end ended at most that many other sign-ins, the success event is not sent. The sign-ins are still ended and end reports still go out |
| Chain clock and session manager clock differ by half the grace window or more | Accepted (D1) | The half-window margin absorbs smaller skew; both clocks are the consumer's to keep in step, as for every grace computation |
| Consumer ends sessions itself under the opt-out, passing the exchange's session | Accepted, documented (D1) | Inside the function the exchange's session is the rotated successor, so the arriving session ends at once and in-flight requests on it fail inside the grace window. With bearer delivery or rotation off nothing is lost |
| Two concurrent changes by the same user, from two sessions | Accepted (D1) | Each end ends the other's session; the later request's save finds its session gone and answers with an error although its password was written. The outcome is safe (fewer sessions, never more); the user signs in again |
| A sign-in checks the old password before the change writes it, and stores its session after the end ran | Accepted (D1) | That session survives: an inherent check-then-create window, shared with every credential change. Its grants and the session end on the next change or through session management |
| A slow store during the end | Accepted (D1) | The end runs before the answer, bounded by the detached timeout, so the response waits up to that bound; a timeout is reported as the failure event and the change stands |

## Risks / Trade-offs

- [Users are signed out of other devices after upgrading] → This is the intended security behaviour. It is stated under **BREAKING**, with the opt-out named.
- [A failed end leaves other sessions alive after the change] → Visible as a security event and recoverable from session management; the same trade password reset makes.

## Migration Plan

None for data. Consumers who want the old behaviour add `WithoutPasswordChangeSessionRevocation()`.

## References

### Researched (accessed 2026-12-02)

- **D1, the requirement.**
  - [ASVS 4.0.3 V3.3.3](https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x12-V3-Session-management.md) requires the option to end all other sessions "after a successful password change", and [ASVS 5.0.0 V7.4.3](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x16-V7-Session-Management.md) "after a successful change or removal of any authentication factor". The word "successful" supports ending after the write.
- **D1, ending sign-ins needs proof.** [ASVS 4.0.3 V3.3.4](https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x12-V3-Session-management.md) and [ASVS 5.0.0 V7.5.2](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x16-V7-Session-Management.md) put terminating sessions behind re-authentication. That rules out ending them on an unproven, refused change.
- **D1, practice.**
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) asks the user, or invalidates sessions automatically.
  - [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) renews the session ID on a password change. scrty already does this by rotation.
  - [Django authentication](https://docs.djangoproject.com/en/5.1/topics/auth/default/) invalidates other sessions on a password change and keeps the current one with `update_session_auth_hash`.
  - [Keycloak discussion #8988](https://github.com/keycloak/keycloak/discussions/8988): the account console's password update signs out other sessions.
- **NIST SP 800-63B-4.** The [session page](https://pages.nist.gov/800-63-4/sp800-63b/session/) states no rule for ending sessions after a credential change. It neither supports nor opposes the default.

### Primary documentation

- **D1, the order (end after the write) and keeping the arriving session.** Reasoned from scrty's own settled specs: `password-reset` "A completed reset ends sign-ins, clears lockout and does not sign in", `security-administration` (password set), `account-recovery`, `browser-session` "Privilege changes rotate the cookie session", `http-security-chain` (ending sign-ins requires a recent authentication), and the `session.Store` contract.
