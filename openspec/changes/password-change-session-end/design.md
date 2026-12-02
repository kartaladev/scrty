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
- **What ends sessions.** `session.Sessions.EndOtherSignIns(ctx, user, current)` (`session/signins.go:238`) ends every other session of the user in one atomic store step. It keeps `current`'s family, including a successor inside its renewal window. It refuses a nil or foreign `current`. Ends are reported to the end observers.
- **Settled precedent: removing a credential or revoking access ends things first.**
  - "A removal whose sessions cannot be ended changes nothing" (`passkey-authentication`): sessions end before the passkey is removed.
  - "A password change keeps provider grants unless the consumer chooses otherwise" (`http-security-chain`): grants are revoked before the password is written.
- **Elsewhere already.** Password reset redemption ends all sessions, and an administrator's password set ends sessions (`security-administration`).

## Goals / Non-Goals

**Goals:**
- After a password change, no session signed in with the old password survives, by default.
- No half-applied state: either sessions end and the change runs, or nothing changes.

**Non-Goals:**
- **A per-request "keep" choice in the request body.** The body belongs to the consumer's `ChangePasswordFunc`, and the library does not interpret it (`library-design.md` rule 5). A consumer that wants to offer the choice turns the default off and calls `EndOtherSignIns` from its own function after reading its own field. The option's godoc shows this.
- **Revoking provider grants by default.** That stays the existing opt-in, a settled requirement.

## Decisions

### D1. End other sessions before the consumer's function, by default

- **Mechanism.**
  - In `resolve`, after the rotation (so `s` is the successor) and beside the grant revocation, call `g.sessions.EndOtherSignIns(ctx, s.UserID, s)`, unless the opt-out is set.
  - It uses the request context. The change has not happened yet, so a caller who hangs up leaves nothing to finish.
  - A non-nil error is returned as a dependency failure: the store's error behind fixed text, as the session manager returns it. A hang-up keeps matching the context's error, as today.
- **Order between the two revocations.** End sessions first, then revoke grants. A grant revoked while its sign-in lives would be the odd state, and grant revocation already accepts being retried.
- **Default:** on.
- **Override:** `WithoutPasswordChangeSessionRevocation()`. Its godoc:
  - names what it gives up: a session signed in with the old password outlives the change;
  - shows the pattern for a consumer-owned "keep" choice.

  Given without `WithPasswordChangeEndpoint`, it is a configuration error, since there would be no change to apply it to. That is the same rule as `WithPasswordChangeGrantRevocation`.
- **Why first, not after.**
  - It follows the settled precedent.
  - It makes partial failure impossible: a store failure leaves the old password and every session as they were.
  - The cost is that a change the consumer's function refuses (for example a reused password) still ends the other sessions. That is accepted:
    - the caller is signed in and active at the endpoint;
    - ending the user's other sessions is the user-visible "sign out other devices" action, not a loss of data;
    - when the change was forced, a suspected-compromise state is exactly when ending them is wanted.
- **Rejected:**
  - **Ending after the function succeeds.** That was the option first put to the owner. A failure after the password has changed leaves sessions signed in with the old password alive and cannot be rolled back, which is the half-applied state `defensive-coding.md` asks to make impossible.
  - **An opt-in option**, like grants: it keeps the unsafe state as the default (`library-design.md` rule 1).

### D2. Documentation

- Godoc for `EnablePasswordChangeGate` (the order of steps), `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and the new option.
- The resolve endpoint's description in `httpsec/doc.go`.
- The README password-change section.
- The CHANGELOG gets **Security** (F10) and **Breaking** entries.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Store fails while ending other sessions | Handled, tested (1.3) | A dependency failure. The function is not called. The password and all sessions are unchanged |
| Caller hangs up while sessions are ending | Handled, tested (1.3) | Answer matching the context's error. Nothing changed, or the end committed and the change never ran. Either way the user can retry |
| The consumer's function refuses (reused password) after the end | Accepted, documented (D1) | The other sessions are ended, the password is unchanged, and the caller's session still owes the change |
| Rotation on, cookie delivery | Handled, tested (1.4) | The successor is kept, because it is `current`. The cookie names it |
| Rotation off (`WithoutSessionRotation`) | Handled, tested (1.4) | The arriving session is `current` and is kept |
| A renewal racing the end mints a successor of another session | Handled by `EndOtherSignIns`'s atomic step (settled `sessions` requirement) | That successor is ended with its family |
| Recovery-pending session past its lowered deadline | Handled (existing) | Refused before any end, as today |
| Opt-out given with no change endpoint | Handled, tested (1.2) | `ErrConfig` |
| End observers (back-channel logout, signals) | Handled (existing observer path) | Ended sessions are reported like any other end |

## Risks / Trade-offs

- [Users are signed out of other devices after upgrading] → This is the intended security behaviour. It is stated under **Breaking**, with the opt-out named.

## Migration Plan

None for data. Consumers who want the old behaviour add `WithoutPasswordChangeSessionRevocation()`.

## References

### Researched (accessed 2026-12-02)

- **D1, the requirement.**
  - [ASVS 4.0.3 V3.3.3](https://raw.githubusercontent.com/OWASP/ASVS/v4.0.3/4.0/en/0x12-V3-Session-management.md) and [ASVS 5.0.0 V7.4.3](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x16-V7-Session-Management.md) require the option to end all other sessions after a password change.
  - Version 5.0 widens this to any change of an authentication factor.
- **D1, practice.**
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html) asks the user, or invalidates sessions automatically.
  - [OWASP Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) renews the session ID on a password change. scrty already does this by rotation.
  - [Django authentication](https://docs.djangoproject.com/en/5.1/topics/auth/default/) invalidates other sessions on a password change and keeps the current one with `update_session_auth_hash`.
  - [Keycloak discussion #8988](https://github.com/keycloak/keycloak/discussions/8988): the account console's password update signs out other sessions.
- **NIST SP 800-63B-4.** The [session page](https://pages.nist.gov/800-63-4/sp800-63b/session/) states no rule for ending sessions after a credential change. It neither supports nor opposes the default.

### Primary documentation

- **D1, the order (end first).** Reasoned from scrty's own settled specs (`passkey-authentication` "A removal whose sessions cannot be ended changes nothing", `http-security-chain` "A password change keeps provider grants unless the consumer chooses otherwise").
