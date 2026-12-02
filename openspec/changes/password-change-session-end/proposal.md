# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F10, Low) found that a password change at the chain's resolve endpoint (`EnablePasswordChangeGate` with `WithPasswordChangeEndpoint`) leaves every other session of the user alive. Status: **UNREPRODUCED**; the first task is the failing test.

- An attacker who signed in with the old password keeps their session after the user changes it.
- Every other password-setting path in scrty already ends sessions:
  - password reset redemption ends them all;
  - an administrator's password set ends them;
  - passkey removal offers to end them.
- The resolve endpoint is the only one that doesn't. It serves both a forced change, where the old password is expired or suspected, and a signed-in user's own change.

ASVS 4.0.3 V3.3.3 and ASVS 5.0 V7.4.3 require the option to end all other sessions after a successful password change. OWASP's Forgot Password guidance offers to invalidate them or does it automatically. Django ends them by default.

## What Changes

- **A successful password change ends the user's other sessions by default.**
  - At the resolve endpoint, after the consumer's `ChangePasswordFunc` succeeds, the chain ends every other sign-in of the user with `session.Sessions.EndOtherSignIns`, on a detached, bounded context.
  - It keeps the session the request arrived with, which stays valid for its rotation grace window, and the rotated successor.
  - A refused change ends nothing, so a stolen session cannot sign the victim out by submitting a bad password.
  - This is the order password reset, an administrator's password set and account recovery already use.
- **A failure to end them does not undo the change.** It is logged and reported as a security event, as password reset does, and the user can end sessions from session management.
- **Grants of the ended sign-ins** that do not hold `offline_access` end with them, as when the user ends their other sessions. The settled grants requirement is modified to say so.
- **Opt-out:** `WithoutPasswordChangeSessionRevocation()`, a `PasswordChangeOption`. Its godoc states that a session signed in with the old password then outlives the change.
- **Events:** sessions ended this way are reported through the session end observers, as any other end, so back-channel logout and session signals see them.
- **Documentation:**
  - godoc for `EnablePasswordChangeGate`, `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and the new option;
  - the endpoint description in `httpsec/doc.go`;
  - the README;
  - `CHANGELOG.md`, under **Security** and **Breaking**.
- **BREAKING (0.x):** after upgrading, a successful password change at the resolve endpoint signs the user out of their other devices, and ends those sign-ins' grants that lack `offline_access`, unless the consumer opts out.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-security-chain`:
  - new requirement, a successful password change at the resolve endpoint ends the user's other sessions unless the consumer opts out;
  - "A password change keeps provider grants unless the consumer chooses otherwise" is modified: grants without `offline_access` of the ended sign-ins end with them.

## Impact

- **Code:** `httpsec/password_change.go` (the option, the gate's resolve path, the construction check).
- **Tests:**
  - `httpsec` password-change tests;
  - the cookie-rotation composition tests;
  - existing tests that assert another session survives a change gain the opt-out, or change their assertion.
- **API:** one new exported option.
- **Dependencies:** none.
