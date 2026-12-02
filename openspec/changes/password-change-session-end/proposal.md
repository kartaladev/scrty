# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F10, Low) found that a password change at the chain's resolve endpoint (`EnablePasswordChangeGate` with `WithPasswordChangeEndpoint`) leaves every other session of the user alive. Status: **UNREPRODUCED**; the first task is the failing test.

- An attacker who signed in with the old password keeps their session after the user changes it.
- Every other password-setting path in scrty already ends sessions:
  - password reset redemption ends them all;
  - an administrator's password set ends them;
  - passkey removal offers to end them.
- The resolve endpoint is the only one that doesn't. It serves both a forced change, where the old password is expired or suspected, and a signed-in user's own change.

ASVS 4.0.3 V3.3.3 and ASVS 5.0 V7.4.3 require the option to end all other sessions after a password change. OWASP's Forgot Password guidance offers to invalidate them or does it automatically. Django ends them by default.

## What Changes

- **A password change ends the user's other sessions by default.**
  - At the resolve endpoint, before the consumer's `ChangePasswordFunc` runs, the chain ends every other sign-in of the user with `session.Sessions.EndOtherSignIns`.
  - It keeps the caller's sign-in, including the rotated successor.
  - This follows the order the chain already uses for grant revocation on a password change, and for passkey removal.
- **A failure to end them fails the change.** It is answered as a dependency failure, and the consumer's function never runs, so the password is unchanged and the user can retry.
- **Opt-out:** `WithoutPasswordChangeSessionRevocation()`, a `PasswordChangeOption`. Its godoc states that a session signed in with the old password then outlives the change.
- **Events:** sessions ended this way are reported through the session end observers, as any other end, so back-channel logout and session signals see them.
- **Documentation:**
  - godoc for `EnablePasswordChangeGate`, `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and the new option;
  - the endpoint description in `httpsec/doc.go`;
  - the README;
  - `CHANGELOG.md`, under **Security** and **Breaking**.
- **BREAKING (0.x):** after upgrading, a password change at the resolve endpoint signs the user out of their other devices unless the consumer opts out.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-security-chain`: new requirement, a password change at the resolve endpoint ends the user's other sessions unless the consumer opts out.

## Impact

- **Code:** `httpsec/password_change.go` (the option, the gate's resolve path, the construction check).
- **Tests:**
  - `httpsec` password-change tests;
  - the cookie-rotation composition tests;
  - existing tests that assert another session survives a change gain the opt-out, or change their assertion.
- **API:** one new exported option.
- **Dependencies:** none.
