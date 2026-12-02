# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (the F1 follow-up, Low) found that password reset and invitation redemption encode the new password outside the verification slots. `Redeem` runs `Policy.Change`, an Argon2id encode, and `httpsec`'s redeem handler takes no slot first (`httpsec/password_reset.go:302`). Every other flow that derives a password key holds a slot (`password-verification-limits`): form login, Basic, re-proof and recovery. Status: **UNREPRODUCED**; the first task is the failing test.

- Reaching the encode needs a valid 256-bit token, so this is not an anonymous denial of service.
- Invitations, however, last 72 hours, and a rollout redeemed at once is a realistic burst of valid tokens. Each encode then claims Argon2id memory beyond what the encoder was sized for.
- ASVS 5.0 15.1.3 and 15.2.2 ask that resource-hungry functions have a documented limit.

## What Changes

- **Redemption takes a verification slot before `Redeem`.**
  - On a chain with form login, the redeem handler takes a slot of the form-login authenticator before it calls `Redeem`, as the recovery endpoint already does.
  - It releases the slot when the handler returns.
- **A busy refusal changes nothing:**
  - the answer is 503 with `Retry-After`, the same as login;
  - the token is unspent, because `Redeem` never ran;
  - nothing is charged to the redeem limiter;
  - no refusal event is emitted.
- **A chain without form login** has no slots to take. The redemption stays unbounded, as `password-verification-limits` already states for flows with no bounded authenticator.
- **Documentation:**
  - godoc of `EnablePasswordReset` and the redeem path;
  - the "Timing and limits" notes in `authenticate/passwordreset/doc.go`;
  - `CHANGELOG.md`, under **Security**.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `password-reset`: new requirement, redemption holds a verification slot on a chain with form login.

## Impact

- **Code:**
  - `httpsec/password_reset.go`: the redeem handler;
  - `httpsec/password_reset_options.go`: wiring the authenticator, as recovery does in `httpsec/recovery.go:309`.
- **Tests:** `httpsec` password-reset tests with a mockgen `VerificationSlots` double.
- **API:** none.
- **Dependencies:** none.
