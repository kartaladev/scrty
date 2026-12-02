# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (the F1 follow-up, Low) found that password reset and invitation redemption derive password keys outside the verification slots. Status: **UNREPRODUCED**; the first task is the failing test.

- `Redeem` runs `Policy.Check` before the consume, which applies the reuse rule: one Argon2id derivation per remembered password. After the consume it runs `Policy.Change`, which checks again and encodes the new password.
- `httpsec`'s redeem handler takes no slot first (`httpsec/password_reset.go:302`).
- Every other flow that derives a password key holds a slot (`password-verification-limits`): form login, Basic, re-proof and recovery.

Reaching the derivations needs a valid 256-bit token, so this is not an anonymous denial of service. But invitations last 72 hours, and a rollout redeemed at once is a realistic burst of valid tokens. Each redemption then claims Argon2id memory beyond what the encoder was sized for. ASVS 5.0 15.1.3 and 15.2.2 ask that resource-hungry functions have a documented limit.

## What Changes

- **`Redeem` accepts verification slots.** A new `passwordreset.WithVerificationSlots(slots)` redeem option, passed per call, makes `Redeem` take one slot after the token is found and before the user is loaded, and hold it until the password is written. It releases the slot before ending sign-ins and sending the "password changed" notice, so slow session stores and mail relays never hold a slot.
- **The chain passes its form-login slots.** On a chain with form login, the redeem handler passes the form-login authenticator's slots, as recovery takes them.
- **A garbage, unknown or expired token takes no slot.** The token is found first, by a store read with no derivation.
- **A busy refusal changes nothing:**
  - the answer is 503 with `Retry-After`, the same as login;
  - the token is unspent, because the slot is taken before the consume;
  - nothing is charged to the redeem limiter;
  - no refusal event is emitted.
- **A chain without form login** passes no slots, and redemption stays unbounded, as for recovery. A Basic-only chain is the same, and is stated.
- **Documentation:**
  - godoc of `Redeem`, `WithVerificationSlots` and `EnablePasswordReset`;
  - the `# Timing` section of `authenticate/passwordreset/doc.go`;
  - `CHANGELOG.md`, under `### Security`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `password-reset`:
  - "Redemption checks everything before it consumes the token" is modified: when given slots, a slot is taken after the token is checked and held through the write;
  - new requirement, redemption on the chain holds a form-login verification slot.

## Impact

- **Code:**
  - `authenticate/passwordreset/redeem.go`: `Redeem` gains `opts ...RedeemOption`, and the acquire and release;
  - `authenticate/passwordreset/options.go` (or a new file): `RedeemOption` and `WithVerificationSlots`;
  - `httpsec/password_reset.go`: `wirePasswordReset` takes the form-login authenticator, and `redeem` passes its slots and answers busy with `answerBusy`.
- **Tests:** `passwordreset` redeem tests with a mockgen `authenticate.VerificationSlots` double; `httpsec` password-reset tests.
- **API:** one new option type and one option in `passwordreset`. `Redeem`'s new variadic parameter is source-compatible for callers.
- **Dependencies:** none.
