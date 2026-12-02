# Reset Redeem Verification Slot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** `Redeem` takes a verification slot after the token is found and releases it once the password is written, and the chain passes form login's slots, so every derivation a redemption triggers is bounded without ever holding a slot for a dead token, sign-in revocation or mail.

**Architecture:**

- `passwordreset.WithVerificationSlots(slots) RedeemOption`, read by `Redeem(ctx, token, pw, opts...)`.
- Acquire after `route`, hold through `tokens.Redeem` and `change`, release before `endSignIns`.
- `httpsec`'s redeem handler passes `c.formLogin()`'s slots and answers busy with `answerBusy`.

**Tech Stack:** Go 1.27, testify, mockgen (`use-mockgen`), `table-test`.

**Spec:** `reset-redeem-verification-slot/specs/password-reset/spec.md` and `design.md` D1–D3.

## Global Constraints

- **API:**
  - `type RedeemOption func(*redeemConfig)`;
  - `func WithVerificationSlots(slots authenticate.VerificationSlots) RedeemOption`, a nil value ignored;
  - `func (r *Resets) Redeem(ctx context.Context, token, newPassword string, opts ...RedeemOption) (Result, error)`.
- **Order inside `Redeem`:** `route`, acquire, `tokens.Redeem` (with `admit`), `change`, release, `endSignIns`, `notifyChanged`.
- **A busy refusal** returns before `tokens.Redeem`; the error matches `authenticate.ErrVerificationBusy` (joined with the context's error on a hang-up); a foreign port error's text is not passed on.
- **Release** is wrapped in `sync.OnceFunc` and deferred, so it runs on every exit and once.
- **In `httpsec`**, `answerBusy` is called before `chargesSource`; nothing is charged and no event is emitted.

## Review Focus

1. **An invitation token for a user who already set a password.** Expected: refused by `admit` with the slot released, the token usable. Add a row to 1.3.
2. **A token that is valid but expires between `route` and the consume.** Expected: refused by `tokens.Redeem` as invalid reset, slot released. Add a row to 1.2.
3. **Two concurrent redemptions of one token with one slot.** Expected: one waits; at most one succeeds; both slots released. Add a row to 1.2 under `-race`.
4. **The busy answer's headers.** Expected: `Retry-After: 1`, `Referrer-Policy` and `Cache-Control: no-store`. Add the assertions to 2.1's busy row.
5. **A password-rejected redemption.** Expected: 422 as today, slot released, token usable. Add a row to 2.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.4 | `authenticate/passwordreset/redeem.go`, `options.go` (or a new `redeem_options.go`), the new `redeem_slots_test.go`, the slots mock under the package's test mocks | Opus | ordering under failure around check-then-consume, a new API another lane compiles against, and a mistake that passes tests could spend a token on busy |
| B (after A) | 2.1–2.2 | `httpsec/password_reset.go`, the new `httpsec/password_reset_slots_test.go` | Sonnet | wiring an option with the decided shape |
| C (after B) | 3.1 | godoc, `authenticate/passwordreset/doc.go`, `httpsec/password_reset_options.go` godoc, `CHANGELOG.md` | Sonnet | documentation |

**Review after each dispatch:** A gets a fresh Opus reviewer, B and C Sonnet reviewers. Before 4.2, one whole-branch review on Opus.

### Tasks 1.1–1.4: `Redeem`

**Interfaces:**

- Produces: the API in Global Constraints.
- Consumes: `authenticate.VerificationSlots`, `authenticate.ErrVerificationBusy`.

**Steps:**

- [ ] **Step 1:** Add the stubs (1.1). Write 1.2 and 1.3 plus Review Focus rows 1–3. Run `go test -run 'TestRedeem_(TakesSlot|ReleasesSlot)' -count=1 ./authenticate/passwordreset/`. Expected: FAIL on the acquire, busy and release rows.
- [ ] **Step 2:** Implement D1. Run again with `-race`. Expected: PASS.
- [ ] **Step 3:** Run the `passwordreset` and `httpsec` scope (httpsec still compiles, passing no option). Commit: `feat(passwordreset): redeem holds a verification slot while it derives`.

### Tasks 2.1–2.2: `httpsec`

**Interfaces:**

- Consumes: `passwordreset.WithVerificationSlots`, `answerBusy`, `c.formLogin()`.

**Steps:**

- [ ] **Step 1:** Write 2.1 plus Review Focus rows 4–5. Run `go test -run TestPasswordReset_RedeemHoldsFormLoginSlot -count=1 ./httpsec/`. Expected: FAIL on the acquisition and busy rows.
- [ ] **Step 2:** Implement D2. Run the root scope with `-race`. Expected: PASS. Commit.

### Task 3.1

- [ ] **Step 1:** Write the D3 docs. Check them with `go doc ./authenticate/passwordreset Redeem`. Commit.
- [ ] **Step 2 (4.1, 4.2):** The main session runs the scoped verification, the whole-branch review and the full gate.
