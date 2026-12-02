# Reset Redeem Verification Slot Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** password-reset and invitation redemption take a form-login verification slot before `Redeem`. Busy is answered 503 with `Retry-After`, and the token stays unspent.

**Architecture:**

- The password-reset interceptor gets `slots authenticate.Authenticator`, wired from the chain's form login the way recovery wires it (`httpsec/recovery.go:309`).
- `redeem` calls `acquireVerification` after the body read and before `Redeem`.

**Tech Stack:** Go 1.27, testify, mockgen, `table-test`.

**Spec:** `reset-redeem-verification-slot/specs/password-reset/spec.md` and `design.md` D1–D2.

## Global Constraints

- **Order in `redeem`:** source throttle, then body read, then slot, then `Redeem`.
- **A busy refusal:**
  - comes from `acquireVerification`, unchanged;
  - is not passed to `chargesSource`;
  - emits no refused-redemption event.
- **The release** is deferred and idempotent (`acquireVerification` already wraps it with `sync.OnceFunc`).
- **No slot** when the chain has no form login. Behaviour is then unchanged.
- **No new options.**

## Review Focus

1. **A body over the limit while every slot is busy.** Expected: the body error, not busy. Add a row to 1.1.
2. **A token carried in the query string while slots are busy.** Expected: busy. The slot is taken before `Redeem` looks for a token, and nothing is spent. Add a row to 1.2.
3. **A panic inside `Redeem`.** Expected: the slot is released by the defer. Add a row to 1.1, with a stub that panics, recovered by the test.
4. **A chain with Basic auth but no form login.** Expected: no slot, as stated. Add a row to 1.3.
5. **A busy answer has `Referrer-Policy` and `Cache-Control`.** Expected: they are set, because the headers are set first. Add a row to 1.2.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.4 | `httpsec/password_reset.go`, `httpsec/password_reset_options.go`, the new `httpsec/password_reset_slot_test.go` | Sonnet | it applies the existing slot pattern to a new caller |
| B (after A) | 2.1 | godoc, `authenticate/passwordreset/doc.go`, `CHANGELOG.md` | Sonnet | documentation |

This plan and password-change-session-end both touch `httpsec`, but they own different files and can run in parallel.

### Tasks 1.1–1.4

**Interfaces:**

- Consumes: `acquireVerification(ctx, authn, busyDeps) (context.Context, func(), error)`, and the existing `authenticate.VerificationSlots` mock.

**Steps:**

- [ ] **Step 1:** Write 1.1 and Review Focus rows 1 and 3. Run `go test -run TestPasswordResetRedeem_HoldsVerificationSlot -count=1 ./httpsec/`. Expected: FAIL, because nothing is acquired.
- [ ] **Step 2:** Write 1.2 and Review Focus rows 2 and 5. Expected: FAIL, because the token is spent.
- [ ] **Step 3:** Write 1.3 and Review Focus row 4. Expected: PASS. Prove it can fail by wiring a refusing slot, then revert.
- [ ] **Step 4:** Implement 1.4. Run the scope with `-race`. Expected: PASS. Commit: `feat(httpsec): reset redemption holds a verification slot`.

### Task 2.1

- [ ] **Step 1:** Write the D2 docs and commit.
- [ ] **Step 2 (3.1):** The main session runs the scoped verification.
