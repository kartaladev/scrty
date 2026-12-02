# Password Change Session End Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** by default, a password change at the resolve endpoint ends the user's other sessions before the consumer's function runs. `WithoutPasswordChangeSessionRevocation()` is the opt-out.

**Architecture:**

- In `passwordChangeGate.resolve`, after the rotation and before the grant revocation, call `g.sessions.EndOtherSignIns(ctx, s.UserID, s)`.
- A failure returns before `g.change` runs.

**Tech Stack:** Go 1.27, testify, mockgen (`use-mockgen`), `table-test`.

**Spec:** `password-change-session-end/specs/http-security-chain/spec.md` and `design.md` D1–D2.

## Global Constraints

- **Order:** rotate, then end the other sessions, then revoke grants (if opted in), then the consumer's function.
- **The session kept** is `s` after the rotation: the successor, or the arriving session when rotation is off.
- **The context** is the request context, not detached.
- **A failure from `EndOtherSignIns`** is returned as the session manager gives it. Nothing is wrapped in new text, and the consumer's function is not called.
- **The opt-out without `WithPasswordChangeEndpoint`** is `ErrConfig`, by the same pattern as `checkGrantRevocation`.

## Review Focus

1. **A recovery-pending session past its deadline.** Expected: refused before any session ends. Add a row to 1.3 asserting that the store saw no `DeleteByUserExcept`.
2. **A role switch inside the consumer's function.** Expected: it happens on the successor, which survived the end. Add a row to 1.4.
3. **The caller's arriving session, after the rotation.** Expected: superseded by the rotation, not deleted by the end; it follows the existing grace rules. Add a row to 1.4.
4. **A user with only one session.** Expected: the end deletes nothing, and the change succeeds. Add a row to 1.1.
5. **End observers.** Expected: the ended sessions are reported once each. Add a row to 1.1, using an observer double.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.5 | `httpsec/password_change.go`, the new `httpsec/password_change_sessions_test.go`, and existing `httpsec` tests that assume another session survives a change | Opus | ordering under failure, with a security-critical default; a mistake can pass the tests |
| B (after A) | 2.1 | godoc, `httpsec/doc.go`, `README.md`, `CHANGELOG.md` | Sonnet | documentation |

### Tasks 1.1–1.5

**Interfaces:**

- Produces: `httpsec.WithoutPasswordChangeSessionRevocation() PasswordChangeOption`.
- Consumes: `(*session.Sessions).EndOtherSignIns(ctx, user, current) (int, error)`.

**Steps:**

- [ ] **Step 1:** Write 1.1 and Review Focus rows 4–5, with the option stubbed. Run `go test -run TestPasswordChange_EndsOtherSessionsByDefault -count=1 ./httpsec/`. Expected: FAIL, because the second session is still live.
- [ ] **Step 2:** Write 1.2 and 1.3 (mockgen store double) and Review Focus row 1. Run them. Expected: FAIL. In 1.3 the function is called.
- [ ] **Step 3:** Write 1.4 and Review Focus rows 2–3. Expected: FAIL on the ended-sessions assertion.
- [ ] **Step 4:** Implement D1 and the option's wiring check. Run `go test -run 'TestPasswordChange_' -count=1 -race ./httpsec/`. Expected: PASS.
- [ ] **Step 5:** Run the scoped verification, fix existing tests (1.5), and commit: `feat(httpsec): a password change ends the user's other sessions`.

### Task 2.1

- [ ] **Step 1:** Write the D2 docs, including the consumer-owned "keep" pattern in the opt-out godoc. Commit.
- [ ] **Step 2 (3.1):** The main session runs the scoped verification.
