# Password Change Session End Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** by default, after the consumer's function succeeds at the resolve endpoint, the chain ends the user's other sessions, keeping the arriving session and its successor. `WithoutPasswordChangeSessionRevocation()` is the opt-out.

**Architecture:**

- In `passwordChangeGate.resolve`, after `g.change` returns nil, call `g.sessions.EndOtherSignIns(bctx, s.UserID, gated)` on `bctx := detach.Bounded(ex.Context(), detach.RevocationTimeout)`.
- Success emits one `SignInEnded`; failure is logged and reported as a security event and does not change the answer.

**Tech Stack:** Go 1.27, testify, mockgen (`use-mockgen`), `table-test`.

**Spec:** `password-change-session-end/specs/http-security-chain/spec.md` and `design.md` D1–D2.

## Global Constraints

- **Order:** rotate, revoke grants (if opted in, unchanged), the consumer's function, then end the other sessions, then the existing events, `credential_changed`, lockout clearing and save.
- **The session kept** is `gated`, the arriving session, never the successor. Passing the successor deletes the arriving session at once (reproduced by the audit).
- **The context** is detached and bounded by `detach.RevocationTimeout`.
- **A refused change** calls no `DeleteByUserExcept`.
- **A failure from `EndOtherSignIns`** does not change the answer. It is logged without the session identifiers and reported as a security event naming the user, as password reset does.
- **The opt-out without `WithPasswordChangeEndpoint`** is `ErrConfig`, by the same pattern as `checkGrantRevocation`.

## Review Focus

1. **A recovery-pending session past its deadline.** Expected: refused before rotation, and `DeleteByUserExcept` is never called. Add a row to 1.3.
2. **A role switch inside the consumer's function.** Expected: it happens on the successor, which survives the end. Add a row to 1.4.
3. **A user with only one session.** Expected: the end deletes nothing, no `SignInEnded` is emitted, and the change succeeds. Add a row to 1.1.
4. **End observers.** Expected: exactly one `EndReport`, with `Cause` = `EndOtherSignIns` and `KeptFamily` = the caller's family. Add a row to 1.1, using an observer double.
5. **An MFA-pending session reaching the endpoint.** Expected: refused by the second-factor gate first; nothing ends. Add a row to 1.3.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.7 | `httpsec/password_change.go`, the new `httpsec/password_change_sessions_test.go`, and existing `httpsec` tests that assume another session survives a change | Opus | ordering under failure, detached work and a race, with a security-critical default; a mistake can pass the tests |
| B (after A) | 2.1 | godoc, `httpsec/doc.go`, `README.md`, `CHANGELOG.md` | Sonnet | documentation |

**Review after each dispatch:** A gets a fresh Opus reviewer, B a Sonnet reviewer. Before 3.2, one whole-branch review on Opus.

### Tasks 1.1–1.7

**Interfaces:**

- Consumes: `session.Sessions.EndOtherSignIns(ctx, user, current) (int, error)`, `detach.Bounded`, `detach.RevocationTimeout`, `event.SignInEnded`.
- Produces: `httpsec.WithoutPasswordChangeSessionRevocation() PasswordChangeOption`.

**Steps:**

- [ ] **Step 1:** Add the option as a stub that sets nothing. Write 1.1–1.6 plus Review Focus rows 1–5. Run `go test -run 'TestPasswordChange_(Ends|EndFollows|EndKeeps|SessionRevocation)' -count=1 ./httpsec/`. Expected: FAIL on the default, failure-event, arriving-session, race and grants rows.
- [ ] **Step 2:** Implement D1. Run again with `-race`. Expected: PASS. For 1.3's refusal row, temporarily move the end before the function, see it fail, then revert.
- [ ] **Step 3:** Run the root scope. Fix existing tests that assumed a surviving session. Commit: `feat(httpsec): a password change ends the user's other sessions`.

### Task 2.1

- [ ] **Step 1:** Write the D2 docs. Check them with `go doc ./httpsec WithoutPasswordChangeSessionRevocation`. Commit.
- [ ] **Step 2 (3.1, 3.2):** The main session runs the scoped verification, the whole-branch review and the full gate.
