# Session Cookie Duplicates Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** a duplicated session cookie is refused without expiring the legitimate cookie, without charging the source, and with a security event.

**Architecture:**

- `presentedCookie` reports a duplicate explicitly.
- `Intercept` returns `ErrDuplicateSessionCookie` before the reference pipeline.
- The event goes through the chain's sink.

**Tech Stack:** Go 1.27, testify, the `table-test` form, and the existing `httpsec` mocks.

**Spec:** `openspec/changes/session-cookie-duplicates/specs/browser-session/spec.md` and `design.md` D1–D2.

## Global Constraints

- Sentinel: `fmt.Errorf("httpsec: session cookie presented more than once: %w", ErrAuthenticationRequired)`.
- On the duplicate path, nothing calls `expire` or `recordSourceFailure`.
- `presentedCookie` returns `claimed = true` whenever the name appears at least once, duplicates included, so the cookie guard and logout keep refusing exactly as today.
- The refusal log reason key is `duplicate_session_cookie`. The event is not sampled.
- The event is named `scrty_session_cookie_conflict` and carries the client address only.
- Test-first. Git belongs to the main session, so dispatches never commit.

## Review Focus

1. **Three cookies of the session name.** Expected: the same as two. Covered by a row in 1.1.
2. **A duplicate together with `Authorization`.** Expected: the cookie-plus-`Authorization` guard (`OrderSessionCookieGuard`) refuses first, with no expiry and no conflict event. Covered by a row in 1.1.
3. **A duplicate on an unsafe request without a CSRF token.** Expected: cross-site, refused by CSRF; same-origin, refused as a duplicate. No expiry and no charge either way. Covered by rows in 1.1.
3a. **A duplicate beside a caller another authenticator published.** Expected: the cookie guard refuses first, with no expiry and no conflict event; documented as a precedence. Covered by a row in 1.1 (review fix).
4. **A duplicate where one value is empty.** Expected: still a duplicate. Covered by a row in 1.1.
5. **Event sink failure.** Expected: logged, with the refusal unchanged. Covered by a row in 2.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3, 2.1 | `httpsec/session_cookie.go` and its callers of `presentedCookie` (`httpsec/logout.go`, `httpsec/session_cookie_guard.go`), `httpsec/session_cookie_test.go`, `httpsec/errors.go`, `httpsec/errors_test.go`, `event/*` including its package doc, `httpsec/events_emitted_test.go` | Opus | refusal logic on the session path |
| B (after A) | 3.1, 4.1 | `test/httpsecconformance/session_cookie_scenarios.go`, godoc, `CHANGELOG.md` | Sonnet | scenarios and documentation |

### Tasks 1.1–2.1

**Interfaces:**

- Produces:
  - `func presentedCookie(...) (value string, claimed, duplicate bool)`;
  - `var ErrDuplicateSessionCookie`;
  - `event.SessionCookieConflict`.

**Steps:**

- [ ] **Step 1:** Write the tests in tasks.md 1.1, 1.3 and 2.1, plus the Review Focus rows. Run them. Expected: FAIL, with the expiry emitted and the source charged.
- [ ] **Step 2:** Implement D1 and D2.
- [ ] **Step 3:** Run the root scoped command. Expected: PASS.

### Tasks 3.1–4.1

- [ ] **Step 1:** Write the conformance scenario. Run the test-module command. Expected: PASS.
- [ ] **Step 2:** Write the docs and the changelog.

### Task 5

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`, then a whole-branch review (Opus).
