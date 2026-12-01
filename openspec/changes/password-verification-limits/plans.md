# Password Verification Limits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** bound concurrent password verifications by default, refuse over-capacity attempts as 503 without recording them, and correct the sizing documentation.

**Architecture:**

- A buffered-channel semaphore in `UsernamePasswordAuthenticator`, acquired before user resolution, with a bounded, context-aware wait.
- A new sentinel that the chain maps to 503 and excludes from failure recording.

**Tech Stack:** Go 1.27, testify, `table-test`, mockgen mocks already in `httpsec`.

**Spec:** `openspec/changes/password-verification-limits/specs/{authentication,http-security-chain}/spec.md` and `design.md` D1–D3.

## Global Constraints

- Default: `slots = max(1, runtime.GOMAXPROCS(0))`, `maxWait = 2 * time.Second`.
- `WithPasswordVerificationLimit(slots int, maxWait time.Duration) PasswordOption`. `slots < 1` or `maxWait < 0` gives `ErrConfig`.
- `var ErrVerificationBusy = errors.New("authenticate: password verification busy")`. When the context ended the wait, join it with `ctx.Err()`.
- Chain: 503 with `Retry-After: 1`. Nothing is recorded for the source or the username.
- No change to `ratelimit` or to the source-guard order.

## Review Focus

1. **`maxWait = 0` with a free slot.** Expected: the attempt proceeds, not refused. Covered by a row in 1.2.
2. **Timer leak under many waiters.** Expected: the wait uses a stopped `time.NewTimer` or `time.After`, scoped, with no goroutine left. Covered by `goleak` in the test, or a row in 1.3.
3. **A busy error from a consumer's own authenticator.** Expected: it is also mapped to 503 and not recorded, because the chain matches the sentinel, not the type. Covered by a stub row in 2.1.
4. **Busy during a Basic request carrying `Authorization` on a public route.** Expected: the same 503; the rules do not run. Covered by a row in 2.1.
5. **The slot is held across the hash-upgrade write after success.** Expected: released before the upgrade write, so a slow store does not hold memory slots. Covered by a row in 1.3, where the upgrader blocks and a second attempt still gets the slot.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | `authenticate/password.go`, `authenticate/authenticate.go`, `authenticate/password_test.go`, `authenticate/export_test.go` | Opus | concurrency: semaphore, cancellation, release on every path |
| B (after A) | 2.1–2.2 | `httpsec/login.go`, `httpsec/errors.go`, `httpsec/errors_test.go`, `httpsec/login_test.go`, `httpsec/basic_test.go`, `recovery/*_test.go` | Sonnet | maps a known sentinel to a stated answer |
| C (after B) | 3.1 | godoc, `CHANGELOG.md` | Sonnet | documentation |

### Tasks 1.1–1.3: Slots

**Interfaces:**

- Produces:
  - `authenticate.WithPasswordVerificationLimit`;
  - `authenticate.ErrVerificationBusy`;
  - the export_test accessor `(*UsernamePasswordAuthenticator).VerificationLimit() (int, time.Duration)`.

**Steps:**

- [ ] **Step 1:** Write the 1.1 table and the 1.2 test with its gate encoder, which records peak in-flight with atomics and blocks on a channel. Run `go test -run 'VerificationLimit|BoundsConcurrent' -race -count=1 ./authenticate/`. Expected: FAIL, with the option undefined only for 1.1's compile; then for 1.2, after a stub option that does nothing, FAIL `peak 10 > 2`. A compile error is not the red step: add the no-op option first so the red is the assertion.
- [ ] **Step 2:** Implement D1. Acquire at the top of `Authenticate` and `VerifyDecoy`, `defer` release, and release before any post-success upgrade write.
- [ ] **Step 3:** Write the 1.3 rows and the Review Focus rows 1, 2 and 5. Run the command. Expected: PASS under `-race`.

### Tasks 2.1–2.2: Chain

**Interfaces:**

- Consumes: `authenticate.ErrVerificationBusy`.

**Steps:**

- [ ] **Step 1:** Write the 2.1 tests and Review Focus rows 3 and 4. Run them. Expected: FAIL, because the error is recorded and mapped by default.
- [ ] **Step 2:** In `judgePassword`'s result handling, treat busy like `ErrUnavailable`: no charge, no count. Add the status row with `Retry-After`.
- [ ] **Step 3:** Write the 2.2 rows. Run the root and nested commands. Expected: PASS.

### Task 3.1: Docs

- [ ] **Step 1:** Write D3's godoc and the changelog. Run `go doc ./authenticate/password NewArgon2idEncoder` and check that the sentence about the rate limit is gone.

### Task 4

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`, then a whole-branch review (Opus).
