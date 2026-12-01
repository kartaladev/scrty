# Password Verification Limits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** bound concurrent password derivations by default, taking the slot before anything account-specific so busy is identical for every account, and answer busy with 503 without recording it.

**Architecture:**

- A buffered-channel semaphore in `UsernamePasswordAuthenticator`, offered through the optional port `VerificationSlots`, with a per-authenticator context mark against double acquisition.
- The chain's password flows and recovery take the slot ahead of resolution or the code check.

**Tech Stack:** Go 1.27, testify, `table-test`, mockgen mocks in `httpsec`, goleak.

**Spec:** `openspec/changes/password-verification-limits/specs/{authentication,http-security-chain,account-recovery}/spec.md` and `design.md` D1–D4.

## Global Constraints

- `type VerificationSlots interface { AcquireVerification(ctx context.Context) (held context.Context, release func(), err error) }`
- `func WithPasswordVerificationLimit(slots int, maxWait time.Duration) PasswordOption`. The default is `max(1, runtime.GOMAXPROCS(0))` slots and `2 * time.Second`. `slots < 1` or `maxWait < 0` gives `ErrConfig`.
- `var ErrVerificationBusy = errors.New("authenticate: password verification busy")`. When the context ended the wait, join it with `context.Cause(ctx)`.
- Check `ctx.Err()` before selecting. The decoy without a held slot waits on its context only.
- The chain answers 503 with `Retry-After: 1`, set on the writer. It records nothing and emits no event. The log reason key is `verification_busy`.
- The slot is held through `runRehash`. Recovery acquires before checking codes.

## Review Focus

1. **Re-entry with 1 slot.** Expected: the chain-held slot covers `Authenticate`, the decoy and the rehash, with no deadlock. Covered by a row in 1.3 and the 2.1 tests (they run with 1 slot).
2. **Release on every exit path of the chain flows**, including the early returns between acquire and verification (pre-auth deny, resolver failure, CSRF). Expected: the slot count is back to full after each. Covered by a row in 2.2 asserting the free count after each path.
3. **A consumer authenticator returning `ErrVerificationBusy` itself.** Expected: 503, not recorded. Covered by a row in 2.2.
4. **`FirstOf` with two password delegates.** Expected: the slots of the first one that offers the port are used. Covered by a row in 1.3.
5. **A hash upgrade under a held slot when the store write is slow.** Expected: the slot is held until `runRehash` returns, so memory stays bounded and slower throughput is accepted. Covered by a row in 2.1 with a blocking rehash func.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | `authenticate/password.go`, `authenticate/authenticate.go`, `authenticate/firstof.go`, `authenticate/password_test.go`, `authenticate/firstof_test.go`, `authenticate/export_test.go` | Opus | concurrency: semaphore, cancellation, re-entry, release on every path |
| B (after A) | 2.1–2.3 | `httpsec/login.go`, `httpsec/basic.go`, `httpsec/reauth_password.go`, `httpsec/errors.go`, `httpsec/errors_test.go`, the login, Basic and re-proof tests, `httpsec/prblmsec` tests, and the gin and fiber busy rows | Opus | security-critical ordering: no oracle, no charge, release on every exit |
| C (after B) | 3.1 | `recovery/recover_complete.go`, `recovery/recover.go`, recovery tests, `httpsec/recovery.go` and its test | Opus | oracle-sensitive ordering before the code check |
| D (after B and C) | 4.1 | godoc and `CHANGELOG.md` | Sonnet | documentation |

B and C share no file: `httpsec/recovery.go` is C's, and `errors.go` is B's. C's endpoint test relies on the 503 status row that B adds, so C runs after B, not beside it.

### Tasks 1.1–1.3: Slots

**Interfaces:**

- Produces:
  - `authenticate.VerificationSlots`;
  - `authenticate.WithPasswordVerificationLimit`;
  - `authenticate.ErrVerificationBusy`;
  - the `export_test.go` accessors `VerificationLimit() (int, time.Duration)` and `FreeSlots() int`.

**Steps:**

- [ ] **Step 1:** Add no-op stubs, then write the 1.1 table and the 1.2 test. Run `go test -run 'VerificationLimit|BoundsConcurrent' -race -count=1 ./authenticate/`. Expected: FAIL, with `peak 10 > 2` and the config rows built without error.
- [ ] **Step 2:** Implement D1's semaphore, the option and the busy error.
- [ ] **Step 3:** Write the 1.3 rows and Review Focus rows 1 and 4. Implement the port, the mark and `FirstOf`. Run `go test -run 'Verification|FirstOf' -race -count=1 ./authenticate/`. Expected: PASS.

### Tasks 2.1–2.3: Chain

**Interfaces:**

- Consumes: `VerificationSlots` and `ErrVerificationBusy`.

**Steps:**

- [ ] **Step 1:** Write the 2.1 tests and Review Focus rows 2, 3 and 5. Run `go test -run 'Busy' -count=1 ./httpsec/`. Expected: FAIL, because the attempt is judged and charged.
- [ ] **Step 2:** Acquire in `attemptPassword` after `sourceThrottled`, and in Basic and re-proof at the same point. Release after `runRehash`. Add the busy branch and the status row.
- [ ] **Step 3:** Write the 2.2 and 2.3 rows. Run the root and nested scoped commands. Expected: PASS.

### Task 3.1: Recovery

- [ ] **Step 1:** Write the 3.1 rows. Run `go test -run Busy -count=1 ./recovery/... ./httpsec/`. Expected: FAIL, with no busy answer.
- [ ] **Step 2:** Acquire at the start of `Recover` when the authenticator offers the port. Add the busy branch in `recover.go`, and `countsAgainstRecoverySource`, the header and the answer in `httpsec/recovery.go`.
- [ ] **Step 3:** Re-run. Expected: PASS.

### Task 4.1: Docs

- [ ] **Step 1:** Write D4's godoc and the changelog. Run `go doc ./authenticate/password NewArgon2idEncoder` and check that the rate-limit sentence is gone.

### Task 5

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`, then a whole-branch review (Opus).
