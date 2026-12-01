# Password Verification Limits Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** bound concurrent password derivations by default. Inside the authenticator, derivations wait for a slot. The chain and recovery take a slot ahead of anything account-specific, answer busy with 503, and record nothing.

**Architecture:**

- A buffered-channel semaphore in `UsernamePasswordAuthenticator` that derivations wait on.
- An optional port, `VerificationSlots`, whose acquisition is the only place busy is decided, with a per-acquisition context mark.
- The chain's password flows and the recovery endpoint acquire before resolution.

**Tech Stack:** Go 1.27, testify, `table-test`, mockgen mocks in `httpsec`, goleak.

**Spec:** `openspec/changes/password-verification-limits/specs/{authentication,http-security-chain,account-recovery,http-error-propagation}/spec.md` and `design.md` D1–D4.

## Global Constraints

- `type VerificationSlots interface { AcquireVerification(ctx context.Context) (held context.Context, release func(), err error) }`
- `func WithPasswordVerificationLimit(slots int, maxWait time.Duration) PasswordOption`. The default is `max(1, runtime.GOMAXPROCS(0))` slots and `2 * time.Second`. `slots < 1` or `maxWait < 0` gives `ErrConfig`.
- `var ErrVerificationBusy = errors.New("authenticate: password verification busy")`. When the context ended the acquisition, join it with `context.Cause(ctx)`.
- Only `AcquireVerification` refuses as busy. `Authenticate`, `VerifyDecoy` and the upgrade encode without a valid mark wait on their context only.
- The mark is the authenticator's pointer plus a per-acquisition token, valid only until released.
- The chain acquires after the source check and the automation challenge, and releases when `judgePassword` returns.
- The chain answers 503 with `Retry-After: 1`, set on the writer. It records nothing and emits no event. The log reason key is `verification_busy`; a hangup is logged as a hangup.
- Recovery acquires in `httpsec/recovery.go` before `Recover`, only when there is a password proof.

## Review Focus

1. **Re-entry with 1 slot.** Expected: the slot held by the chain covers `FirstOf` → `Authenticate` → the decoy, with no deadlock. Covered by rows in 1.3 and 2.1.
2. **Release on every exit path between acquire and the end of the judgement.** Expected: the slot count is back to full. Covered by 2.1's free-count assertion.
3. **The upgrade encode takes its slot after the chain released its own.** Expected: no deadlock with 1 slot, and the slot is released before the store write. Covered by rows in 1.3 and 2.1 (success with an outdated hash).
4. **A wrapper hiding the port.** Expected: no 503; locked and unlocked wait alike. Covered by a row in 2.2.
5. **A recovery with no password proof while every slot is busy.** Expected: judged normally. Covered by a row in 3.1.

## Lanes and dispatches

| Dispatch | Tasks | Files owned | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.3 | `authenticate/password.go`, `authenticate/password_upgrade.go`, `authenticate/authenticate.go`, `authenticate/firstof.go`, `authenticate/password_test.go`, `authenticate/password_upgrade_test.go`, `authenticate/firstof_test.go`, `authenticate/export_test.go` | Opus | concurrency: semaphore, cancellation, the re-entry mark, release on every path |
| B (after A) | 2.1–2.3 | `httpsec/login.go`, `httpsec/basic.go`, `httpsec/reauth_password.go`, `httpsec/errors.go`, `httpsec/errors_test.go`, `httpsec/login_test.go`, `httpsec/basic_test.go`, `httpsec/reauth_password_test.go`, `httpsec/prblmsec/*_test.go`, `httpsec/ginsec/busy_test.go`, `httpsec/fibersec/busy_test.go` | Opus | security-critical ordering: no oracle, no charge, release on every exit |
| C (after B) | 3.1 | `httpsec/recovery.go`, `httpsec/recovery_test.go`, `recovery/recover.go`, `recovery/recover_test.go` | Opus | oracle-sensitive ordering before the user load |
| D (after C) | 4.1 | godoc in files A–C own (sequential, after their dispatches), and `CHANGELOG.md` | Sonnet | documentation |

The dispatches run in sequence: C uses the 503 row that B adds, and D edits godoc in files that A–C own.

### Tasks 1.1–1.3: Slots

**Interfaces:**

- Produces:
  - `authenticate.VerificationSlots`;
  - `authenticate.WithPasswordVerificationLimit`;
  - `authenticate.ErrVerificationBusy`;
  - the `export_test.go` accessors `VerificationLimit() (int, time.Duration)` and `FreeSlots() int`.

**Steps:**

- [ ] **Step 1:** Add no-op stubs, then write the 1.1 table and the 1.2 test. Run `go test -run 'VerificationLimit|BoundsConcurrent' -race -count=1 ./authenticate/`. Expected: FAIL, with `peak 10 > 2` and the config rows built without error.
- [ ] **Step 2:** Implement D1's semaphore with the context-only wait, and the option.
- [ ] **Step 3:** Write the 1.3 rows and Review Focus rows 1 and 3. Implement the port, the mark, `FirstOf` and the upgrade-encode slot. Run `go test -run 'Verification|FirstOf|Upgrade' -race -count=1 ./authenticate/`. Expected: PASS.

### Tasks 2.1–2.3: Chain

**Interfaces:**

- Consumes: `VerificationSlots` and `ErrVerificationBusy`.

**Steps:**

- [ ] **Step 1:** Write the 2.1 tests and Review Focus row 2. Run `go test -run 'Busy' -count=1 ./httpsec/`. Expected: FAIL. With no acquisition, the gated attempt waits until its deadline, and no 503 is ever returned.
- [ ] **Step 2:** Acquire in `attemptPassword` after the challenge, and in Basic and re-proof at the same point. Release when `judgePassword` returns. Add the busy branch and the status row.
- [ ] **Step 3:** Write the 2.2 and 2.3 rows and Review Focus row 4. Run the root and nested scoped commands. Expected: PASS.

### Task 3.1: Recovery

- [ ] **Step 1:** Write the 3.1 rows and Review Focus row 5. Run `go test -run Busy -count=1 ./recovery/... ./httpsec/`. Expected: FAIL, with no 503.
- [ ] **Step 2:** Implement D3: acquire in `complete`, apply the busy branch in `recover.go` and in `countsAgainstRecoverySource`, and set the header.
- [ ] **Step 3:** Re-run. Expected: PASS.

### Task 4.1: Docs

- [ ] **Step 1:** Write D4's godoc and the changelog. Run `go doc ./authenticate/password NewArgon2idEncoder` and check that the rate-limit sentence is gone.

### Task 5

- [ ] The main session runs the scoped commands, then `make check` and `make spec-check`, then a whole-branch review (Opus).
