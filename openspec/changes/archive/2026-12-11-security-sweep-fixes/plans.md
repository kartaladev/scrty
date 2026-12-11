# security-sweep-fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task, under the project's `subagent-delegation.md`: the main session plans, verifies, reviews and commits; subagents write code. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the 40 confirmed findings of the security sweep (`design.md` D1–D30), each test-first, before `admin-delegation` and `enumeration-timing-equalization`.

**Architecture:**
- Fixes land package by package, in dependency order: core packages and the one migration first, then the three port changes (lockout attempt store, handoff store, import store) with every implementer.
- Then `httpsec`, then the framework adapters.
- The `id.Nil` sweep (K1) runs last, alone, because it touches every lane's files.

**Tech Stack:** Go 1.27, `go.work` workspace, jwx v4, pgx/gorm/database/sql over PostgreSQL 15 and 18, Redis, fiber v3, gin, testcontainers-go, uber-go/mock (`--typed`), testify.

**Spec:** `openspec/changes/security-sweep-fixes/` (`proposal.md`, `design.md`, `specs/**`, `tasks.md`). Task numbers below are `tasks.md`'s.

## Global Constraints

- **Test-first** (`golang-tdd.md`): each step's red test is run and seen failing on its assertion before any code. A compile error is not red.
- **Table tests** use the `table-test` skill's `assert` closure, `t.Context()`. Mocks come from `use-mockgen`. PostgreSQL and Redis come from `use-testcontainers` through `test/internal/storefix`.
- **Defaults are safe and replaceable** (`library-design.md`). Every new option's godoc names the default it replaces. A wiring mistake fails at construction.
- **Defensive coding:** every handled failure in `design.md` Failure modes has its test, in the task that owns the code.
- **The established design** is never copied or cited in code, comments, tests or commits.
- **Released migration baseline** `20261201000000_security_state.sql` is never edited. The new file is `20261210000000_handoff_binding_attempt_retention.sql`.
- **No new dependencies.** NFC uses `golang.org/x/text/unicode/norm`, already required.
- **Values pinned by the spec:**
  - login starts: 300/min per source, namespace `oidc.login-start`; flow TTL at most 30 min;
  - handoff cookie: `__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`, 256-bit binder, `SHA-256` digest;
  - handoff verifier: 43–128 unreserved characters, challenge is unpadded base64url of `SHA-256(verifier)`;
  - password-change window: `DefaultRecentAuthenticationWindow` (15 min);
  - hash floors: key ≥ 16 B, salt ≥ 8 B; scrypt salt and key ≤ 64 B;
  - `DefaultAttemptRetention` 24 h;
  - SMTP: quoted-printable, lines ≤ 998 octets.
- **Agents** never run `git checkout`/`restore`/`reset`/`stash`/`clean`, never commit, and never edit `openspec/`.

## Review Focus

Five input classes the spec implies but no scenario pins, most likely first. Each has a test added to its owning task.

1. **A browser that drops the binding cookie** (privacy mode, cookie blocker): redemption is the invalid-handoff outcome with the code left unspent, never a 500, and the godoc points to the verifier. The test is in Task 9.
2. **A charge whose `at` is earlier than the key's newest stored failure** (clock skew between replicas): `Admit` sees the stored newest, so the charge is refused while the wait is owed, never admitted because the caller's clock lags. The test is in Task 6.
3. **A password that is not valid UTF-8 through the NFC wrapper:** no panic; `norm.NFC` keeps invalid bytes, and a raw-stored hash of the same bytes still matches. The test is in Task 3.
4. **A quoted-printable body where a soft line break leaves a `.` at the start of a line, and lines ending in spaces:** the transfer stays dot-stuffed and the decoded body is byte-identical. The test is in Task 12.
5. **A repeated `Authorization` header where one value is empty** (`Authorization:` on its own line): still counts as repeated and gets a 400. The test is in Task 13.3.

---

## Dispatch schedule

Lanes in one phase run in parallel, in one message. Dispatches within a lane run in order. After each dispatch:
- the main session runs the dispatch's verification commands and reads the red-step output the agent reports;
- a fresh reviewer, which wrote none of the code, checks the diff against the task's spec scenarios and `design.md` decision, enumerating failures first.

| Phase | Lane / dispatch | Tasks | Model | Why this model |
|---|---|---|---|---|
| 1 | M: migration | 1.1 | Sonnet | Schema whose columns the plan fixes |
| 1 | T1: tokens | 2.1, 2.2 | Opus | First-time verification and refusal logic (canonical encoding) |
| 1 | T2: credentials | 3.1–3.5 | Sonnet | Fixes the design states; F5's algorithm is given |
| 1 | R: recovery | 4.1–4.3 | Opus | Charge and refund ordering under concurrency |
| 1 | E: policy engine | 5.1, 5.2 | Sonnet | Contract checks the design states |
| 1 | V: provider cache | 10.1 | Sonnet | Cache keying and sweep with given rules |
| 1 | N: notify, events | 12.1, 12.2 | Sonnet | Encoding swap, attribute addition |
| 1 | S: store robustness | 8.1–8.4 | Sonnet (8.1 reviewed by Opus) | Known patterns; 8.1 is a refusal a mistake could pass, hence the Opus reviewer |
| 2 (worktrees) | P-a: lockout core | 6.1–6.6, 7.1 | Opus | Port change, atomic charge, concurrency |
| 2 | P-b: lockout pgx, gorm | 7.2, 7.3 | Opus | Same contract on two more drivers |
| 2 (worktrees) | O-a: OIDC core | 9.1–9.3 | Opus | Security binding, port change |
| 2 | O-b: handoff stores and httpsec OIDC | 9.4, 13.5, 13.6 | Opus | Callers of the changed port; login-CSRF fix |
| 2 (worktrees) | I: importer | 11.1, 11.2 | Opus | Port across three store modules |
| 3 | H-a: httpsec | 13.1, 13.2, 13.3 | Opus | Lockout charge wiring; header refusal |
| 3 | H-b: httpsec | 13.4 | Opus | First-time recency and current-password refusal |
| 3 | H-c: httpsec | 13.7, 13.8, 13.9 | Opus | 13.9 threads run context through `Assemble` |
| 3 | H-d: httpsec | 13.10, 13.11 | Sonnet | Clone sites, duplicate-key set |
| 3 | H-e: httpsec, fibersec host view | 13.12 | Opus | Security-critical request rewrite at chain entry, both routing directions |
| 4 | A1: fibersec | 14.1 | Sonnet | Copies and wiring checks the design states |
| 4 | A2: ginsec | 14.2 | Sonnet | Same |
| 4 | C: conformance | 14.3 | Sonnet | Rows in an existing suite |
| 5 | K: id.Nil | 2.3 | Sonnet | Mechanical switch the existing tests cover |
| 6 | Docs, gate, review | 15.1–15.3 | Main session runs 15.2; Opus whole-branch reviewer | — |

**Why phase 2 uses worktrees.** Lanes P, O and I each change a port that `store/sqlstore`, `store/pgxstore` and `store/gormstore` implement. Mid-dispatch, each breaks the build of a package the others test, and no clean file split avoids that (`subagent-delegation.md` rule 4). Each runs in its own worktree, and the main session integrates P, then O, then I. Their files are disjoint: attempt, handoff and admin-user statement files.

**File ownership.**

| Lane | Owns | Must not touch |
|---|---|---|
| H | `httpsec/*.go` | phases 1–2 work |
| O-b | `httpsec/oidc_*.go` and `httpsec/helpers_test.go` (handoff helper only) | other `httpsec` files |
| N | `httpsec/events_test.go`, `httpsec/admin_sessions_test.go` (12.2 rows only) | — |
| K | every file it touches; runs alone | — |

**Scoped verification** (`test-scope.md`). Each task lists its focused run. After each dispatch, also run its packages' dependents, found with:

```sh
go list -f '{{.ImportPath}} {{join .Imports " "}} {{join .TestImports " "}} {{join .XTestImports " "}}' ./... \
  | awk '/github.com\/kartaladev\/scrty\/<changed>( |$)/{print $1}'
```

Repeat it in `store/pgxstore`, `store/gormstore`, `httpsec/fibersec`, `httpsec/ginsec`, `ratelimit/redisstore`, `expiry/sweep` and `test`. Add `go vet` and `gofmt -l` over the touched packages.

---

### Task 1 (tasks 1.1): Security-state migration

**Files:**
- Create: `store/migrate/securitystate/20261210000000_handoff_binding_attempt_retention.sql`
- Modify: `test/` security-state migration tests (`TestSecurityStateMigrations_VersionTable`, `_Schema`, `TestSecurityStateBaseline`)
- Create: `test/securitystate_retention_migration_test.go`

**Interfaces:**
- Produces:
  - columns `scrty_oidc_handoffs.binding_kind text NULL`, `binding_digest bytea NULL`;
  - column `scrty_oidc_flows.handoff_challenge text NULL` (added by Task 9 step 4, in this same unreleased file);
  - `scrty_login_attempts.retain_until timestamptz NOT NULL`, `scrty_login_failure_streaks.retain_until timestamptz NOT NULL`;
  - index `scrty_login_attempts_retain_until_idx`.

- [ ] **Step 1: Write the failing test** `TestSecurityStateMigration_HandoffBindingAttemptRetention`:
  - Apply the baseline. Insert 3 attempts (`at` = now−1h) and one unexpired handoff. Apply up.
  - Assert every attempt row has `retain_until = at + 24h`. Assert both handoff columns exist and are NULL on the old row.
  - Roll back one step. Assert `information_schema.columns` for the three tables equals the baseline's set.
- [ ] **Step 2: Run** `(cd test && go test -count=1 -run 'TestSecurityStateMigration_HandoffBindingAttemptRetention' .)`. Expected: FAIL, migration file missing (version count 1).
- [ ] **Step 3: Write the migration.**
  - Up: `SET LOCAL lock_timeout`; add the columns; back-fill `retain_until = attempted_at + interval '24 hours'` (streaks: newest plus the same); `SET NOT NULL`; create the index.
  - Down: drop exactly these with `IF EXISTS`.
- [ ] **Step 4: Update** `TestSecurityStateMigrations_VersionTable` (baseline plus 1, in order) and `_Schema`. Run `(cd test && go test -race -count=1 -run 'TestSecurityState|TestMigrations|TestPopulatedMigration' .)` and `go test -count=1 ./store/migrate/`. Expected: PASS.
- [ ] **Step 5:** The main session commits after verify and review.

### Task 2 (tasks 2.1, 2.2): Canonical tokens and the empty binding

**Files:**
- Modify: `token/verifier.go` (`canonicalCompact`, `base64URL`), `token/verifier_test.go` (`TestVerifyRejectsNonCanonicalEncoding` rows; the placeholders at :659 and :1137)
- Modify: `token/onetime/tokens.go` (`WithBinding`, `mint`), `token/onetime/tokens_test.go`

**Interfaces:**
- Produces: `func CanonicalSegment(seg string) bool` in a new `internal/jose` package, used by 2.1 here and by Task 13.10 for DPoP. It returns true only for an unpadded base64url string whose length is not ≡ 1 mod 4 and whose unused low bits of the last character are zero.

- [ ] **Step 1:** Red rows in `TestVerifyRejectsNonCanonicalEncoding`:
  - `header unused bits set`, `payload unused bits set`, `signature unused bits set`: take a valid token and flip the lowest unused bit of the segment's last character;
  - `segment length ≡ 1 mod 4`.

  Each asserts `ErrorIs(err, token.ErrInvalid)`, and that the key source was not called.
- [ ] **Step 2: Run** `go test -run 'TestVerifyRejectsNonCanonicalEncoding' -count=1 ./token/`. Expected: FAIL, the 3 bit rows got nil.
- [ ] **Step 3:** Implement `jose.CanonicalSegment`. `canonicalCompact` requires it for all three segments. Fix the two placeholders to a well-formed three-segment string.
- [ ] **Step 4:** Red `TestIssue_ExplicitEmptyBindingIsRefused` (table):
  - `WithBinding("")` gives `ErrorIs(err, onetime.ErrConfig)` and the store's insert is never called (mock `.Times(0)`);
  - no option issues unbound and redeems without a binding.

  Run it and see it FAIL, then implement: `WithBinding` records that a binding was given, and `mint` refuses an empty given value.
- [ ] **Step 5: Run** `go test -race -count=1 ./token/... ./authenticate/passkey/ ./authenticate/magiclink/`. Expected: PASS.

### Task 3 (tasks 3.1–3.5): Credentials

**Files:**
- Modify: `authenticate/password/argon2id.go` (`parseArgon2id`), `scrypt.go` (`parseScrypt`)
- Create: `authenticate/password/nfc.go`, `nfc_test.go`
- Modify (godoc): `authenticate/password_slots.go`, `authenticate/mfa/mfa.go`
- Modify: `authenticate/magiclink/links.go` (`validateConfirmPath`), `links_options_test.go`
- Modify: `authenticate/apikey/keys.go` (`Issue`), `keys_test.go`

**Interfaces:**
- Produces: `func WithNFC(enc Encoder) Encoder` in `authenticate/password`. The returned encoder implements `Encode`, `Match`, `Recognizes` and `NeedsUpgrade` (and `Recognizer` and `Upgrader` when `enc` does).
- Constants: `minRecordKeyLen = 16`, `minRecordSaltLen = 8`, `maxScryptSaltLen = 64`, `maxScryptKeyLen = 64`.

- [ ] **Step 1:** Red `TestMatch_ShortDerivedKeyRecordIsNotAVerifier` (table):
  - argon2id 1-byte key: `Recognizes` false; 0 of 2000 wrong passwords match; the right one does not match;
  - scrypt 1-byte key: the same;
  - scrypt 16-byte key with 8-byte salt: the right password matches and a wrong one does not;
  - scrypt 1 MiB key: no match, and the call returns in under 50 ms.

  Run `go test -run TestMatch_ShortDerivedKey -count=1 ./authenticate/password/`. FAIL. Implement the floors and ceilings in both parsers. PASS.
- [ ] **Step 2:** Red `TestWithNFC` (table):
  - encode `"café"` through the wrapper, then match `"café"`: true;
  - a raw (unwrapped) hash of `"café"` matched through the wrapper with the same bytes: true, and `NeedsUpgrade` is true;
  - a mismatch: the inner encoder's `Match` is called exactly twice (counting stub);
  - a match: called exactly twice;
  - invalid UTF-8 `"\xff\xfe"` (Review Focus 3): no panic, and a raw hash of it matches;
  - the unwrapped encoder still refuses a different form.

  FAIL (package missing). Implement `WithNFC`: `Match` runs both derivations and ORs the results. PASS.
- [ ] **Step 3:** Godoc corrections (F4, F3), with no test. Check that `go doc ./authenticate/password NewArgon2idEncoder` states "slots × the largest memory any stored record demands, at most 1 GiB", and that `go doc ./authenticate/mfa Method` states that challenge methods get single use from the challenge spend.
- [ ] **Step 4:** Red rows in the `links_options_test.go` construction table: `"/confirm#done"` and `"/confirm?step=1"` give `ErrorIs(err, magiclink.ErrConfig)`. FAIL. Implement `strings.ContainsAny(path, "?#")` in `validateConfirmPath`. PASS.
- [ ] **Step 5:** Red row `negative lifetime` in the apikey issue table: `Issue(ctx, user, -time.Hour)` gives `ErrorIs(err, apikey.ErrConfig)` and no insert. FAIL. Implement, and update the godoc ("zero never expires; negative is refused"). PASS.
- [ ] **Step 6: Run** `go test -race -count=1 ./authenticate/...`. Expected: PASS.

### Task 4 (tasks 4.1–4.3): Recovery

**Files:**
- Modify: `recovery/recover.go` (`checkUserLimit` :482-497, `refuse` :791, `verify`, `checkRest` :600-611), `recovery/hold.go` (validate :95-110, :242), `recovery/recoverer.go` (`Regenerate` :822-851)
- Test: `recovery/recover_test.go`, `recovery/recoverer_test.go`, `recovery/hold_test.go`, plus the expectation updates listed in tasks 4.1

**Interfaces:**
- Consumes: `ratelimit.Charger` (`Charge(ctx, key) (Charge, error)` / `Refund`), already embedded in `ratelimit.Limiter`. Confirm the exact names with `go doc ./ratelimit Charger` before writing.

- [ ] **Step 1:** Red `TestRecover_ConcurrentPasswordGuessesStayWithinUserLimit`:
  - user limit 5/15 min; a password checker that sleeps 20 ms and counts calls;
  - 20 goroutines `Recover` `ada` with the same valid saved code and distinct wrong passwords;
  - assert `checked <= 5`, and that every other call is `ErrorIs(err, recovery.ErrThrottled)`.

  Run under `-race`. FAIL (`20 > 5`).
- [ ] **Step 2:** Red `TestRecover_UserChargeRefunded` (table: success; password-check outage; caller-cancelled load; code-store outage; credential-issue failure; busy). Each asserts the charge's `Refund` is called once (typed mock). FAIL.
- [ ] **Step 3:** Implement. `checkUserLimit` charges, and the charge is threaded to the exits named in D13. `refuse` no longer records. Update the expectations in `helpers_test.go:452,672`, `detached_deadline_test.go:547-548`, `events_test.go:427`, `limiter_porterr_test.go`, `codes_burst_test.go` and `recover_test.go`. Run `go test -race -count=1 ./recovery/`. PASS.
- [ ] **Step 4:** Red `TestRegenerate_NotifiesEvenWhenCallerLeavesAfterTheSetIsWritten`: the code store's `Generate` stub cancels the caller's context after writing; assert the sender is called once. FAIL. Implement it with `context.WithoutCancel` and the `detach.WriteTimeout` bound, through `notifyDetached`. PASS.
- [ ] **Step 5:** Red `TestRecover_RiskHoldOutOfRangeStrandsNoProof`: the hook returns `time.Duration(math.MaxInt64)`. Assert the saved and issued codes are still redeemable, no pending record is written, and the error matches the hook-failure outcome.

  Red `TestNewRecoverer_RefusesHoldWhoseTokenLifetimeOverflows`: `WithHoldDelay(math.MaxInt64)` gives `ErrorIs(err, recovery.ErrConfig)`.

  Both FAIL. Implement the pre-spend check `hold > math.MaxInt64-int64(window)` and the construction check. PASS.

### Task 5 (tasks 5.1, 5.2): Policy engine contract

**Files:**
- Modify: `policy/engine.go` (`EvaluatePhase`, the `case Allow:` branch), `policy/policy.go` (Outcome and Decision godoc, constructors), `policy/concurrent.go` (`Evaluate`)
- Test: `policy/engine_test.go`, `policy/policy_porterr_test.go:270`, `policy/concurrent_test.go`

**Interfaces:**
- Produces:
  - `func AllowDecision() Decision`
  - `func DenyDecision(reason error) Decision` (nil gives `ErrDenied`)
  - `func ChallengeDecision(kind ChallengeKind) Decision`

- [ ] **Step 1:** Red `TestEngine_RefusesContradictoryAllow` (table):
  - `Decision{Reason: errOutsideHours}` gives `Outcome == Deny` and `ErrorIs(reason, errOutsideHours)`;
  - `Decision{Challenge: ChallengeMFA}` gives `Outcome == Deny`;
  - `Decision{}` gives `Outcome == Allow`.

  FAIL on the first two rows.
- [ ] **Step 2:** Implement: in `case Allow:`, a non-nil `Reason` or `Challenge != ChallengeNone` becomes a deny with the reason sanitised as other reasons are, or `ErrDenied`. Flip the `porterr` row at :270 to expect a Deny with one abort. Add the constructors. Run `go test -race -count=1 ./policy/`. PASS.
- [ ] **Step 3:** Red row `negative count` in `concurrent_test.go`: the counter returns `(-1, nil)`. Expect Deny with `ErrorIs(reason, policy.ErrTooManySessions)`. FAIL. Implement `count < 0` as a failed count. PASS.

### Task 6 (tasks 6.1–6.6): Lockout charge and retention, core

Lane P-a, worktree. Steps 6–8 (the 6.2 amendment, 6.5, 6.6 and the 6.4 failure-path cases, decided 2026-12-10 after the P-a review) land as two sequential P-a fix dispatches in the same worktree, before P-b: fix A = step 8 and the 6.4 additions; fix B = steps 6 and 7.

**Files:**
- Modify: `policy/lockout/lockout.go` (the `Store` interface lives where `go doc` shows it; `Policy.Charge`, `Policy.Refund`, `ExpiryTask`, `PurgeExpired`, godoc :150-157 and :748-750), `policy/lockout/lockout_options.go:188-200`, `policy/lockout/attempts.go` (memory store)
- Modify: `test/storetest/attempts_suite.go`, `streak_suite.go`, `broken_attempts_test.go`, `memory_test.go`
- Modify: every implementer and test double of `lockout.Store` that gopls `implementations` lists, including `test/internal/storefix` wrappers
- Modify (step 7): `store/migrate/securitystate/20261210000000_handoff_binding_attempt_retention.sql` and its pins; the populated-database migration test (gopls/`rg` for `retain_until` under `test/` and `store/migrate/`)

**Interfaces (produced; every later task uses these names):**

```go
// package lockout
const DefaultAttemptRetention = 24 * time.Hour

type ChargeRule struct {
    Since       time.Time                               // window start for the count
    RetainUntil time.Time                               // stored with each row written
    Admit       func(count int, newest time.Time) bool  // pure; called under the per-key lock
}

type Charge struct {
    Admitted bool
    ref      string // opaque; what Refund deletes
}

// Store gains:
ChargeFailures(ctx context.Context, key, typed string, at time.Time, rule ChargeRule) (Charge, error)
Refund(ctx context.Context, c Charge) error

// lockout.Store gains (6.2 amendment; policy.AttemptStore's RecordFailure/RecordFailures are unchanged and keep DefaultAttemptRetention):
RecordFailureUntil(ctx context.Context, key string, at, retainUntil time.Time) error
RecordFailuresUntil(ctx context.Context, key, typed string, at, retainUntil time.Time) error

// Store's AddStreakFailure gains retainUntil:
AddStreakFailure(ctx context.Context, key string, at, since time.Time, limit int, retainUntil time.Time) (FailureStreak, bool, error)

// Store.DeleteStreaksBefore is replaced by:
DeleteExpiredStreaks(ctx context.Context, now time.Time) (int, error) // retain_until <= now, never a held streak; zero now -> ErrRetainSinceRequired

// AttemptReaper.DeleteAttemptsBefore is replaced by:
DeleteExpiredAttempts(ctx context.Context, now time.Time) (int, error)

func (p *Policy) Charge(ctx context.Context, key, typed policy.AttemptKey) (Charge, error) // not admitted -> *Error (locked, carrying the wait); zero key -> ErrInvalidAttemptKey
func (p *Policy) Refund(ctx context.Context, c Charge) error
func (p *Policy) Fail(ctx context.Context, c Charge) error // 6.6: advances the streak, reports and emits; zero, not-admitted or already-failed charge -> error, nothing advanced
```

`Charge` from the policy takes the window slot only; `Fail` reports and emits as `RecordFailure` does today and advances the streak (6.6). `Charge`'s unexported fields keep what `Fail`/`Refund` need, and it formats (`String`/`GoString`/`Format`) without the identifiers.

- [ ] **Step 1:** Red `TestMemoryAttemptStore_ChargeAtLapseRecordsOne`:
  - 5 failures, the newest older than the 30 s wait; 32 goroutines call `p.Charge`;
  - assert exactly 1 has `Admitted`, `FailureCount == 6`, and 31 are a locked `*lockout.Error`.

  Add rows for refund (count back to 5) and at the ceiling (refused). Add the skew row (Review Focus 2): a charge with `at` earlier than the stored newest is refused while the wait is owed. Run under `-race`. FAIL (does not compile until the stub; then 32 admitted).
- [ ] **Step 2:** Implement `ChargeFailures` and `Refund` in the memory store under its existing lock, `Policy.Charge` (its `Admit` closure uses `waitFor(n)` and the ceiling), and `Policy.Refund`. PASS.
- [ ] **Step 3:** Red `TestMemoryAttemptStore_RecordsRetention`: a failure charged with `RetainUntil` T survives `DeleteExpiredAttempts(T-1ns)` and is gone after `DeleteExpiredAttempts(T)`. A held streak survives any `now`. FAIL. Implement the port change, the memory store, `ExpiryTask` and `PurgeExpired`. Update every implementer and double (gopls `implementations` and `references` on the old methods). PASS.
- [ ] **Step 4:** Godoc. Correct `lockout.go:150-157` (each lapse admits one guess across replicas sharing the store) and `lockout_options.go:188-196` (a 100-streak takes about four days because each lapse admits one). State the memory capacity and holds (H4). Remove "the default in-memory one among them" (H7).

  Red `TestMemoryAttemptStore_HeldIdentifiersFillTheStore` (capacity 3, cap 6, three held; a new identifier a year later gives `ErrAttemptStoreFull`), which pins the documented behaviour; it passes once written. Confirm red by temporarily asserting the opposite.
- [ ] **Step 5:** Suite (`test/storetest`):
  - `RunAttemptStoreSuite` gains: 32-way concurrent `RecordFailure` (all counted); `ChargeFailures` race (exactly one); refund; skew; expired-purge by retention with two retentions; held streak kept;
  - add `brokenLossyAttemptStore` and `TestAttemptStoreSuite_RejectsAStoreThatLosesConcurrentFailures` (child-process run of the suite against it, asserting it fails);
  - run the memory store with `RequireReaper()`, and fix the stale comments;
  - (6.4 amendment) charge failure-path cases: a key the store cannot hold (NUL, invalid UTF-8) is refused and nothing is written; an unstorable typed identifier charges the key alone with `ErrTypedRecordNotStored`, the charge's ref holds one row and `Refund` removes it; `Refund` of `lockout.NewCharge("x")`, a three-id ref, or another store's ref errors and deletes nothing. Each has a broken-store variant or is shown red by temporary inversion.

  Run `(cd test && go test -race -count=1 ./storetest/)`. PASS.
- [ ] **Step 6 (6.2 amendment):** Red `TestPolicy_PurgeRemovesFailuresPastTheirWindow` (policy/lockout, memory store or a store double recording the `retainUntil` it is handed): with a 15-minute window, failures recorded through the policy 5 and 20 minutes ago; `PurgeExpired` removes exactly the 20-minute-old one and the window count is unchanged (archived `expiry-sweeping` scenario "Recent login failures survive"). Add a row for a 48 h window (a failure 30 h old survives). FAIL on the 24 h fixed retention. Implement: the two methods above on `lockout.Store` (memory and sqlstore here; pgx and gorm in P-b); the policy writes every failure through them with `at + window`; remove `writeFailures`' route through `ChargeFailures` for long windows; the plain `RecordFailure`/`RecordFailures` keep `defaultRetention(at)` and keep satisfying `policy.AttemptStore` and `policy.AttemptPairRecorder` (add an assertion that the memory and sql stores still implement both); update every implementer, double and mock (gopls `implementations`/`references`), regenerate mocks. `test/expirytasks_test.go` `TestExpiryTasks` keeps expecting 3 removed. Run `go test -race -count=1 ./policy/lockout/ ./store/sqlstore/...` and `(cd test && go test -race -count=1 ./storetest/)`. PASS.
- [ ] **Step 7 (6.5):** Red: the populated-database migration test gains a streak with `newest_failure_at` 3 days before the run; after the migration its `retain_until` is `newest_failure_at + 30 days` and `DeleteExpiredStreaks(now)` keeps it; a streak inserted without `retain_until` after the migration reads back `now() + 30 days` (within a second); attempts keep `+ 24 hours`. FAIL. Amend the migration's streak `UPDATE` to `newest_failure_at + interval '30 days'` and the streak column default to `now() + interval '30 days'`, add `CREATE INDEX scrty_login_failure_streaks_retain_until_idx ON scrty_login_failure_streaks (retain_until) WHERE held_at IS NULL` (dropped in Down; the rollback test still sees exactly the baseline), and its header comment; update the migration pins. Run `(cd store/migrate && go test -count=1 ./...)` and `(cd test && go test -race -count=1 -run 'Migration' .)`. PASS.

- [ ] **Step 8 (6.6):** Red `TestPolicy_RefundedChargesDoNotHold` (`WithFailureStreakLimit(6)`, default store; six `Charge`+`Refund` pairs at one instant; the seventh `Charge` is admitted, `FailureStreak` unchanged, no lock reported, no event). Red `TestPolicy_FailAdvancesTheStreak` (table, `assert` closures: six charge+`Fail` pairs hold at the cap and emit one held report; a second `Fail` of one charge errors and advances nothing; `Fail` of a not-admitted or zero charge errors). Red `TestPolicy_ChargeRefusedWhenHeldMeanwhile` (streak at cap−1; charge A and B admitted; `Fail(A)` holds; `Fail(B)` returns the held `*lockout.Error`). FAIL. Implement: move the streak advance and reporting from the charge branch of `record()` (`lockout_observer.go`) into `Fail`; `Refund` godoc no longer documents the streak remainder. Godoc: `ChargeRule` caller obligations (non-zero `Since`, `RetainUntil` after `at`); `ChargeFailures` takes a second pool connection inside a caller's transaction; `PurgeExpired` and sqlstore's attempt store state the shared-identifier limit (D22). Run `go test -race -count=1 ./policy/lockout/` and `(cd test && go test -race -count=1 ./storetest/)`. PASS.

### Task 7 (tasks 7.1–7.3): Lockout on durable stores

Lanes P-a (7.1) and P-b (7.2, 7.3).

**Files:**
- Modify: `store/sqlstore/attempts.go`, `store/pgxstore/attempts.go`, `store/gormstore/attempts.go` (and gorm models), `internal/pgschema` attempt statements
- Test: `test/lockout_shared_purge_test.go` (new)

**Interfaces:**
- Consumes: Task 6's port.
- Produces: SQL `ChargeFailures`:
  1. In its own transaction: `SET LOCAL TRANSACTION ISOLATION LEVEL READ COMMITTED`, then `SELECT pg_advisory_xact_lock(hashtextextended('scrty.attempt:'||$key, 0))`.
  2. `SELECT count(*), max(attempted_at)` for the key since `rule.Since`, then call `rule.Admit`.
  3. If admitted, insert the key and typed rows with `retain_until`, returning their ids. The opaque ref is the comma-joined ids. `Refund` deletes those ids.
  4. Commit.

  The charge ignores an attached caller transaction, as the PostgreSQL limiter does, so its lock never outlives the request.

- [ ] **Step 1:** Run the Task 6 suite against sqlstore. Red `TestLockoutPurge_SharedStoreKeepsWhatAnotherPolicyCounts`: memory, sqlstore, pgx and gorm rows, plus the streaks row. FAIL.
- [ ] **Step 2:** Implement in sqlstore: charge, refund, `retain_until` on every insert (`DefaultAttemptRetention` for plain `RecordFailure`/`RecordFailures`), the expired purges, and `AddStreakFailure` with `retainUntil` (`GREATEST` on update). Run `(cd test && go test -race -count=1 -run 'TestAttemptStore|TestFailureStreak|TestLockoutPurge|TestIsolation' ./sqlstore/ .)`. PASS.
- [ ] **Step 3 (P-b):** The same for pgxstore and gormstore. Run `(cd store/pgxstore && go test -race -count=1 ./...)`, `(cd store/gormstore && go test -race -count=1 ./...)`, and `(cd test && go test -race -count=1 -run 'TestAttemptStore|TestFailureStreak|TestLockoutPurge' ./pgxstore/ ./gormstore/ .)`. PASS.

### Task 8 (tasks 8.1–8.4): Store and limiter robustness

Lane S, phase 1.

**Files:**
- Modify: `store/gormstore/tx.go` (`usable` :123-129), `store/sqlstore/tx.go` (`resolveConn` :92-112), the ambient `InsertWithin` in `{sqlstore,gormstore}/onetime.go` and `passkey_credential.go`
- Modify: `internal/pglimiter/runner.go` (`Runner`, `Prune`), `store/sqlstore/limiter.go`, `store/pgxstore/limiter.go`
- Modify: `ratelimit/redisstore/limiter.go:441-451`
- Modify: `expiry/runner.go:381-400`
- Test: `test/gormstore/`, `test/sqlstore/`, `test/` (pglimiter, redis), `expiry/`, `expiry/sweep/`

**Interfaces:**
- Produces: `var ErrNotATransaction = errors.New(...)` in `store/sqlstore` and `store/gormstore`, with godoc naming the wiring mistake.
- Produces: `ExecReadCommitted(ctx, sql string, args ...any) (rowsAffected int64, err error)` on `pglimiter.Runner`.

- [ ] **Step 1:** Red `TestInsertWithin_RefusesAHandleThatIsNoTransaction` (table: attached pool; resolver returning the pool; real transaction per racer keeps ≤ 1). The first two rows assert `ErrorIs(err, ErrNotATransaction)` and 0 rows. FAIL (2–9 rows stored). Implement:
  - type refusal: gorm `Statement.ConnPool.(gorm.TxCommitter)`; sqlstore `*sql.DB`/`*sql.Conn`;
  - a `SAVEPOINT scrty_tx_probe` / `RELEASE` probe on an opaque `DBTX` in the ambient `InsertWithin` paths.

  PASS. Add broken-wiring rows (attached pool; resolver returning the pool; opaque wrapper over a pool, for one-time tokens and passkeys) to each backend's `TestAmbientTx_Scenarios` in `test/sqlstore` and `test/gormstore`; pgx is immune by type. Map SQLSTATE 25P01 to `ErrNotATransaction` in sqlstore's savepoint-based operations too, with a row.
- [ ] **Step 2:** Red `TestPGLimiter_PruneSucceedsUnderARepeatableReadDefault` (sqlstore and pgx rows) in `test/pg_ratelimit_isolation_test.go`, against a database whose default is REPEATABLE READ; assert the prune removed keys. FAIL (40001). Implement `ExecReadCommitted` and use it per prune batch. PASS.
- [ ] **Step 3:** Red `TestRedisLimiter_RefundAcrossWindowsKeepsKeyLifetime` (`PTTL > 0` after a cross-window refund). FAIL (−1). Reorder to ZADD then ZREM. PASS.
- [ ] **Step 4:** Red `TestRunner_ReportPanicDoesNotStopLaterTasks` (observer row; logger-handler row): `NotPanics`, task `b` ran, one ERROR record. Red `TestSweeper_ObserverPanicDoesNotEndTheProcess` (child process exits 0 after two scheduled runs). Both FAIL. Wrap the calls in `recovered.Call`. PASS.

### Task 9 (tasks 9.1–9.4): OIDC relying-party core and handoff stores

Lanes O-a (9.1–9.3, worktree) and O-b (9.4).

**Files:**
- Modify: `authenticate/oidc/verify.go` (`parseProviderJWT`), `relying_party.go` (`WithFlowTTL` :410), `handoff.go`, `ports.go` (`HandoffRecord`), `flow.go` (`Flow`; the memory store clones `Next`)
- Modify (O-b): `store/{sqlstore,pgxstore,gormstore}/oidc_handoff.go`, `test/oidc/handoffstore_suite.go`, `test/crossbackend/*`

**Interfaces (produced):**

```go
// package oidc
type BindingKind uint8
const (
    BindingCookie BindingKind = iota + 1
    BindingVerifier
)
type HandoffBinding struct { Kind BindingKind; Digest []byte } // Digest = SHA-256(binder) or the decoded S256 challenge
func CookieBinding(binder string) HandoffBinding
func VerifierBinding(challenge string) (HandoffBinding, error) // malformed -> ErrInvalidHandoffChallenge
type BindingProof struct { Cookie, Verifier string }

// HandoffRecord gains: Binding HandoffBinding
func (h *Handoff) Issue(ctx context.Context, res CallbackResult, b HandoffBinding) (string, error) // zero b -> ErrConfig
func (h *Handoff) Redeem(ctx context.Context, code string, proof BindingProof, checks ...RedeemCheck) (HandoffResult, error)
// Flow gains: HandoffChallenge string
const MaxFlowTTL = 30 * time.Minute
```

`Redeem` step 1 compares `SHA-256(proof.Cookie)` (kind cookie) or `SHA-256(proof.Verifier)` (kind verifier) with `Binding.Digest` using `subtle.ConstantTimeCompare`. A mismatch is `ErrInvalidHandoff` with nothing consumed.

- [ ] **Step 1:** Red row `missing issued-at` in `verify_test.go`, with a control row carrying `iat`. FAIL. Add `jwt.WithRequiredClaim(jwt.IssuedAtKey)` on the ID-token path. PASS.
- [ ] **Step 2:** Red rows in the relying-party construction table: `WithFlowTTL(2*time.Hour)` and `WithFlowTTL(0)` give `ErrorIs(err, oidc.ErrConfig)`; 20 min succeeds. FAIL. Implement against `MaxFlowTTL`, and update `relying_party_test.go:134-136`. PASS.
- [ ] **Step 3:** Red `TestHandoffs_RedeemRequiresTheBinding` (table):
  - right cookie: success;
  - wrong cookie: `ErrInvalidHandoff`, and a second correct redeem succeeds;
  - verifier match;
  - verifier mismatch;
  - `Issue` with a zero binding: `ErrConfig`, no insert;
  - the stored record's `Digest` ≠ the binder bytes.

  FAIL (compile stub, then assertions). Implement. Run `go test -race -count=1 ./authenticate/oidc/`. PASS. The `httpsec` callers are left to O-b and do not need to compile in O-a's worktree; O-a reports the broken `httpsec` build as expected.
- [ ] **Step 4 (O-b):** Handoff stores write and read `binding_kind` and `binding_digest`, and refuse an insert with a zero binding. Suite: binding round trip across backends, and the unbound insert refused.
  - Flow stores: add `ALTER TABLE scrty_oidc_flows ADD COLUMN handoff_challenge text NULL` to `20261210000000_handoff_binding_attempt_retention.sql` (Up, and its Down drop), update the migration's statement-order and column pins, and have the sqlstore, pgx and gorm flow stores (and the gorm model) write and read `Flow.HandoffChallenge`. Red: a flow-store suite case that a stored challenge reads back unchanged on each backend, and an empty challenge reads back empty.
  - Run `(cd test && go test -race -count=1 ./oidc/... ./crossbackend/...)`, the migration tests (`-run 'TestSecurityState|TestMigrations'`), and the pgx and gorm modules. PASS.

### Task 10 (task 10.1): Provider client key-set cache

**Files:** Modify `oidcprovider/clientkeys.go` (`get`, `entry`), `oidcprovider/provider.go` (its constructor). Test: `oidcprovider/clientkeys_internal_test.go`.

- [ ] **Step 1:** Red `TestClientKeySets_RetainsOnlyLiveEntries` (table):
  - one client moves its URL 500 times: `len(entries) == 1`;
  - 500 idle clients written again after TTL + cooldown + 1 min: `< 500`;
  - a dropped client's next assertion refetches and authenticates.

  FAIL (500 / 501).
- [ ] **Step 2:** Implement: key by client ID; a URL change resets the entry; sweep on write at most once a minute, dropping entries past their lifetime with no open backoff or cooldown. Run `go test -race -count=1 ./oidcprovider/`. PASS.

### Task 11 (tasks 11.1, 11.2): Importer

Lane I, worktree.

**Files:** Modify `admin/importer.go`, `admin/options.go` (importer options), `admin/events.go` (`UserImported`), `store/{sqlstore,pgxstore,gormstore}/admin_users.go` (`ImportUser`), `test/admin` toy store and import suite.

**Interfaces (produced):**

```go
// package admin
type ImportChanges uint8
const (
    ImportChangedPasswordHash ImportChanges = 1 << iota
    ImportChangedActive
    ImportChangedUsername
    ImportChangedEmail
)
type ImportResult struct {
    Outcome     ImportOutcome
    Changed     ImportChanges
    Deactivated bool // active went true -> false
}
// ImportStore.ImportUser(ctx, user ImportedUser, release UsernameRelease) (ImportResult, error)
func (im *Importer) Import(ctx context.Context, user ImportedUser) (ImportResult, error)
func WithImportSessionRevocation(r SessionRevoker) ImporterOption // nil -> ErrConfig
func WithImportGrantRevocation(r GrantRevoker) ImporterOption     // nil -> ErrConfig
```

Before writing, confirm the existing revoker port names with `go doc ./admin`; reuse what `Users` takes.

- [ ] **Step 1:** Red `TestImport_ReportsChangedFields` in the `test/admin` suite (new hash and email gives both bits; equal values give 0 and `ImportUnchanged`). FAIL. Implement in the three stores and the toy store. PASS.
- [ ] **Step 2:** Red `TestImporter_RevokesOnPasswordOrDeactivation` (table):
  - new hash: `DeleteByUser` once;
  - equal hash with a new name: 0;
  - deactivated with a grant revoker: grants revoked;
  - not opted in: 0;
  - revoker fails: `ErrorIs(err, ErrSessionsNotRevoked)` and the import is kept.

  FAIL. Implement the revocation after commit, and `UserImported` carrying the field names only. Run `go test -race -count=1 ./admin/` and `(cd test && go test -race -count=1 ./admin/...)`. PASS.

### Task 12 (tasks 12.1, 12.2): SMTP and the event sink

**Files:** Modify `notify/smtp.go` (`build` :529-539), `internal/eventsink/eventsink.go` (`Deliver`). Test: `notify/smtp_test.go`, `internal/eventsink/eventsink_test.go`, `httpsec/events_test.go:153`, `httpsec/admin_sessions_test.go:1164`, `CHANGELOG.md`.

- [ ] **Step 1:** Red `TestSMTPSender_SendsSevenBitShortLines` (table, against the test server without 8BITMIME):
  - `"Masuk — tautan"`: every DATA octet < 128 and the decoded body is equal;
  - a 1200-octet line: no DATA line > 998 and the decoded body is equal;
  - Review Focus 4: a body whose soft break leaves `.` at the start of a line, and lines ending in spaces: still dot-stuffed on the wire and decoded byte-identical.

  FAIL. Implement `Content-Transfer-Encoding: quoted-printable` through `mime/quotedprintable` after CRLF normalisation and before dot-stuffing. PASS. Add a CHANGELOG line.
- [ ] **Step 2:** Red `TestDeliver_LogsSinkPanicWithPanicAttrs`: the record has `panic_type` and `frames`, and no attribute holds the event's fields. FAIL. Add `diag.PanicAttrs(r)...`, and relax the two `httpsec` tests to "only `panic_type` and `frames`". Run `go test -race -count=1 ./internal/eventsink/ ./notify/` and `go test -race -count=1 -run 'TestSecurityEvents|TestAdminSessions' ./httpsec/`. PASS.

### Task 13 (tasks 13.1–13.12): `httpsec`

Lanes O-b (13.5, 13.6) and H-a … H-e.

**Interfaces:**
- Consumes: `lockout.Policy.Charge`/`Refund`/`Fail` (Task 6), `oidc.HandoffBinding`/`BindingProof`/`Handoff.Redeem` (Task 9), `jose.CanonicalSegment` (Task 2).
- Produces:
  - `func WithPasswordChangeRecency(d time.Duration) PasswordChangeOption` (≤ 0 gives `ErrConfig`)
  - `func WithPasswordChangeCurrentPassword(field ...string) PasswordChangeOption` (default field `current_password`)
  - `func WithOIDCLoginStartLimiter(l ratelimit.Limiter) Option`
  - `func WithOIDCHandoffVerifier() Option`
  - `const oidcLoginStartLimit = 300` (per minute)
  - `internal/ascii.EqualFold(a, b string) bool` (moved from fibersec)
  - 13.12: `internal/ascii.NormaliseHost(host string) string` (ASCII lower-case; every trailing dot removed before any port, idempotent; non-ASCII and empty unchanged). The adapters already import `internal/...` packages (`guardauth`, `must`), so ginsec (14.2) calls it directly and no public API is added.

Before naming them, check the option type with `go doc ./httpsec Option`, and match the existing `With…` style.

- [ ] **13.1 (H-a):** Red `TestFormLogin_BurstAtALapseRecordsOneGuess` (40 concurrent at a lapse with 4 slots and with default slots: failures 6, password checked once) and `TestBasicAuth_BurstAtALapseRecordsOneGuess`. Turn `TestFormLogin_PacedBurstsReachTheCeilingWithinTheWindow` into the regression: the ceiling is never reached in 24 h of bursts of 8. FAIL.
  - Implement: `judgePassword` (`login.go:600-640`) and `basic.go:186-290` take the verification slot, then call `Charge` through `lockout.Charger` (policy/lockout: `Charge(ctx, key, typed policy.AttemptKey) (Charge, error)`, `Fail(ctx, Charge) error`, `Refund(ctx, Charge) error`; implemented by the policy and its attempt view) after pre-authentication passes. A not-admitted charge refuses as locked. A success calls `Refund`, then `Reset`. A password judged wrong calls `Fail` with the charge (no other outcome does); a `Fail` error other than held is logged. An outage or a caller-ended request calls `Refund`. A charge outage is `policy.ErrDenied` (403); a hang-up during the charge is logged as a hang-up. Record no further failure. Add a row: a login abandoned after its charge leaves the streak unchanged.
  - Construction: `New` refuses with `ErrConfig` naming `FormLoginDeps.Attempts` (and the Basic equivalent) a chain with a registered lockout policy whose `Attempts` does not implement `lockout.Charger`. Red `TestNew_RefusesLockoutAttemptsWithoutCharger` (table: bare store; non-forwarding wrapper; no lockout policy → builds).
  - Settle-wait (policy/lockout): `func WithChargeSettleWait(d time.Duration) Option` (default 2 s; 0 disables; negative → `ErrConfig`). When a charge is refused while this process holds unsettled charges for the identifier, `Charge` waits for one to settle (or ctx, or the bound) and charges again. Red `TestPolicy_ChargeWaitsForUnsettledCharges` (table: 8 concurrent charges each refunded on settle → all admitted; wrong guesses settled with `Fail` → retry refused; bound elapses → refused; ctx cancelled while waiting → ctx error, nothing charged). httpsec red `TestFormLogin_ConcurrentCorrectLoginsSucceed` and the Basic equivalent (spec "Concurrent correct logins of one user": threshold 5, 8 concurrent correct logins all 200, no failures afterwards).
  - Update the strict store-call expectations named in tasks 13.1. Run the 13.1 command. PASS.
- [ ] **13.2 (H-a):** Red `TestBasicAuth_AcceptsCredentialsInRFC9110Shapes` (`BASIC x`, `Basic  x`). FAIL. Route through `presentedCredential`, and invert the `basic_test.go:86` row. PASS.
- [ ] **13.3 (H-a):** Red `TestChain_RefusesRepeatedAuthorizationHeader` (table):
  - session bearer, signed bearer, Basic and API key, each with two lines: 400 and handler not run;
  - Review Focus 5: a second, empty `Authorization:` line gives 400;
  - one header is judged as before.

  FAIL. Add one interceptor at slot 399 (`ErrMalformedRequest`), registered when any `Authorization` reader is enabled. PASS.
- [ ] **13.4 (H-b):** Red `TestPasswordChangeEndpoint_NeedsARecentProof` (table):
  - stale (2 h): `ReauthenticationRequiredError`; the function is not called, no rotation, no grant revoked, no session ended;
  - recent (1 min): proceeds;
  - recovery-pending (10 min): proceeds;
  - consumer window 5 min with the session 6 min old: refused.

  Red `TestPasswordChangeEndpoint_CurrentPassword` (table):
  - wrong: 401, one failure recorded, function not called;
  - right: proceeds;
  - off by default;
  - enabled without password login: construction error.

  FAIL. Implement at the top of `resolve` (`password_change.go:308`). Fix the about 12 fixtures to a recent `AuthenticatedAt`. Run the 13.4 command. PASS.
- [ ] **13.5 (O-b):** Red `TestOIDCLogin_OneSourceCannotFillTheDefaultFlowStore` (default store and cap; 100,000 starts from one source: ≥ 99,700 refused; another source proceeds) and `TestOIDCLogin_ConsumerLoginStartLimit` (20/min: the 21st is refused). FAIL. Add the guard in `oidc_login.go:40` (`authorize`), flush it with the refusal logs, and update the factory-count tests. PASS.
- [ ] **13.6 (O-b):** Red `TestOIDCHandoff_BoundToTheBrowserThatStartedTheLogin` (table):
  - the attacker's code posted from the victim's browser: invalid-handoff, unspent, no session;
  - own browser: session;
  - Review Focus 1: a browser that drops the cookie gets invalid-handoff (not 500), unspent.

  Red `TestOIDCHandoff_VerifierBinding` (match; mismatch; a challenge while the option is off gives 400 with no flow stored).

  FAIL. Implement:
  - the cookie in `conveyHandoff` (`oidc_login.go:445-475`) and in the completion fallback;
  - the challenge at start, with `WithOIDCHandoffVerifier`;
  - `BindingProof` in `redeem` (`oidc_redeem.go:25`);
  - the `HandoffRedeemer` signature;
  - the `handoffRequest` helper carrying the cookie;
  - the README recipe.

  Update the about 33 dependent tests. Keep `TestOIDCRetriage_CookieConveyanceRefusesACallbackReplayedInAnotherBrowser` as `TestOIDCCookieConveyance_RefusesACallbackReplayedInAnotherBrowser`. Run the 13.6 command. PASS.
- [ ] **13.7 (H-c):** Red `TestRequestWithHost_FoldsOnlyASCIILetters` (U+212A, U+017F, `DOCS.Example`) and `TestHostRule_SelectsWhatTheRouterRoutes` (an `httptest` HTTP/2 server, `docſ.example`, gets 401). FAIL. Use `ascii.EqualFold` plus a non-ASCII refusal (`request_matcher.go:536-569`). PASS.
- [ ] **13.8 (H-c):**
  - Red `TestCSPDirective_ConsumerSliceChangedAfterNewDoesNotChangeThePolicy` (`frame-ancestors`; `;` smuggling).
  - Red `TestCORS_AllowedMethodsInBrowserSpelling` (`put` and `Delete` give `ErrConfig`; `patch` is kept).
  - Red `TestPrivilegeGuard_NamingNoPrivilegeFailsAtWiring` (`RequireAll()`, `RequireAny("")`, blank group: `Panics`, with a value matching `ErrConfig`).

  FAIL. Implement in `headers_csp.go:19`, `cors.go:309-321` and `guards.go:345-372`. PASS.
- [ ] **13.9 (H-c):** Red `TestWithErrorHandler_SeesTheResolvedClient` (table):
  - trusted proxy 10.20.0.2 with client 203.0.113.7: the handler reads 203.0.113.7;
  - nonce: equals the one in the header;
  - the run context cancelled before the handler writes: the handler context is not done.

  FAIL. Capture the outermost run context in `Assemble` (`chain.go:281-300`) before the scope restore, and hand `context.WithoutCancel` of it to `handleError` (`nethttp.go:992,1009`). PASS.
- [ ] **13.10 (H-d):** Red `TestSignInMetadata_KeepsACopy` (mutate the source bytes after the call; the stored UA is unchanged) and a DPoP row (unused bits set gives an invalid proof). FAIL. Use `strings.Clone` in `withSignInUserAgent` (`client.go:119`), and `jose.CanonicalSegment` in `canonicalCompactJWS` (`dpop.go:812-816`), with its comment corrected. PASS.
- [ ] **13.11 (H-d):** Red rows in `TestAdminRequestHelpers`: `{"attributes":{"tier":"basic","tier":"gold"}}` gives 422 naming `attributes`; `tier` gives 422; `tier`/`Tier` are kept. FAIL. Implement a per-object seen-set at every depth in `checkAdminKeys`. PASS.
- [ ] **13.12 (H-e, D6 host normalisation):**
  - Red `TestNormaliseHost` in `internal/ascii` (table, `assert` closures): `DOCS.Example` → `docs.example`; `docs.example.` → `docs.example`; `Docs.Example.:8443` → `docs.example:8443`; `[2001:DB8::1]:443` → `[2001:db8::1]:443`; `` → ``; `docs.example..` → `docs.example` (every trailing dot; idempotent: normalising the result again changes nothing); `docſ.example` (U+017F) unchanged.
  - Red `TestHostRule_AgreesWithACaseSensitiveRouter` (table, each row over HTTP/1.1 `httptest` and HTTP/2 `httptest` TLS): chain with `RequestWithHost("docs.example")` permitted and everything else authenticated, in front of a `ServeMux` with `docs.example/` public and `/` private. `DOCS.example` and `docs.example.` anonymous → 200 from the public route; a protecting rule for `admin.example` with everything else permitted, `ADMIN.example:8443` anonymous → 401; after sign-in the handler reads `admin.example:8443`; `docſ.example` → 401 (unchanged host).
  - Red: the caller's `*http.Request` passed to the middleware still reads `DOCS.example` after the call.
  - Red: nested chains (outer protects `admin.example`, inner `ServeMux` routes `admin.example/`): `admin.example..` anonymous → 401. `TestCSRF` row: a POST without `Sec-Fetch-Site` from `Origin: https://docs.example.` to host `docs.example.` → allowed (same-origin). A DPoP row: a proof whose `htu` is `https://docs.example./r` for a request to `docs.example.` verifies, as `https://docs.example/r` does.
  - Red `TestRequestWithHost` row: `RequestWithHost("docs.example..")` panics with an error matching `ErrConfig` (a rule that could never match fails at construction); `docs.example.` still builds and matches `docs.example`.
  - Red (reproduce first) a CORS row: an `Origin` whose host holds the Kelvin sign (U+212A, `https://Key.example`) is not trusted for a trusted origin `https://key.example`; the trusted-origin and origin parsing in `cors.go` fold ASCII only (`internal/ascii`). If the row passes before the change, record it as not reproduced and leave `cors.go` unchanged.
  - A test pins the OIDC provider construction check's host normalisation (`oidc_provider.go` through the shared helper): a provider URL differing only in host case or trailing dot is treated as the same host.
  - Red `fibersec` table (each row anonymous; rules `RequestWithHost("admin.example")` → authenticated, everything else permitted; `app.Domain("admin.example").Get("/", private)`, `app.Get("/", public)`): hosts `admin.example.`, `ADMIN.Example.`, `admin.example..`, `admin.example.:8443` → 401, never the private handler; `admin.example` → 401; `docs.example` → public 200. Implement: the fibersec exchange's `Host()` returns `ascii.NormaliseHost` of the fasthttp host (rules' view only; fiber's own context is not rewritten).
  - FAIL. Implement `NormaliseHost`, then apply it where the net/http adapter builds the chain's request copy, setting `Host` and, when non-empty, `URL.Host`; the rules evaluate the normalised host. The matcher strips a trailing dot from the rule's host only. `csrf.go` `sameOriginAsRequest` and DPoP's `htu` comparison normalise both hosts with `ascii.NormaliseHost`. Godoc on `RequestWithHost`: rules assume the chain sits in front of the host router; the request's host is normalised by `Middleware` (not by `NewHTTPRequest` alone). PASS.
  - Run `go test -race -count=1 -run 'TestHostRule|TestRequestWith' ./httpsec/` and `go test -race -count=1 ./internal/ascii/`, then the full `./httpsec/` and the fibersec, ginsec and `test/httpsecconformance` dependents.

### Task 14 (tasks 14.1–14.3): Adapters and conformance

**Files:**
- Modify: `httpsec/fibersec/exchange.go` (`Header` :104-111, `Query` :71), `fibersec/guards.go:277`, the fibersec middleware error path, `fibersec/doc.go:194-200`
- Modify: `httpsec/ginsec/guards.go:344`, `ginsec/middleware.go:111,178`
- Modify: `test/httpsecconformance/*`

- [ ] **14.1 (A1):** Red:
  - `TestFiber_RequestStringsOutliveTheRequest` (Header and Query; the Immutable control rows pass);
  - `TestFiber_SessionUserAgentSurvivesTheNextRequestOnTheConnection`;
  - a guard-wiring row (panics);
  - an error-handler row (resolved client present).

  FAIL. Implement. Run `(cd httpsec/fibersec && go test -race -count=1 ./...)`. PASS.
- [ ] **14.2 (A2):** Red: a gin guard-wiring row, an error-handler row, and host rows (`DOCS.example`, `docs.example.` reach a `docs.example` permit rule; the handler's `c.Request.Host` reads `docs.example`; the caller's request is not mutated). FAIL. Implement; the host rows use `ascii.NormaliseHost` from 13.12. Run `(cd httpsec/ginsec && go test -race -count=1 ./...)`. PASS.
- [ ] **14.3 (C):** Add conformance scenarios to `test/httpsecconformance`:
  - "value kept past a keep-alive request" (fiber's real listener; the others' in-memory transports);
  - "repeated `Authorization`".

  Confirm red by reverting 14.1's `Header` clone by hand in the dispatch's working copy, seeing the row fail, then restoring it by hand. Run `(cd test && go test -race -count=1 ./httpsecconformance/...)`. PASS.

### Task 15 (task 2.3, phase 5): `IsZero` without `id.Nil`

**Files:** Modify `pkg/id/id.go`, plus the 31 non-test sites gopls `references` lists for `id.Nil` in `==`/`!=` comparisons. Test: `pkg/id/id_test.go`.

- [ ] **Step 1:** Red `TestIsZero_UnaffectedByWritesToNil` (not parallel; restores `Nil` in `t.Cleanup`). FAIL.
- [ ] **Step 2:** `IsZero` compares `ID{}`. Switch the comparisons to `.IsZero()` / `!x.IsZero()`. Add `Nil`'s godoc "must not be assigned". Run `go test -count=1 ./pkg/id/`, then every module's dependents (go list), then `go vet` and `gofmt -l`. PASS.

### Task 16 (tasks 15.1–15.3): Documentation and the final gate

- [ ] **15.1:** CHANGELOG entries for the BREAKING items in `proposal.md`, plus README notes for the handoff verifier and the password-change options. Check them against `proposal.md` What Changes.
- [ ] **15.2:** The main session runs `make check` and `make spec-check` and reads the output. Expected: both exit 0.
- [ ] **15.3:** A whole-branch Opus reviewer checks the branch against every requirement in `specs/`, enumerating failures first. Findings go to a fresh dispatch of the owning lane, then 15.2 runs again.

## Self-review notes

- **Coverage.** Every `specs/` requirement maps to a task:
  - `oidc-login` to 9, 13.5, 13.6
  - `oidc-provider-clients` to 10
  - `http-security-chain` to 13.1–13.4
  - `http-request-matching` to 13.7, 13.12 and 14.2
  - `security-headers` (policy keeps its own copy) to 13.8
  - `http-error-propagation` to 13.9 and 14
  - `cors` to 13.8
  - `framework-adapters` to 13.8, 13.10, 14
  - `token-issuance` to 2
  - `account-recovery` to 4
  - `one-time-tokens` to 2
  - `password-encoding` to 3
  - `magic-link` to 3
  - `api-keys` to 3
  - `security-policy` to 5, 6, 13.1
  - `security-state-stores` to 6–9
  - `store-conformance` to 6
  - `expiry-sweeping` to 7, 8
  - `schema-migrations` to 1
  - `admin-endpoints` to 13.11
  - `security-administration` to 11
  - `email-notification` to 12
- **Types.** `ChargeRule`/`Charge`/`ChargeFailures`/`Refund`, `HandoffBinding`/`BindingProof`, `ImportResult`/`ImportChanges` and `jose.CanonicalSegment` are defined once (Tasks 6, 9, 11, 2) and used under the same names later.
- **Names to confirm.** Names that must match existing code are flagged "confirm with `go doc`" rather than guessed: `ratelimit.Charger`, the admin revoker ports, and the `httpsec.Option` type.
