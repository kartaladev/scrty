# Enumeration Timing Equalization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project dispatch follows `.claude/rules/subagent-delegation.md`: the main session writes no code, and only it ticks `tasks.md`.

**Goal:** Response time in recovery start, password reset request, magic-link request, `Recover` and password login no longer depends on whether the account exists, one request at a time or under a flood, for the default stores.

**Architecture:**
- One-statement user loads (D1).
- A lazily started, bounded background pool per issuing manager, with per-user coalescing and jobs detached from the request's cancellation and transaction (D2, D3, D9).
- A per-source guard on magic-link requests (D5).
- A dummy subject from the identifier's matched form: `Recover` runs a known user's checks against it (D6, D7), and login writes a shadow row so both classes write two rows (D8).
- The `test/timing` harness measures one request at a time and a flood followed by a canary (D10).

**Tech Stack:** Go; PostgreSQL through `database/sql`, pgx and GORM; testcontainers; uber-go/mock; goleak.

**Spec:** `openspec/changes/enumeration-timing-equalization/` (`design.md` D1–D10, `specs/*/spec.md`, `tasks.md`).

## Global Constraints

- Test-first. The red step fails on its assertion, not on a compile error (`golang-tdd.md`).
- Table tests use the `assert`-closure form with `t.Context()` (`table-test`). Doubles come from mockgen `-typed` (`use-mockgen`). PostgreSQL comes from the `test` module's helpers (`use-testcontainers`).
- Pool defaults: 2 workers, 256 jobs, 30 s per job. Coalescing defaults: a 60 s cooldown and 10,000 users. Magic-link request guard: 10 per source per hour.
- Dummy subject: `"scrty.unknown." + base64.RawURLEncoding(SHA-256("scrty/unknown-subject/v1\x00" + matched))`, 57 characters.
- No record, event or notification carries a username, address, code, token, or a dummy subject named as a user. Refusals are logged through `pkg/logsample`.
- Every new option's godoc names the default it replaces. Wiring mistakes are `ErrConfig` at construction.
- Never cite the legacy reference. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` only.
- Agents never edit `openspec/`, and never run `checkout --`, `restore`, `reset --hard`, `stash` or `clean`.

## Review Focus

1. **A job reading request-scoped data by reference.** A `*identity.Details` the caller mutates, or the `next` string, must be read at enqueue. Pinned in 5.1–5.3 ("details copied at enqueue", "`next` captured by value").
2. **`Shutdown` racing requests.** Every accepted job runs, and every refused one is logged. Pinned in 4.4 (race) and 5.1 (after-shutdown row).
3. **NULL and edge values in the JSON aggregate.** No validity window, a group-less organization, a tied position, a non-UTC session. Pinned in 2.2.
4. **A whitespace-only login identifier.** It takes the same path as any unknown identifier. Pinned in 7.1. Form login refuses an empty one earlier, so the row uses whitespace.
5. **An unknown recovery with a malformed saved code.** It still charges the code limiter, as a known one's does. Pinned in 6.1.

## Lanes, order and models

| Lane | Tasks | Runs after | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.2 | — | Sonnet | Signatures and vectors given |
| B | 2.1–2.4 | — | Opus | One query three drivers must decode identically; a wrong decode passes most tests |
| C | 3.1 | — | Sonnet | One marker, the same check in three stores, tests given |
| D | 4.1–4.5 | — | Opus | Concurrency: lazy start, shutdown under races, Goexit, coalescing |
| E1 | 5.1 | A, C, D | Opus | First move of security-relevant work across a goroutine; sets the pattern |
| E2, E3 | 5.2, 5.3 | E1 | Sonnet | The same pattern as E1 |
| E4 | 5.4, 5.6 | E2, E3 | Sonnet | Wiring and test migration |
| E5 | 5.5 | E4 | Sonnet | A guard like reset's, in `httpsec` after E4 |
| F | 6.1–6.2 | E1 | Opus | Security-critical refusal logic; `recovery` after E1 |
| G | 7.1–7.2 | A | Opus | Lockout writes across `httpsec`, `authenticate` and `policy/lockout` |
| H | 8.1–8.2 | E5, F, G | Sonnet | Docs |
| I | 9.1–9.2 | E5, F, G | Sonnet | The harness against a given contract |

**Ordering:**
- A, B, C and D run in parallel.
- E2 and E3 run in parallel, and F runs beside them.
- **G works in its own git worktree** from the commit after A, because E4 and E5 also edit the `httpsec` package. The main session merges G after E5.

**Reviews:** every dispatch gets a fresh reviewer, Opus for Opus lanes and Sonnet otherwise. The reviewer enumerates failures first (`defensive-coding.md`).

**Scoped commands** (the dependents come from the `go list` recipe, 2026-12-03):

- **W, the wide set**, for lanes touching `identity`, `recovery`, `httpsec`, `notify` users or `policy/lockout`:
  - `go test -race -count=1 ./...` at the root;
  - `(cd test && go test -race -count=1 ./...)`;
  - each of `store/pgxstore`, `store/gormstore`, `httpsec/ginsec`, `httpsec/fibersec`, `httpsec/prblmsec` and `authenticate/passkey/webauthn`, with `go test -race -count=1 ./...`.
- **B and C:**
  - `go test -race -count=1 ./internal/pgschema/... ./internal/storekit/... ./internal/pglimiter/... ./session/... ./store/sqlstore/...`;
  - `(cd store/pgxstore && go test -race -count=1 ./...)` and `(cd store/gormstore && go test -race -count=1 ./...)`;
  - `(cd test && go test -race -count=1 . ./sqlstore/... ./pgxstore/... ./gormstore/... ./storetest/... ./identity/... ./internal/adminfix/... ./crossbackend/...)`.
- **D:** `go test -race -count=1 ./background/...`.
- **A, E, F and G:** W.
- **H:** `go vet ./...` and `gofmt -l .`.
- **I:** `(cd test && go test -race -count=1 ./timing/...)`, without `SCRTY_TIMING`.

---

### Task 1.1–1.2: Dummy subject and matched forms

**Files:**
- Create: `identity/dummy.go`, `identity/matchform.go`
- Test: `identity/dummy_test.go`, `identity/matchform_test.go`

**Interfaces:**
- Produces:
  - `const DummySubjectPrefix = "scrty.unknown."`;
  - `func DummySubject(matched string) UserID`;
  - `func IsDummySubject(id UserID) bool`;
  - `type MatchForms interface { UsernameForm(string) string; EmailForm(string) string }`;
  - `func UsernameForm(loader any, s string) string`, which uses `MatchForms` when `loader` implements it and is not nil, else returns `s`;
  - `func EmailForm(loader any, s string) string`, the same, else `strings.ToLower(s)`.

- [ ] **Step 1:** `TestDummySubject` and `TestMatchedForms`, with the rows tasks.md 1.1 and 1.2 list. The fixed vector is computed in the test from the formula. The red step uses stubs returning `""` and the identity.
- [ ] **Step 2:** Run `go test -run 'TestDummySubject|TestMatchedForms' -count=1 ./identity/`. Expected: FAIL on the assertions.
- [ ] **Step 3:** Implement. The godoc states the reserved form, the opaque-reference carve-out, and the non-ASCII limit.
- [ ] **Step 4:** Run W. Expected: PASS.
- [ ] **Step 5:** Commit `feat(identity): add the dummy subject and matched identifier forms`.

### Task 2.1–2.4: One-statement user load

**Files:**
- Modify: `internal/pgschema/identity.go` (new `UserCompleteByUsername`, `UserCompleteByEmail` and `UserCompleteByID`)
- Modify: the load paths of `store/sqlstore/identity.go:810`, `store/pgxstore/identity.go` and `store/gormstore/identity.go`
- Test: `test/sqlstore/identity_statements_test.go`, `test/pgxstore/identity_statements_test.go`, `test/gormstore/identity_statements_test.go`; new cases in `test/identity/conformance.go`
- Modify: `identity/ports.go` (godoc, 2.4)

**Interfaces:**
- Produces the three queries. Each returns one row: today's user columns, then `grants json`, then the organization and group columns.
  - `grants` is an array of objects with keys `id`, `role_name`, `position`, `is_primary`, `super_role`, `start_us`, `until_us`, `created_us` and `updated_us`. The `*_us` values are epoch microseconds, or null. The array is ordered `is_primary DESC, position, id`, and is `'[]'` when there are no grants.
  - The organization and group columns are NULL when absent.
- `load` keeps its signature.

- [ ] **Step 1 (2.1):** `TestIdentityStore_LoadIsOneStatement` per store, with the rows tasks.md 2.1 lists, asserting `count == 1`. Run: FAIL with 2 to 4 on the found rows.
- [ ] **Step 2 (2.2):** Add the conformance cases tasks.md 2.2 lists. Run them against today's queries: PASS, which pins today's behaviour. Then run them against a first draft ordered without `id`: the tie case FAILs. That is the red step.
- [ ] **Step 3 (2.3):** Implement `LEFT JOIN LATERAL (SELECT coalesce(json_agg(json_build_object(...) ORDER BY is_primary DESC, position, id), '[]') ...)`. Use `(extract(epoch from t) * 1000000)::bigint` for times. Decode with `encoding/json` into an unexported struct. Keep `Password` set to `[]byte{}` when NULL, and keep `storekit.LookupMiss`.
- [ ] **Step 4:** Run B. Expected: PASS on all three stores.
- [ ] **Step 5 (2.4):** Add the loader godoc paragraph, worded from `specs/identity-model`.
- [ ] **Step 6:** Commit `perf(store): load a user in one statement, found or not`.

### Task 3.1: Jobs outside the request's transaction

**Files:**
- Modify: `internal/storekit/storekit.go` (the marker), `store/sqlstore/tx.go`, `store/pgxstore/tx.go`, `store/gormstore/tx.go` (each `resolveConn` honours it)
- Test: `test/sqlstore/tx_marker_test.go` and its pgx and gorm counterparts

**Interfaces:**
- Produces:
  - `func WithoutAmbientTx(ctx context.Context) context.Context`;
  - `func AmbientTxSuppressed(ctx context.Context) bool`.

- [ ] **Step 1:** `TestWrite_IgnoresAmbientTxUnderMarker` per store, with two rows, `WithTx` and `TxResolver`. Under the marker, an `InsertWithin` is followed by a rollback of the ambient transaction, and the row must still be there. Run: FAIL (the row is rolled back).
- [ ] **Step 2:** Implement, then run B. Expected: PASS.
- [ ] **Step 3:** Commit `feat(store): let a context opt out of the ambient transaction`.

### Task 4.1–4.5: Background runner and coalescer

**Files:**
- Create: `background/doc.go`, `background/runner.go`, `background/pool.go`, `background/options.go`, `background/coalescer.go`
- Test: `background/pool_test.go`, `background/pool_race_test.go`, `background/coalescer_test.go`

**Interfaces:**
- Produces:

  ```go
  type Runner interface{ Run(job func(context.Context)) error }
  var ErrConfig, ErrQueueFull, ErrShutdown error
  func NewJob(ctx context.Context, timeout time.Duration, fn func(context.Context)) func(context.Context)
  // NewJob detaches ctx (WithoutCancel + storekit.WithoutAmbientTx) and bounds it.
  func NewPool(opts ...PoolOption) (*Pool, error)
  func WithWorkers(n int) PoolOption       // default 2
  func WithQueueSize(n int) PoolOption     // default 256
  func WithLogger(l *slog.Logger) PoolOption // default slog.Default(); the managers pass their own
  func (p *Pool) Run(job func(context.Context)) error
  func (p *Pool) Pending() int
  func (p *Pool) Shutdown(ctx context.Context) error
  func (p *Pool) Workers() int
  func (p *Pool) QueueSize() int
  func NewCoalescer(cooldown time.Duration, capacity int, now func() time.Time) (*Coalescer, error)
  func (c *Coalescer) Admit(key string) bool // false: pending, cooling down, or full
  func (c *Coalescer) Done(key string)
  ```

  The job bound belongs to `NewJob`, not to the pool, so a consumer's runner receives bounded jobs (D2).

- [ ] **Step 1:** The tests in tasks.md 4.1–4.5. A barrier holds the workers. goleak runs in `TestMain`. Run each red against stubs.
- [ ] **Step 2:** Implement, mirroring `notify/queued.go`: a read lock in `Run` and a write lock to close; workers started under `sync.Once` on the first `Run`; a worker loop that replaces a worker that ended its goroutine; a panic-guarded log handler like `guardedHandler`; and `lifecycle.Await`. `Run` returns its errors unlogged.
- [ ] **Step 3:** Run D, and `go test -race -count=20 -run 'RacingShutdown|Coalescer' ./background/`. Expected: PASS.
- [ ] **Step 4:** Commit `feat(background): add a lazy bounded job pool and a per-key coalescer`.

### Task 5.1: Recovery `Start` (sets the pattern for 5.2 and 5.3)

**Files:**
- Modify: `recovery/start.go`, `recovery/recoverer.go`
- Test: `recovery/start_background_test.go`, plus the migrations tasks.md 5.1 names

**Interfaces:**
- Consumes: `background.*` (Task 4) and `storekit.WithoutAmbientTx` (Task 3).
- Produces, on `recovery`:
  - options `WithIssuanceWorkers(int)`, `WithIssuanceQueue(int)`, `WithIssuanceTimeout(time.Duration)`, `WithIssuanceCooldown(time.Duration)`, `WithIssuanceCooldownCapacity(int)`, `WithIssuanceRunner(background.Runner)` and `WithSynchronousIssuance()`;
  - reporters `IssuanceWorkers()`, `IssuanceQueue()`, `IssuanceTimeout()` and `IssuancePending()`;
  - `Shutdown(ctx) error`.

- [ ] **Step 1:** `TestStart_Background`, with the rows tasks.md 5.1 lists, using a mockgen `Runner` and a barrier-held pool. The refusal rows assert one ERROR record, through a `logsample` sampler, with attrs `flow=recovery-start`, `error_type` and `queue_size`, and no username. Run: FAIL on "returns before issuing".
- [ ] **Step 2:** Implement.
  - Keep `resolveForStart` in the foreground.
  - Move the rest into `issue(ctx, details identity.Details)`, which takes a value copy.
  - Call `coalescer.Admit(details.ID)`, then `runner.Run(background.NewJob(ctx, timeout, …))`, and call `Done` when the job ends.
  - Under synchronous issuance, run the job inline.
  - Build the pool in `NewRecoverer` only when there is no runner and synchronous issuance is off; it starts lazily.
- [ ] **Step 3:** Migrate the listed tests and add `t.Cleanup` for `Shutdown`.
- [ ] **Step 4:** Run W. Expected: PASS. A `test/httpsecconformance` failure belongs to 5.4: record it, and don't fix it here.
- [ ] **Step 5:** Commit `feat(recovery): issue recovery codes in the background`.

### Task 5.2: Password reset `Request`

**Files:**
- Modify: `authenticate/passwordreset/request.go`, `passwordreset.go` and `options.go` (the `WithRequestTimeout` godoc too)
- Test: `authenticate/passwordreset/request_background_test.go`, plus the migrations

**Interfaces:** the names from Task 5.1, on `*Resets` and `passwordreset.Option`.

- [ ] **Step 1:** `TestRequest_Background`: the rows of 5.1, plus the three extra rows tasks.md 5.2 lists. Run it red.
- [ ] **Step 2:** Implement. `lookup` stays under `detach.Bounded(ctx, requestTimeout)`. The job (checks, `IssueWithin` and send, over `cloneDetails`) runs under `NewJob(…, issuanceTimeout, …)`. Migrate.
- [ ] **Step 3:** Run W, then commit `feat(passwordreset): issue reset tokens in the background`.

### Task 5.3: Magic-link `Request`

**Files:**
- Modify: `authenticate/magiclink/links.go` and `links_options.go`
- Test: `authenticate/magiclink/links_background_test.go`, plus the migrations

**Interfaces:** the names from Task 5.1, on `*Links`.

- [ ] **Step 1:** `TestLinksRequest_Background`: the rows of 5.1, plus the rows tasks.md 5.3 lists. Run it red.
- [ ] **Step 2:** Implement. The nonce and `resolve` stay in the foreground. The job runs `IssueWithin` with `onetime.WithBinding(nonce)`, then the render and the send. Migrate.
- [ ] **Step 3:** Run W, then commit `feat(magiclink): issue sign-in links in the background`.

### Task 5.4 and 5.6: The chain's `Shutdown` and the stop order

**Files:**
- Modify: `httpsec/chain.go` (`Shutdown`), `httpsec/recovery.go` (keep the built `Recoverer`), `httpsec/signals_close.go` (shared)
- Test: `httpsec/chain_shutdown_test.go`, `notify`-backed stop-order test in `test/shutdown_order_test.go`, plus the migrations tasks.md 5.4 names

**Interfaces:**
- Produces: `func (c *Chain) Shutdown(ctx context.Context) error`. It drains the `Recoverer` the chain built, then calls `CloseSessionSignals`. It is idempotent, and a nil ctx is `ErrConfig`.

- [ ] **Step 1:** `TestChain_Shutdown` and `TestShutdownOrder_SenderFirstLosesMail`, with the rows tasks.md 5.4 and 5.6 list. Use goleak for the failed-construction row. Run them red.
- [ ] **Step 2:** Implement. Migrate the scenarios: after each 202, drain (through the manager's or the chain's `Shutdown`, or `require.Eventually` on the outbox) before asserting.
- [ ] **Step 3:** Run W, then commit `feat(httpsec): shut down what the chain built`.

### Task 5.5: Magic-link request guard

**Files:**
- Modify: `httpsec/magiclink.go` (`:365` and the request handler), `httpsec/magiclink_options.go`
- Test: `httpsec/magiclink_request_guard_test.go`

**Interfaces:**
- Produces: `func WithMagicLinkRequestLimiter(limiter ratelimit.Limiter) MagicLinkOption`. The default is the chain's factory at 10 per hour, flow `magiclink-request`.

- [ ] **Step 1:** The tests in tasks.md 5.5. Run them red: the eleventh request calls the store.
- [ ] **Step 2:** Implement with `resolveSourceGuard`, as recovery start does. A throttled request is answered with the same cookie through the same response path.
- [ ] **Step 3:** Run W, then commit `feat(httpsec): limit magic-link requests per source`.

### Task 6.1–6.2: `Recover`'s same path

**Files:**
- Modify: `recovery/recover.go` (`resolveForRecover`, `verify`, and `verified.dummy`)
- Test: `recovery/recover_samepath_test.go`

**Interfaces:**
- Consumes: `identity.DummySubject`, `identity.UsernameForm` and `identity.IsDummySubject`.

- [ ] **Step 1:** `TestRecover_UnknownTakesKnownPath` (rows from tasks.md 6.1) uses an `InOrder` call log over mockgen doubles of the user limiter, the code limiter, the code store and the `onetime` store. Run: FAIL (empty call log).
- [ ] **Step 2:** The tests in tasks.md 6.2. Run them red.
- [ ] **Step 3:** Implement D7:
  - compute the dummy from `UsernameForm(users, username)` on every call;
  - for not found, inactive or an empty ID, return details with that ID and `v.dummy = true`;
  - after `checkCodes` succeeds for a dummy, `return nil, r.refuse(ctx, v.user, ErrRefused, false)`.
- [ ] **Step 4:** Run W, then commit `fix(recovery): run an unknown username through a known user's checks`.

### Task 7.1–7.2: Login: matched-form key and shadow row

**Files:**
- Modify:
  - `authenticate/password_email.go` (the resolver returns the matched form in `ResolvedIdentifier.Key` when nothing resolves);
  - `httpsec/login.go` (`recordAttemptFailure` at `:1262`: when `at.key == at.typed`, the second key is `policy.AccountKey(identity.DummySubject(matched))`, written unreported);
  - `policy/lockout/lockout_observer.go` (it never reports an account key whose account `IsDummySubject`);
  - `policy/lockout/attempts.go` (the capacity godoc).
- Test: `httpsec/login_shadow_test.go`, `policy/lockout/lockout_observer_shadow_test.go`; update `httpsec/login_account_key_test.go`

**Interfaces:**
- Produces: no new exported API. `ResolvedIdentifier.Key` now carries the matched form for an unknown identifier.

- [ ] **Step 1:** The tests in tasks.md 7.1, over a pair-recording store and a two-write store, for form login and Basic. Run: FAIL (one row).
- [ ] **Step 2:** The tests in tasks.md 7.2. Run them red.
- [ ] **Step 3:** Implement. `Input.Account` stays empty for unknown identifiers.
- [ ] **Step 4:** Run W in the worktree, then again on the integration branch after the main session merges it.
- [ ] **Step 5:** Commit `fix(httpsec): write as much for an unknown login identifier as for a user`.

### Task 8.1–8.2: Documentation

**Files:**
- Modify: `recovery/start.go`, `recovery/recover.go` (the `Request` type godoc), `authenticate/passwordreset/doc.go`, `authenticate/magiclink/doc.go` and `links.go`, `background/doc.go`, `CHANGELOG.md`

- [ ] **Step 1:** Rewrite each timing paragraph to D1–D10 and the accepted residue, keeping each heading.
- [ ] **Step 2:** Add the CHANGELOG entries exactly as tasks.md 8.2 lists them.
- [ ] **Step 3:** Run H, then commit `docs: describe the equalised enumeration timing`.

### Task 9.1–9.2: Harness

**Files:**
- Modify: `test/timing/enumeration_fixtures_test.go` (seed, path checks, waits), `test/timing/enumeration_timing_test.go` (the flood pass), `test/timing/classify.go` if needed
- Test: the ungated tests in `test/timing/measure_test.go` and new stub-flow tests for the flood pass

- [ ] **Step 1:** Update the ungated path-check rows (tasks.md 9.1). Run them against the old fixtures: FAIL.
- [ ] **Step 2:** Implement the seeding (two grants, an organization in a group) and the waits on `IssuancePending() == 0` of the managers' default pools.
- [ ] **Step 3:** The flood pass (tasks.md 9.2): interleave known and unknown candidates; for each, 500 requests, then one canary request for a separate known account, timed for its response and its outbox arrival. Reuse the p10 difference and the bootstrap CI. Its stub-flow tests are ungated.
- [ ] **Step 4:** Run I, then commit `test(timing): measure the equalised paths and a flood`.

### Tasks 9.3 and 10.1: Main session only

- **9.3:** run the measurement as tasks.md states, and record both passes in `design.md`. A flow still observable goes to the owner.
- **10.1:** the whole-branch review (Opus, against every requirement in `specs/`), then `make check`, `make conformance` and `make spec-check`, read by the main session.
