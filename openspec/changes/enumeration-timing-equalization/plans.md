# Enumeration Timing Equalization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project dispatch follows `.claude/rules/subagent-delegation.md`: the main session writes no code, and only it ticks `tasks.md`.

**Goal:** Response time in recovery start, password reset request, magic-link request, `Recover` and password login no longer depends on whether the account exists, one request at a time or under a flood, with the default stores.

**Architecture:** The default stores load a user in one statement (D1). Each issuing manager hands a known account's work to a lazily started, bounded pool, with one job per user per cooldown, and the job is detached from the request's cancellation and transaction (D2, D3, D9). Magic-link requests gain a per-source guard (D5). Unknown identifiers get a dummy subject from their matched form: `Recover` charges and checks against it as for a known user, and login charges the lockout with a shadow row so both classes write two rows (D6–D8). An administrator's trigger and invitations stay in the foreground (D11). The timing harness measures one request at a time and a flood followed by a canary (D10).

**Tech Stack:** Go; PostgreSQL through `database/sql`, pgx and GORM; testcontainers-go; uber-go/mock (`-typed`); testify; goleak.

**Spec:** `openspec/changes/enumeration-timing-equalization/`: `design.md` (D1–D11, failure modes), `specs/*/spec.md`, `tasks.md`. Executors read the spec beside this plan.

## Global Constraints

- Test-first: the red step fails on its assertion, never on a compile error (`golang-tdd.md`). Stubs that compile and answer wrongly make the red step.
- Table tests use the `assert`-closure form, a `ctx` modifier where context matters, and `t.Context()` (`table-test`). Doubles come from mockgen `-typed`, placed by consumer (`use-mockgen`). PostgreSQL comes from the `test` module's helpers (`use-testcontainers`).
- Pool defaults: 2 workers, a queue of 256 jobs. Job bound: 30 s. Cooldown: 60 s. Coalescing capacity: 10,000 users. Magic-link request guard: 10 per source per hour.
- Dummy subject: `"scrty.unknown." + base64.RawURLEncoding.EncodeToString(sha256("scrty/unknown-subject/v1\x00" + matched))`, 57 characters.
- Matched forms by default: usernames exact, emails `strings.ToLower`.
- No record, event or notification carries a username, address, code, token, or a dummy subject named as a user. Refusals are logged through `pkg/logsample` (`New(window)`, `Allow(key, now)`).
- Every new option's godoc names the default it replaces. Wiring mistakes are `ErrConfig` at construction: zero or negative sizes, bounds or cooldowns; nil or typed-nil runners; a runner with sizing options or with synchronous issuance.
- Never cite the legacy reference. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` only.
- Agents never edit `openspec/`, and never run `checkout --`, `restore`, `reset --hard`, `stash` or `clean`.

## Review Focus

1. **A job reading request-scoped data by reference.** The caller can mutate `*identity.Details` or `next` after the call returns, so both must be copied at enqueue. Pinned in Tasks 5.1–5.3 ("details copied at enqueue", "`next` captured by value").
2. **`Shutdown` racing requests.** Every job `Run` accepted must run, and every refused one must be logged. Pinned in Task 4.4 (`TestPool_RunRacingShutdown`) and Task 5.1 (the after-shutdown row).
3. **NULLs and edge values in the JSON aggregate:** no validity window, an organization without a group, a tied position, a non-UTC session. Pinned in Task 2.2.
4. **A whitespace-only login identifier.** It takes the unknown path like any other. Form login refuses an empty one earlier, so the row uses `"   "`. Pinned in Task 7.1.
5. **An unknown recovery with a malformed saved code.** It still charges the code limiter, as a known user's does. Pinned in Task 6.1.
6. **A client that hangs up right after its login or recovery was charged.** The refund gives back everything the charge took, the shadow row included. Pinned in Tasks 6.2 and 7.1.

## Lanes, order and models

| Lane | Tasks | Runs after | Model | Why |
|---|---|---|---|---|
| A | 1.1–1.2 | — | Sonnet | Signatures and vectors given |
| B | 2.1–2.4 | — | Opus | One query three drivers must decode identically; a wrong decode passes most tests |
| C | 3.1 | — | Sonnet | One marker, the same check in three stores, tests given |
| D | 4.1–4.5 | — | Opus | Concurrency: lazy start, shutdown under races, `Goexit`, coalescing |
| E1 | 5.1 | A, C, D | Opus | First move of security-relevant work onto a goroutine; sets the pattern |
| E2, E3 | 5.2 with 5.7, 5.3 | E1 | Sonnet | E1's pattern applied |
| E4 | 5.4, 5.6 | E2, E3 | Sonnet | Wiring and test migration |
| E5 | 5.5 | E4 | Sonnet | A source guard like reset's, in `httpsec` after E4 |
| F | 6.1–6.2 | E1 | Opus | Security-critical refusal logic, in `recovery` after E1 |
| G | 7.1–7.2 | A | Opus | Lockout writes across `httpsec`, `authenticate` and `policy/lockout` |
| H | 8.1–8.2 | E5, F, G | Sonnet | Docs |
| I | 9.1–9.2 | E5, F, G | Sonnet | The harness against a given contract |

- **Before lane A:** the main session does 0.1 and 0.2. No lane starts until the baseline is recorded.
- **Parallelism:**
  - A, B, C and D run in parallel.
  - E2 and E3 run in parallel; F runs beside them.
  - G works in its own git worktree from the commit after A, because E4 and E5 also edit `httpsec`. The main session merges G after E5.
- **Reviews:** a fresh reviewer after each dispatch, Opus for Opus lanes and Sonnet otherwise. It enumerates failures first (`defensive-coding.md`).

**Scoped commands** (dependents from the `go list` recipe, 2026-12-03; run the recipe again at 0.1, since main has moved):

- **W, the wide set**, for any lane touching `identity`, `recovery`, `authenticate/*`, `httpsec` or `policy/lockout`:
  - `go test -race -count=1 ./...` at the root;
  - `(cd test && go test -race -count=1 ./...)`;
  - in each of `store/pgxstore`, `store/gormstore`, `httpsec/ginsec`, `httpsec/fibersec`, `httpsec/prblmsec` and `authenticate/passkey/webauthn`, `go test -race -count=1 ./...`.
- **S, the store set**, for B and C:
  - `go test -race -count=1 ./internal/pgschema/... ./internal/storekit/... ./internal/pglimiter/... ./session/... ./store/sqlstore/...`;
  - `(cd store/pgxstore && go test -race -count=1 ./...)`, then the same in `store/gormstore`;
  - `(cd test && go test -race -count=1 . ./sqlstore/... ./pgxstore/... ./gormstore/... ./storetest/... ./identity/... ./internal/adminfix/... ./crossbackend/...)`.
- **D:** `go test -race -count=1 ./background/...`.
- **A, E, F and G:** W.
- **H:** `go vet ./...` and `gofmt -l .`.
- **I:** `(cd test && go test -race -count=1 ./timing/...)`, without `SCRTY_TIMING`.

Every dispatch also runs `go vet` and `gofmt -l` over the packages it touched.

---

### Tasks 0.1 and 0.2: Main session only

- [ ] **Step 1: Check the gate (0.1).** `gh release view --json tagName,publishedAt` names a release published after 2026-12-08, and `ls openspec/changes/archive | grep admin-delegation` prints nothing. If `admin-delegation` has landed, stop: its scoped single-user load joins Task 2 first.
- [ ] **Step 2: Re-check the line references** in this plan and design.md at the starting commit. They were read at `69e09f4f`.
- [ ] **Step 3: Record the baseline (0.2).** In `test`: `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/`, on the unmodified harness, with nothing else running. Copy the table and the commit into design.md, under Measurements. Expected: every A/A pass valid. A voided run is rerun, not recorded.

### Task 1 (tasks 1.1–1.2): Dummy subject and matched forms

**Files:**
- Create: `identity/dummy.go`, `identity/matchform.go`
- Test: `identity/dummy_test.go`, `identity/matchform_test.go`

**Interfaces:**
- Produces:

  ```go
  const DummySubjectPrefix = "scrty.unknown."
  func DummySubject(matched string) UserID
  func IsDummySubject(id UserID) bool          // prefix and length 57
  type MatchForms interface {
      UsernameForm(username string) string
      EmailForm(email string) string
  }
  func UsernameForm(loader any, username string) string // MatchForms if non-nil, else username
  func EmailForm(loader any, email string) string       // MatchForms if non-nil, else strings.ToLower(email)
  ```

- [ ] **Step 1: Write the failing tests.** `TestDummySubject` is a table over `matched` with `assert func(t *testing.T, got UserID)`:
  - `"nobody"` twice gives equal values;
  - `"nobody"` ≠ `"Nobody"`;
  - `""` gives a valid dummy;
  - every value has `len(got) == 57` and the prefix `DummySubjectPrefix`;
  - a fixed vector equals the formula computed in the test.

  `TestIsDummySubject` asserts true for derived values, and false for a UUID, `""`, `DummySubjectPrefix` alone, and the prefix followed by 42 characters.

  `TestMatchedForms` asserts:
  - `UsernameForm(nil, "Ada") == "Ada"`;
  - `EmailForm(nil, "Ada@Example.COM") == "ada@example.com"`;
  - a loader stub implementing `MatchForms` has its forms used;
  - a typed-nil `*foldingLoader` falls back to the defaults.
- [ ] **Step 2: Run it red.** Stubs return `""` and their input unchanged. `go test -run 'TestDummySubject|TestIsDummySubject|TestMatchedForms' -count=1 ./identity/`. Expected: FAIL on the length and form assertions.
- [ ] **Step 3: Implement.** The godoc states the reserved form, the opaque-reference carve-out, and the non-ASCII limit of the default email fold.
- [ ] **Step 4: Verify.** Run W. Expected: PASS.
- [ ] **Step 5: Commit** `feat(identity): add the dummy subject and matched identifier forms`.

### Task 2 (tasks 2.1–2.4): One-statement user load

**Files:**
- Modify: `internal/pgschema/identity.go`, which gains `UserCompleteByUsername`, `UserCompleteByEmail` and `UserCompleteByID`.
- Modify: the load path of `store/sqlstore/identity.go:829`, and its counterparts in `store/pgxstore/identity.go` and `store/gormstore/identity.go`.
- Modify: `identity/ports.go`, the godoc of `UserLoader` (`:205`) and `EmailLoader` (`:328`).
- Test:
  - new: `test/sqlstore/identity_statements_test.go`, `test/pgxstore/identity_statements_test.go`, `test/gormstore/identity_statements_test.go`;
  - new cases: `test/identity/conformance.go`.

**Interfaces:**
- Produces three queries, each returning one row: the columns of today's `UserRecordBy…` queries (`email`, `email_verified_at` and `email_changed_at` included), then `grants json`, then the organization and group columns.
  - `grants` is an array of objects with the keys `id`, `role_name`, `position`, `is_primary`, `super_role`, `start_us`, `until_us`, `created_us` and `updated_us`.
  - The `*_us` values are epoch microseconds, or `null`.
  - The array is ordered `is_primary DESC, position, id`, and is `'[]'` when the user has no grants.
  - The organization and group columns are NULL when absent.
- `load` keeps its signature and its `storekit.LookupMiss` behaviour.

- [ ] **Step 1: Write the statement-count test (2.1).** `TestIdentityStore_LoadIsOneStatement` runs per store and counts statements through a counting `DBTX`, a pgx `QueryTracer` and a GORM callback. Rows cover loads by username, by email and by id, each for:
  - a user with an organization in a group and three grants;
  - a user with an organization without a group;
  - a missing user.

  Each row asserts `require.Equal(t, 1, counter.Statements())`.
- [ ] **Step 2: Run it red.** Expected: FAIL with 2, 3 or 4 on the found rows.
- [ ] **Step 3: Write the conformance cases (2.2)** in `test/identity/conformance.go`. Each asserts the loaded `identity.Details` equals the seeded one, with `Grants` in `is_primary DESC, position, id` order. The cases:
  - two grants at the same position;
  - an organization without a group;
  - an organization reference naming no row;
  - no grants;
  - NULL validity times;
  - an email changed an hour ago, and a NULL `email_changed_at`;
  - a session with `SET TIME ZONE 'Asia/Kathmandu'`, where times must equal the seeded ones to the microsecond;
  - fifty grants.
- [ ] **Step 4: Run them against today's queries.** Expected: PASS, pinning today's behaviour. Then run them against a first draft ordered without `id`. Expected: the tie case FAILs. That is the red step.
- [ ] **Step 5: Implement (2.3).**
  - Query: `LEFT JOIN LATERAL (SELECT coalesce(json_agg(json_build_object(…) ORDER BY is_primary DESC, position, id), '[]') AS grants …)`.
  - Times: `(extract(epoch from t) * 1000000)::bigint`.
  - Decode with `encoding/json` into an unexported struct, via `time.UnixMicro(v).UTC()`.
  - Keep `Password` as `[]byte{}` when NULL.
- [ ] **Step 6: Verify.** Run S. Expected: PASS on all three stores, the existing conformance suite included.
- [ ] **Step 7: Add the loader godoc (2.4).** It states the equal-cost expectation, and that a loader whose costs differ reveals which accounts exist in login, recovery, password reset and magic link, which the library cannot correct.
- [ ] **Step 8: Commit** `perf(store): load a user in one statement, found or not`.

### Task 3 (task 3.1): Jobs outside the request's transaction

**Files:**
- Modify:
  - `internal/storekit/storekit.go` (the marker);
  - the `resolveConn` functions at `store/sqlstore/tx.go:103`, `store/pgxstore/tx.go:96` and `store/gormstore/tx.go:120`.
- Test: `test/sqlstore/tx_marker_test.go`, `test/pgxstore/tx_marker_test.go`, `test/gormstore/tx_marker_test.go`

**Interfaces:**
- Produces:

  ```go
  func WithoutAmbientTx(ctx context.Context) context.Context
  func AmbientTxSuppressed(ctx context.Context) bool
  ```

- [ ] **Step 1: Write the failing test.** `TestWrite_IgnoresAmbientTxUnderMarker` is a table with rows `WithTx` and `TxResolver`. Each row:
  1. begins a transaction and attaches it;
  2. wraps the context in `WithoutAmbientTx`;
  3. calls the onetime store's `InsertWithin`;
  4. rolls the transaction back;
  5. asserts the token is still found.
- [ ] **Step 2: Run it red.** Expected: FAIL, because the row was rolled back.
- [ ] **Step 3: Implement.** `resolveConn` checks the marker first, before it consults the resolver, and returns the pool connection with `ambient == false`. A resolver that would answer `ErrNilTransaction` or `ErrNotATransaction` is therefore never asked.
- [ ] **Step 4: Verify.** Run S. Expected: PASS.
- [ ] **Step 5: Commit** `feat(store): let a context opt out of the ambient transaction`.

### Task 4 (tasks 4.1–4.5): Background pool and coalescer

**Files:**
- Create: `background/doc.go`, `background/runner.go`, `background/job.go`, `background/pool.go`, `background/options.go`, `background/coalescer.go`
- Test: `background/main_test.go` (goleak), `background/pool_test.go`, `background/pool_race_test.go`, `background/coalescer_test.go`

**Interfaces:**
- Consumes: `storekit.WithoutAmbientTx` (Task 3); `lifecycle.Await` (`internal/lifecycle`).
- Produces:

  ```go
  type Runner interface{ Run(job func(context.Context)) error }
  var ErrConfig, ErrQueueFull, ErrShutdown error

  // NewJob detaches ctx (context.WithoutCancel, then storekit.WithoutAmbientTx)
  // and bounds the returned job's context to timeout.
  func NewJob(ctx context.Context, timeout time.Duration, fn func(context.Context)) func(context.Context)

  type PoolOption func(*poolConfig)
  func WithWorkers(n int) PoolOption          // default 2
  func WithQueueSize(n int) PoolOption        // default 256
  func WithLogger(l *slog.Logger) PoolOption  // default slog.Default()
  func NewPool(opts ...PoolOption) (*Pool, error)
  func (p *Pool) Run(job func(context.Context)) error
  func (p *Pool) Pending() int
  func (p *Pool) Workers() int
  func (p *Pool) QueueSize() int
  func (p *Pool) Shutdown(ctx context.Context) error

  func NewCoalescer(cooldown time.Duration, capacity int, now func() time.Time) (*Coalescer, error)
  func (c *Coalescer) Admit(key string) bool // false: pending, cooling down, or full
  func (c *Coalescer) Done(key string)       // starts the key's cooldown
  ```

- [ ] **Step 1: Write the failing tests (4.1–4.4).**
  - **`TestNewPool`**, a table:
    - with no options, `Workers() == 2` and `QueueSize() == 256`;
    - `WithWorkers(0)`, `WithQueueSize(-1)` and `WithLogger(nil)` each give `errors.Is(err, ErrConfig)`;
    - goleak finds no goroutine after `NewPool`.
  - **`TestPool_Run`:**
    - a job sees the values its context carries;
    - with both workers held at a barrier and 256 jobs queued, the next `Run` returns `ErrQueueFull` within 50 ms and the logger records nothing;
    - `Pending()` counts queued and running jobs;
    - `Run(nil)` gives `ErrConfig`.
  - **`TestPool_PanicAndGoexit`:**
    - a panicking job gives one ERROR record whose `panic_type` attribute is `"string"` and whose message does not contain the panic text, and the next job runs;
    - after a `runtime.Goexit` job, the next job runs;
    - with a log handler that panics, the next job still runs.
  - **`TestPool_Shutdown`:**
    - it drains three queued jobs;
    - with a context ending after 10 ms while a job is blocked, it returns `context.DeadlineExceeded`;
    - a second call returns nil;
    - a nil context gives `ErrConfig`;
    - `Run` afterwards gives `ErrShutdown`;
    - shutting down before any `Run` returns nil.
  - **`TestPool_RunRacingShutdown`:** 64 goroutines call `Run` while `Shutdown` runs. Every `Run` that returned nil had its job run.
  - **`TestNewJob`:**
    - the job's context is not cancelled when the parent is;
    - it ends at the timeout;
    - `storekit.AmbientTxSuppressed` is true inside it.
- [ ] **Step 2: Write the failing coalescer test (4.5).** `TestCoalescer` uses an injected clock:
  - a second `Admit("u-1")` before `Done` is false;
  - an `Admit` 59 s after `Done` is false, and one 61 s after is true;
  - at capacity 2, a third key is refused;
  - 32 goroutines calling `Admit("u-1")` behind a barrier admit exactly one;
  - `NewCoalescer(0, …)` and `NewCoalescer(…, 0, …)` give `ErrConfig`.
- [ ] **Step 3: Run them red.** Run `go test -run 'TestNewPool|TestPool_|TestNewJob|TestCoalescer' -count=1 ./background/` against stubs. Expected: FAIL on the assertions.
- [ ] **Step 4: Implement.** Mirror `notify/queued.go`:
  - `Run` takes a read lock, and shutdown takes the write lock to close;
  - workers start under `sync.Once` on the first `Run`;
  - a worker loop replaces a worker whose goroutine ended;
  - the log handler is panic-guarded, as `guardedHandler` is;
  - shutdown waits with `lifecycle.Await`;
  - `Run` returns its errors unlogged.
- [ ] **Step 5: Verify.** Run D, then `go test -race -count=20 -run 'RacingShutdown|TestCoalescer' ./background/`. Expected: PASS.
- [ ] **Step 6: Commit** `feat(background): add a lazy bounded job pool and a per-key coalescer`.

### Task 5.1: Recovery `Start` on the runner (the pattern for 5.2 and 5.3)

**Files:**
- Modify: `recovery/start.go` (`resolveForStart` at `:135` stays; the rest moves into the job), `recovery/recoverer.go` (options, reporters, `Shutdown`)
- Test: `recovery/start_background_test.go`
- Migrate: `recovery/{start,recoverer,events,start_porterr,misc_porterr,detached_deadline,example}_test.go`

**Interfaces:**
- Consumes: `background.*` (Task 4) and `storekit.WithoutAmbientTx` (Task 3).
- Produces, on `recovery`:

  ```go
  func WithIssuanceWorkers(n int) Option
  func WithIssuanceQueue(n int) Option
  func WithIssuanceTimeout(d time.Duration) Option         // default 30s
  func WithIssuanceCooldown(d time.Duration) Option        // default 60s
  func WithIssuanceCooldownCapacity(n int) Option          // default 10,000
  func WithIssuanceRunner(r background.Runner) Option
  func WithSynchronousIssuance() Option
  func (r *Recoverer) IssuanceWorkers() int
  func (r *Recoverer) IssuanceQueue() int
  func (r *Recoverer) IssuanceTimeout() time.Duration
  func (r *Recoverer) IssuancePending() int
  func (r *Recoverer) Shutdown(ctx context.Context) error
  ```

  The same names on `*passwordreset.Resets` and `*magiclink.Links` (Tasks 5.2, 5.3).

- [ ] **Step 1: Write the failing test.** `TestStart_Background` is a table over a mockgen `Runner` and a barrier-held default pool. Rows:
  - with workers held, `Start` returns, `IssueWithin` has not been called, and after release the code is issued and sent;
  - unknown, inactive and empty-ID usernames: `Run` is never called;
  - `RecoveryStarted` is reported once for each start;
  - mutating the details after `Start` returns does not change the issued code's subject;
  - a `WithTx` context whose transaction rolls back after `Start` leaves the code issued;
  - 500 starts for `u-1` call `Run` once, and once more after the clock passes 60 s;
  - full queue, full coalescing table, a runner returning an error, a runner that panics, and a start after `Shutdown` each give one ERROR record with `flow=recovery-start`, `error_type` and `queue_size`, and none containing the username;
  - the defaults report 2, 256 and 30 s, and sized options report their values;
  - `WithSynchronousIssuance` issues before `Start` returns;
  - a consumer runner is used, the job's context ends at the timeout and survives the parent's cancellation, and `Shutdown` leaves the runner accepting;
  - `ErrConfig` for a nil runner, a typed-nil runner, a runner with `WithIssuanceWorkers`, a runner with synchronous issuance, and `WithIssuanceCooldown(0)`;
  - `Shutdown` drains;
  - goleak: a `NewRecoverer` that fails starts nothing.
- [ ] **Step 2: Run it red.** `go test -run TestStart_Background -count=1 ./recovery/`. Expected: FAIL on "IssueWithin not called before return".
- [ ] **Step 3: Implement.**
  1. Move the rest of `Start` into `issue(ctx context.Context, details identity.Details)`, which takes a value copy.
  2. Call `coalescer.Admit(string(details.ID))`.
  3. Call `runner.Run(background.NewJob(ctx, issuanceTimeout, job))`, where the job calls `Done` when it finishes.
  4. Under synchronous issuance, run the job inline.
  5. Build the pool only when there is no runner and synchronous issuance is off.
- [ ] **Step 4: Migrate the tests.** Each test that reads the outbox right after `Start` waits for `Shutdown` or `require.Eventually`, or opts into synchronous issuance. Add `t.Cleanup(func(){ _ = r.Shutdown(context.Background()) })` wherever a test builds a manager.
- [ ] **Step 5: Verify.** Run W. Expected: PASS. A `test/httpsecconformance` failure belongs to Task 5.4: record it, and don't fix it here.
- [ ] **Step 6: Commit** `feat(recovery): issue recovery codes in the background`.

### Tasks 5.2 and 5.7: Password reset `Request` on the runner, the trigger and invitations off it

**Files:**
- Modify: `authenticate/passwordreset/request.go` (`cloneDetails` at `:140` is kept), `passwordreset.go`, `options.go` (including the godoc of `WithRequestTimeout`)
- Test: `authenticate/passwordreset/request_background_test.go`, plus the package's migrated tests

**Interfaces:** Task 5.1's names, on `*Resets` and `passwordreset.Option`.

- [ ] **Step 1: Write the failing test.** `TestRequest_Background` has Task 5.1's rows, with `flow=password-reset`, plus:
  - when the consumer's check refuses, `Request` returns before the check runs, and the job issues nothing;
  - a lookup that stalls beyond `WithRequestTimeout` is cut off, while a stalled `IssueWithin` is cut off at `WithIssuanceTimeout`;
  - synchronous delivery alone sends within the job; with synchronous issuance as well, the message is sent before `Request` returns;
  - an email changed an hour ago: `Run` is never called, and the request returns as for any address.
- [ ] **Step 2: Run it red.** `go test -run TestRequest_Background -count=1 ./authenticate/passwordreset/`. Expected: FAIL.
- [ ] **Step 3: Implement.** `lookup` stays under `detach.Bounded(ctx, requestTimeout)`. The checks, `IssueWithin` and the send run over `cloneDetails` in a `NewJob(…, issuanceTimeout, …)`. Migrate the package's tests.
- [ ] **Step 3b: Pin the foreground paths (5.7).** Leave `trigger.go` and `invite.go` unchanged. `TestTriggerAndInvite_Foreground` in `authenticate/passwordreset/trigger_foreground_test.go`:
  - with workers held and the queue full, `Trigger` returns `TriggerReset` and `Invite` returns nil, the sender already holds each message, and a mockgen `Runner` expects no call;
  - a `Trigger` 10 s after `Request`'s job for `ada` is queued, and a `Request` 10 s after a `Trigger` calls `Run` once;
  - both succeed after `Resets.Shutdown`;
  - a refusing sender gives `ErrTriggerUnavailable`, and the issued token is refused at redemption.

  Watch each fail by routing the call through the runner temporarily, then edit that back.
- [ ] **Step 4: Verify.** Run W. Expected: PASS.
- [ ] **Step 5: Commit** `feat(passwordreset): issue reset tokens in the background`.

### Task 5.3: Magic-link `Request` on the runner

**Files:**
- Modify: `authenticate/magiclink/links.go`, `links_options.go`
- Test: `authenticate/magiclink/links_background_test.go`, plus the package's migrated tests

**Interfaces:** Task 5.1's names, on `*Links`.

- [ ] **Step 1: Write the failing test.** `TestLinksRequest_Background` has Task 5.1's rows, with `flow=magic-link`, plus:
  - the issued link carries `onetime.WithBinding(result.BindingNonce)`;
  - known and unknown results compare equal in shape (non-empty `BindingNonce`, the same fields set);
  - changing the caller's `next` after `Request` returns does not change the link.
- [ ] **Step 2: Run it red.** `go test -run TestLinksRequest_Background -count=1 ./authenticate/magiclink/`. Expected: FAIL.
- [ ] **Step 3: Implement.** The nonce and `resolve` stay in the foreground. The job runs `IssueWithin(…, onetime.WithBinding(nonce))`, then the render and the send. Migrate the package's tests.
- [ ] **Step 4: Verify.** Run W. Expected: PASS.
- [ ] **Step 5: Commit** `feat(magiclink): issue sign-in links in the background`.

### Task 5.4 and 5.6: The chain's `Shutdown` and the stop order

**Files:**
- Modify: `httpsec/chain.go` (`Shutdown`), `httpsec/recovery.go` (keep the `Recoverer` built at `:314`, and shut it down on failure at `:330-340`), `httpsec/signals_close.go`
- Test: `httpsec/chain_shutdown_test.go`, `test/shutdown_order_test.go`
- Migrate:
  - `httpsec/password_reset_test.go`, `httpsec/magiclink_test.go`, and the recovery tests in `httpsec`;
  - `test/password_reset_test.go`;
  - `test/httpsecconformance/{password_reset,recovery,hold,passkey}_scenarios.go`;
  - `authenticate/passkey/recovery_kind_test.go`.

**Interfaces:**
- Produces:

  ```go
  func (c *Chain) Shutdown(ctx context.Context) error
  ```

  It drains the `Recoverer` the chain built, then calls `CloseSessionSignals`. It is idempotent, and a nil context is `ErrConfig`.

- [ ] **Step 1: Write the failing tests.**
  - **`TestChain_Shutdown`:**
    - a queued start's code is sent before `Shutdown` returns;
    - after it, the session signals are closed;
    - a second call returns nil;
    - `Shutdown(nil)` gives `ErrConfig`;
    - with a consumer runner passed through `recovery.WithIssuanceRunner`, the runner still accepts jobs afterwards;
    - a chain with recovery off returns nil;
    - goleak: a chain whose construction fails after building the `Recoverer` leaks nothing.
  - **`TestShutdownOrder_SenderFirstLosesMail` (5.6):** shutting down the `notify.QueuedSender` before `Resets.Shutdown` gives one send-failure record for each drained job.
- [ ] **Step 2: Run them red.** Expected: FAIL.
- [ ] **Step 3: Implement.** Each `Shutdown`'s godoc states the order: server, then chain and managers, then sender. Migrate the scenarios: after each 202, drain through the manager's or the chain's `Shutdown`, or `require.Eventually` on the outbox, before asserting.
- [ ] **Step 4: Verify.** Run W. Expected: PASS.
- [ ] **Step 5: Commit** `feat(httpsec): shut down what the chain built`.

### Task 5.5: Magic-link request guard

**Files:**
- Modify: `httpsec/magiclink.go` (the request handler near `:377`), `httpsec/magiclink_options.go`
- Test: `httpsec/magiclink_request_guard_test.go`

**Interfaces:**
- Consumes: `(*config).resolveSourceGuard` (`httpsec/throttle.go:97`).
- Produces:

  ```go
  func WithMagicLinkRequestLimiter(limiter ratelimit.Limiter) MagicLinkOption
  ```

  The default is the chain's limiter factory at 10 per hour, flow `magiclink-request`.

- [ ] **Step 1: Write the failing test.** `TestMagicLinkRequest_SourceGuard` is a table:
  - the eleventh request from one source within an hour answers like the first (same status, the binding cookie set), and the user store's mock expects no call;
  - a limiter set through `WithMagicLinkRequestLimiter` that allows 100 lets the eleventh through to the store;
  - a request with no attributable source answers alike and makes no store call.
- [ ] **Step 2: Run it red.** Expected: FAIL, because the eleventh request calls the store.
- [ ] **Step 3: Implement.** Use `resolveSourceGuard`, as recovery start does. A throttled request answers through the same response path, with the same cookie.
- [ ] **Step 4: Verify.** Run W. Expected: PASS.
- [ ] **Step 5: Commit** `feat(httpsec): limit magic-link requests per source`.

### Task 6 (tasks 6.1–6.2): `Recover` takes the same path

**Files:**
- Modify: `recovery/recover.go`: `resolveForRecover` (`:482`), `verify` (`:269`), a `dummy bool` on `verified`, and the guard after `checkCodes` (`:576`). `checkUserLimit`, `rejectProof` and `settle` stay unchanged
- Test: `recovery/recover_samepath_test.go`

**Interfaces:**
- Consumes: `identity.DummySubject`, `identity.UsernameForm`, `identity.IsDummySubject` and `identity.DummySubjectPrefix` (Task 1).

- [ ] **Step 1: Write the failing test (6.1).** `TestRecover_UnknownTakesKnownPath` records an ordered call log over mockgen doubles of the user limiter, the code limiter, the code store and the onetime store. Rows:
  - an unknown username;
  - an inactive user;
  - an empty-ID user;
  - a malformed saved code for an unknown username.

  For each row, compared with known `u-1` given the same proofs:
  - the call log's method names are equal: for a wrong saved code, the user limiter's `Charge`, the code limiter's `Charge`, the code store's `Match`, and no `Refund`;
  - `errors.Is(err, ErrRefused)`, and the error is not `RefusedAfterValidCode`;
  - the refusal event carries no user;
  - nothing is spent.
- [ ] **Step 2: Run it red.** Expected: FAIL, because the unknown rows' call log is empty.
- [ ] **Step 3: Write the failing tests (6.2).** `TestRecover_DummyGuards`:
  - a dummy at its limit is refused at `checkUserLimit`;
  - an unknown username during a limiter outage is answered as a known one is;
  - with a code store stubbed to match the dummy, the result is still `ErrRefused`, with no password check, MFA or spend, and no `Refund`;
  - a code-store outage, and a context cancelled after the charge, each call `Refund` once, as for `u-1`;
  - 20 recoveries for `nobody` behind a barrier, against a limit of 5, call the code store at most 5 times (`-race`);
  - a loader implementing `MatchForms` that folds case: `Nobody` and `nobody` charge one user-limit key;
  - no captured log record or event contains `identity.DummySubjectPrefix`.

  Run them red.
- [ ] **Step 4: Implement D7.**
  - Compute `identity.DummySubject(identity.UsernameForm(r.users, username))` on every call.
  - For not found, inactive or an empty ID, return details with that ID and `v.dummy = true`.
  - After `checkCodes` succeeds for a dummy, `return nil, r.rejectProof(v, ErrRefused, false)`, which keeps the charge. A plain `refuse` would let `settle` refund it.
  - Guard each place an event or log attaches a user with `IsDummySubject`.
- [ ] **Step 5: Verify.** Run W. Expected: PASS.
- [ ] **Step 6: Commit** `fix(recovery): run an unknown username through a known user's checks`.

### Task 7 (tasks 7.1–7.2): Login: matched-form key and shadow row

**Files:**
- Modify:
  - `authenticate/password_email.go`: when nothing resolves, `ResolvedIdentifier.Key` (`:115`) carries the matched form;
  - `httpsec/login.go`: `passwordAttempt` (`:703`) gains `second() policy.AttemptKey`, which returns `at.typed` when it differs from `at.key`, else `policy.AccountKey(identity.DummySubject(at.in.Username))`. For an unknown identifier `in.Username` already holds the matched form;
  - `httpsec/login_charge.go`: `chargeAttempt` (`:81`) calls `charger.Charge(ctx, at.key, at.second())`;
  - `httpsec/login.go`: `recordAttemptFailure` (`:1335`) passes `at.second()` as the second key, in the pair write and in the two-write fallback, unreported;
  - the godoc of `lockout.Charger`, `Policy.Charge`, `policy.AttemptPairRecorder`, `chargeAttempt` and `recordAttemptFailure`, which say an unknown identifier passes one key as both;
  - `policy/lockout/lockout_observer.go`: it never reports an account key whose account `IsDummySubject`;
  - `policy/lockout/attempts.go`: the capacity godoc, which says unknown names fill the store at about 50,000, and that a full store denies every identifier it does not hold.
- Test: `httpsec/login_shadow_test.go`, `policy/lockout/lockout_observer_shadow_test.go`; update `httpsec/login_account_key_test.go` (`TestLogin_ResolvesBeforeLockout`, `:50`).

**Interfaces:**
- No new exported API. `ResolvedIdentifier.Key` now carries the matched form for an unknown identifier.

- [ ] **Step 1: Write the failing test (7.1).** `TestLogin_ShadowRow` is a table over form login and Basic, crossed with the lockout policy's view (which charges), a pair-recording store without a charge, and a two-write store:
  - a wrong password for unknown `nobody` makes the same lockout store calls, in order, as one for `ada`, and writes two keys, `nobody` and `policy.AccountKey(identity.DummySubject("nobody"))`;
  - pre-authentication for `nobody` reads only `nobody`'s count;
  - with login by email on, `Nobody@x.example` and `nobody@x.example` count under `nobody@x.example`;
  - on the view, both keys are written before the password hasher's double is called;
  - a context cancelled after the charge leaves neither key counted;
  - the identifier `"   "` takes the same path;
  - `ada`'s keys are unchanged.

  Update `TestLogin_ResolvesBeforeLockout` to these expectations. Add `TestAttemptStore_RefundRemovesShadow` to the `test` module's store suite, over `sqlstore`, `pgxstore` and `gormstore`: charge `nobody` with its shadow key, refund, and find no row under either. It pins the stores' present behaviour; see it fail by refunding only the first id temporarily. Run the others red. Expected: FAIL, because one row is written.
- [ ] **Step 2: Write the failing tests (7.2).** `TestLockoutObserver_NeverToldOfShadow`, on the charging, pair and two-write paths:
  - after five refusals for `nobody`, the observer is told `nobody` is locked with five failures, and is never told of a key that `IsDummySubject`.

  `TestLogin_UnknownSideEffects`:
  - an operator reset of `nobody` clears its lock;
  - the failed-login event carries no user;
  - no log contains `identity.DummySubjectPrefix`.

  Run them red.
- [ ] **Step 3: Implement.** `Input.Account` stays empty for unknown identifiers.
- [ ] **Step 4: Verify.** Run W in the worktree, and again on the integration branch after the main session merges it.
- [ ] **Step 5: Commit** `fix(httpsec): write as much for an unknown login identifier as for a user`.

### Task 8 (tasks 8.1–8.2): Documentation

**Files:**
- Modify: `recovery/start.go`, `recovery/recover.go` (the `Request` type's godoc), `authenticate/passwordreset/doc.go`, `authenticate/magiclink/doc.go`, `background/doc.go`, `CHANGELOG.md`

- [ ] **Step 1: Rewrite the timing paragraphs.** Keep each heading. Say what now holds (D1–D11), and list the accepted residue:
  - the enqueue and the coalescing lookup;
  - the grant decode;
  - consumer loaders and consumer hooks;
  - case folding beyond ASCII;
  - the crash window.
- [ ] **Step 2: Add the CHANGELOG entries** exactly as tasks.md 8.2 lists them.
- [ ] **Step 3: Verify.** Run H. Expected: no output from `gofmt -l`, and `go vet` clean.
- [ ] **Step 4: Commit** `docs: describe the equalised enumeration timing`.

### Task 9 (tasks 9.1–9.2): The timing harness

**Files:**
- Modify: `test/timing/enumeration_fixtures_test.go` (seeding, path checks, waits), `test/timing/enumeration_timing_test.go` (the flood pass), and `test/timing/classify.go` only if the flood statistics need a helper.
- Test: the ungated tests in `test/timing/measure_test.go`, plus new stub-flow tests for the flood pass.

- [ ] **Step 1: Update the path checks (9.1).** The ungated checks assert:
  - an unknown `Recover` charges the user and code limiters and refunds neither;
  - an unknown login's charge writes two rows, counted by the fixtures' `countingAttempts`.

  Run them against the old fixtures. Expected: FAIL.
- [ ] **Step 2: Implement the fixtures.** Seed users with two grants and an organization in a group. Issuing flows wait on the outbox and on each manager's `IssuancePending() == 0`.
- [ ] **Step 3: Write the flood pass (9.2).** `TestFloodCanary_Stub` drives stub flows ungated. The interleaved pass then runs, for each issuing flow and each candidate class:
  - 500 requests for the candidate;
  - one canary request for a separate known account, timed for its response and for its arrival in the outbox.

  Its statistics reuse the p10 difference and the bootstrap confidence interval of the A/B pass.
- [ ] **Step 4: Verify.** Run I. Expected: PASS.
- [ ] **Step 5: Commit** `test(timing): measure the equalised paths and a flood`.

### Tasks 9.3 and 10.1: Main session only

- **9.3:** run `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 90m -v ./timing/` in `test`. Record both passes in `design.md` under Measurements, beside the baseline of 0.2, with the commit measured. A flow still observable goes to the owner before 10.1.
- **10.1:** the whole-branch review (Opus, against every requirement in `specs/`), then `make check`, `make conformance` and `make spec-check`, read by the main session after the last code edit.
