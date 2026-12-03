# Enumeration Timing Equalization Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. In this project, dispatch follows `.claude/rules/subagent-delegation.md`: the main session writes no code, and ticks `tasks.md` itself.

**Goal:** Response time in recovery start, password reset request, magic-link request, `Recover` and password login no longer depends on whether the account exists, for the default stores.

**Architecture:** Three mechanisms:
- the default stores load a user in one statement, found or not (D1);
- the issuing flows hand their known-account work to a bounded background runner, one pool per manager by default (D2, D3);
- `Recover` and login run a known user's store steps against a deterministic dummy subject (D4–D6).

The `test/timing` harness is the acceptance check (D7).

**Tech Stack:** Go; PostgreSQL through `database/sql`, pgx and GORM; testcontainers; uber-go/mock.

**Spec:** `openspec/changes/enumeration-timing-equalization/` (`design.md` D1–D7, `specs/*/spec.md`, `tasks.md`).

## Global Constraints

- Test-first. The red step fails on its assertion, not on a compile error (`golang-tdd.md`).
- Table tests use the `assert`-closure form with `t.Context()` (`table-test`).
- Doubles come from mockgen (`use-mockgen`). PostgreSQL comes from the existing helpers (`use-testcontainers`).
- Runner defaults: 2 workers, 256 jobs, 30 s per job.
- Dummy subject: `"scrty.unknown." + base64.RawURLEncoding(SHA-256("scrty/unknown-subject/v1\x00" + identifier))`, 57 characters.
- No record, event or notification carries a username, an address, a code, a token, or a dummy subject named as a user.
- Every new option names the default it replaces in its godoc. Wiring mistakes are `ErrConfig` at construction.
- The legacy reference is never cited. Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` only.
- Agents never edit `openspec/` and never run `checkout --`, `restore`, `reset --hard`, `stash` or `clean`.

## Review Focus

1. **A job that captured request-scoped data by reference** (a `*identity.Details` the caller later mutates, the request's `next` string) must use the values as they were at enqueue. Pinned in Task 4.1–4.3 Step 1: "details copied at enqueue".
2. **`Shutdown` racing a request** must either refuse the job, logging it, or run it; it is never silently lost. Pinned in Task 3.4 (pool) and in Task 4.1 Step 1 ("request racing Shutdown").
3. **A grant or organization with NULL columns in the JSON aggregate** (no validity window, a group-less organization) must decode to the zero values today's loads return. Pinned in Task 2.2.
4. **A login identifier that is empty or only whitespace** must still derive a dummy and take the same path. Pinned in Task 6.1 (row "empty identifier").
5. **A recovery for an unknown username with a malformed saved code** must still charge the code limiter before refusing, as a known user's does. Pinned in Task 5.1 (row "malformed saved code").

## Lanes, order and models

| Lane | Tasks | Depends on | Model | Why |
|---|---|---|---|---|
| A | 1.1 | — | Sonnet | Signature and vectors given |
| B | 2.1–2.3 | — | Opus | One query shape that three drivers must decode identically; a wrong decode passes most tests |
| C | 3.1–3.4 | — | Opus | Concurrency: shutdown under races, Goexit |
| D1 | 4.1 | A, C | Opus | Moves security-relevant work across a goroutine boundary; first of three |
| D2, D3 | 4.2, 4.3 | D1 (pattern) | Sonnet | Same pattern as 4.1 |
| D4 | 4.4 | D1 | Sonnet | Wiring and test migration |
| E | 5.1–5.2 | A | Opus | Security-critical refusal logic, written for the first time |
| F | 6.1–6.3 | A | Opus | Lockout keying across packages (`httpsec`, `policy/lockout`) |
| G | 7.1–7.2 | D, E, F | Sonnet | Docs |
| H | 8.1 | D, E, F | Sonnet | Harness checks against a given contract |

- A, B and C run in parallel.
- E and F run in parallel after A.
- D2 and D3 run in parallel after D1.
- Every dispatch gets a fresh reviewer: Opus for Opus lanes, Sonnet otherwise.

**Scoped commands** (the transitive dependents come from the `go list` recipe in `test-scope.md`):

- **A** (`identity` is imported by most of the root module):
  - `go test -race -count=1 ./...` at the root;
  - `(cd test && go test -race -count=1 ./identity/... ./httpsecconformance/...)`;
  - each nested `httpsec/*sec` and `store/*store` module.
- **B:**
  - `go test -race -count=1 ./internal/pgschema/... ./store/sqlstore/...`;
  - `(cd store/pgxstore && go test -race -count=1 ./...)`;
  - `(cd store/gormstore && go test -race -count=1 ./...)`;
  - `(cd test && go test -race -count=1 ./identity/... ./crossbackend/... .)`.
- **C:** `go test -race -count=1 ./background/...`.
- **D:**
  - `go test -race -count=1 ./recovery/... ./authenticate/passwordreset/... ./authenticate/magiclink/... ./authenticate/passkey/... ./httpsec/... ./store/sqlstore/...`;
  - the `httpsec/*sec` modules;
  - `(cd test && go test -race -count=1 ./httpsecconformance/... .)`.
- **E:** `go test -race -count=1 ./recovery/... ./authenticate/passkey/... ./httpsec/... ./store/sqlstore/...`, plus `(cd test && go test -race -count=1 ./httpsecconformance/...)`.
- **F:** `go test -race -count=1 ./policy/... ./httpsec/... ./recovery/... ./store/sqlstore/...`, the `httpsec/*sec` modules, plus `(cd test && go test -race -count=1 ./httpsecconformance/... .)`.
- **H:** `(cd test && go test -race -count=1 ./timing/...)`. Its ungated tests run without `SCRTY_TIMING`.

---

### Task 1.1: Dummy subject

**Files:**
- Create: `identity/dummy.go`
- Test: `identity/dummy_test.go`

**Interfaces:**
- Produces:
  - `func DummySubject(identifier string) UserID`
  - `func IsDummySubject(id UserID) bool`
  - `const DummySubjectPrefix = "scrty.unknown."`

- [ ] **Step 1: Write the failing test.** `TestDummySubject`, a table with the following rows:
  - same input twice is equal;
  - `nobody` ≠ `Nobody`;
  - `""` is valid with length 57;
  - a fixed vector: compute the expected value in the test from `sha256.Sum256([]byte("scrty/unknown-subject/v1\x00nobody"))` and `base64.RawURLEncoding`, so the vector is the spec's formula;
  - `IsDummySubject`: true for derived values; false for `"0b9f…"` (a UUID), `""`, `DummySubjectPrefix` alone, and the prefix followed by 42 characters.
- [ ] **Step 2: Run** `go test -run TestDummySubject -count=1 ./identity/`. Expected: FAIL. The red step uses a stub returning `""`, so the failure is an assertion, not a compile error.
- [ ] **Step 3: Implement** in `identity/dummy.go`. The godoc states the reserved form and that consumer references in it are unsupported.
- [ ] **Step 4: Run** lane A's scoped commands. Expected: PASS.
- [ ] **Step 5: Commit** `feat(identity): derive a deterministic dummy subject for unknown identifiers`.

### Task 2.1–2.3: One-statement user load

**Files:**
- Modify: `internal/pgschema/identity.go` (new queries `UserCompleteByUsername`, `UserCompleteByEmail` and `UserCompleteByID`)
- Modify: the `load` paths of `store/sqlstore/identity.go:810`, `store/pgxstore/identity.go` and `store/gormstore/identity.go`
- Test: `store/sqlstore/identity_roundtrip_test.go` and its pgx and gorm counterparts; `test/identity/conformance.go` (new cases)
- Modify: `identity/ports.go` (godoc only, 2.3)

**Interfaces:**
- Produces: the three query constants. Each returns one row with today's user columns, then `grants json` (an array of objects with keys `id`, `role_name`, `position`, `is_primary`, `super_role`, `start_date`, `valid_until`, `created_at` and `updated_at`, in `GrantsByUser` order, `'[]'` when none), then the organization and group columns, NULL when absent.
- `load` keeps its signature. Callers are unchanged.

- [ ] **Step 1 (2.1): Write the failing tests.** `TestIdentityStore_LoadIsOneStatement`, per store. A counting wrapper (`sqlstore`: a `DBTX` that counts `QueryContext`, `QueryRowContext` and `ExecContext`; `pgxstore`: a `pgx.QueryTracer`; `gormstore`: a `gorm` callback on query and row) has these rows:
  - by username, email and id, for `ada` with an org in a group and three grants (the second one primary);
  - the same three loads for missing values.

  Each row asserts `count == 1`, and the found rows assert the full record.
- [ ] **Step 2: Run** each with `-run TestIdentityStore_LoadIsOneStatement`. Expected: FAIL with count 2 or 4 on the found rows.
- [ ] **Step 3: Write conformance cases** in `test/identity/conformance.go`:
  - grant order (primary first, then position);
  - an org without a group;
  - an org reference naming no row (no org, no error);
  - a user with no grants (`Roles` nil, as today);
  - a grant with NULL `start_date` and `valid_until`;
  - validity times equal to the microsecond after a round trip.

  Run them against the current code. Expected: PASS. They pin today's behaviour before the query changes.
- [ ] **Step 4: Implement** the queries with `LEFT JOIN LATERAL (SELECT json_agg(... ORDER BY is_primary DESC, position) ...)`, and the decoding in each store. Decode timestamps from the JSON with `time.Time`'s RFC 3339 parsing. Keep `Password` set to `[]byte{}` when NULL. Keep `storekit.LookupMiss` handling.
- [ ] **Step 5: Run** lane B's scoped commands. Expected: PASS, including the unchanged conformance suite.
- [ ] **Step 6 (2.3):** Add the equal-cost paragraph to the `UserLoader` and `EmailLoader` godoc, wording taken from `specs/identity-model` "A loader costs the same…".
- [ ] **Step 7: Commit** `perf(store): load a user in one statement, found or not`.

### Task 3.1–3.4: Background runner

**Files:**
- Create: `background/doc.go`, `background/runner.go` (port and errors), `background/pool.go`, `background/options.go`
- Test: `background/pool_test.go`, `background/pool_race_test.go`

**Interfaces:**
- Produces:

  ```go
  type Runner interface{ Run(ctx context.Context, job func(context.Context)) error }
  var ErrConfig, ErrQueueFull, ErrShutdown error
  func NewPool(opts ...PoolOption) (*Pool, error)
  func WithWorkers(n int) PoolOption       // default 2
  func WithQueueSize(n int) PoolOption     // default 256
  func WithJobTimeout(d time.Duration) PoolOption // default 30s
  func WithLogger(l *slog.Logger) PoolOption      // default: ctx's chain logger, else slog.Default()
  func (p *Pool) Run(ctx context.Context, job func(context.Context)) error
  func (p *Pool) Shutdown(ctx context.Context) error
  func (p *Pool) Workers() int
  func (p *Pool) QueueSize() int
  func (p *Pool) JobTimeout() time.Duration
  ```

- [ ] **Step 1 (3.1): Test.** `TestNewPool` table: the defaults; each option; `0` and `-1` for each of the three numbers is `ErrConfig`; a nil logger is `ErrConfig`.
- [ ] **Step 2 (3.2): Test.** `TestPool_Run`:
  - values travel and cancellation does not: the caller cancels before release, and the job sees the value and `ctx.Err() == nil` at start;
  - the timeout: the job observes `ctx.Done()` within `timeout + 1s`;
  - full: barrier-hold both workers, fill 256, then the next `Run` returns `ErrQueueFull` within 50 ms;
  - a nil job or nil ctx is `ErrConfig`.
- [ ] **Step 3 (3.3): Test.** `TestPool_PanickingJob`: the record's attrs carry `panic_type` and not the panic's text; the next job runs. `TestPool_GoexitJob`: the next job still runs.
- [ ] **Step 4 (3.4): Test.** `TestPool_Shutdown` (drain, a short ctx returns `ctx.Err()`, idempotent, nil ctx is `ErrConfig`, `Run` after is `ErrShutdown`). `TestPool_RunRacingShutdown` in `pool_race_test.go`: 8 goroutines call `Run` until refused while `Shutdown` runs, and every job whose `Run` returned nil was executed.
- [ ] **Step 5: Run** each red, then implement, mirroring `notify/queued.go`'s structure: the read lock in `Run`, the write lock to close, a worker loop that replaces a worker that ended its goroutine, and `lifecycle.Await` in `Shutdown`. `Run` returns `ErrQueueFull` and `ErrShutdown` **unlogged**; the manager that called it logs the refusal once, with its flow name and queue size (Task 4.1), because only it knows the flow. The pool itself logs only panics and ended goroutines.
- [ ] **Step 6: Run** lane C's scoped commands, `-race`, plus `go test -race -count=20 -run RacingShutdown ./background/`. Expected: PASS.
- [ ] **Step 7: Commit** `feat(background): add a bounded job runner with drain on shutdown`.

### Task 4.1: Recovery `Start` on the runner (sets the pattern for 4.2–4.4)

**Files:**
- Modify: `recovery/start.go`, `recovery/recoverer.go` (config, options, reporters, `Shutdown`)
- Test: `recovery/start_background_test.go`, plus migrations in `recovery/start_test.go`, `recovery/recoverer_test.go` and `recovery/example_test.go`

**Interfaces:**
- Consumes: `background.Runner`, `background.NewPool`, and the options from Task 3.
- Produces:
  - `func WithIssuanceWorkers(n int) Option`, `WithIssuanceQueue(n int)`, `WithIssuanceTimeout(d time.Duration)`, `WithIssuanceRunner(r background.Runner)` and `WithSynchronousIssuance()`;
  - `func (r *Recoverer) IssuanceWorkers() int`, plus `IssuanceQueue()` and `IssuanceTimeout()`;
  - `func (r *Recoverer) Shutdown(ctx context.Context) error`.

- [ ] **Step 1: Write the failing tests.** `TestStart_Background` table, with a mock `Runner` (mockgen, `-typed`) and a pool held by a barrier:
  - **returns before issuing:** with the pool's workers held, the `onetime` store mock has seen no `InsertWithin` when `Start` returns; after release, the `Eventually` issue and send happen;
  - **unknown, inactive and empty-ID usernames:** the mock runner's `Run` is never called;
  - **the event:** `RecoveryStarted` is reported for both classes;
  - **details copied at enqueue:** the loader returns a `*Details` it mutates after `Start` returns, and the job sends to the address resolved from the original;
  - **runner refuses:** one ERROR, `reason` `runner`, `flow` `recovery-start`, `error_type` set, and `queue_size` when the pool is the manager's own; no username;
  - **full queue:** with the manager's own pool held and full, `Start` returns at once and that same ERROR names `ErrQueueFull`'s type;
  - **synchronous:** issued before return;
  - **consumer runner:** used, and `Shutdown` does not call the consumer's shutdown;
  - **ErrConfig rows:** a nil runner, a typed-nil `*background.Pool`, a runner with `WithIssuanceQueue`, and a runner with `WithSynchronousIssuance`;
  - **request racing Shutdown:** the job either runs or produces the ERROR refusal record.
- [ ] **Step 2: Run** `go test -run TestStart_Background -count=1 ./recovery/`. Expected: FAIL on "returns before issuing" (issued synchronously).
- [ ] **Step 3: Implement.**
  - Split `start` into `resolveForStart` (foreground) and `issue(ctx, details identity.Details)`, the job, which takes a copy.
  - Hand the job to `r.runner.Run`; under synchronous issuance, call it inline.
  - The pool is built in `NewRecoverer` when no runner is given and synchronous issuance is off.
- [ ] **Step 4: Migrate** existing tests that read the token store or the sender right after `Start`. Use `WithSynchronousIssuance()` where the test's subject is the issuance logic. Otherwise drain with `Shutdown(t.Context())` or wait with `assert.Eventually`.
- [ ] **Step 5: Run** lane D's scoped commands. Expected: PASS. A `test/httpsecconformance` failure belongs to Task 4.4; note it, don't fix it here.
- [ ] **Step 6: Commit** `feat(recovery): issue recovery codes in the background`.

### Task 4.2: Password reset `Request` on the runner

**Files:**
- Modify: `authenticate/passwordreset/request.go`, `passwordreset.go` and `options.go`
- Test: `authenticate/passwordreset/request_background_test.go`, plus migrations in `request_test.go`, the `helpers_test.go` users, and `example_test.go`

**Interfaces:** The same option, reporter and `Shutdown` names as Task 4.1, on `*Resets` and the `passwordreset.Option` type.

- [ ] **Step 1: Test** `TestRequest_Background`: the rows of 4.1's Step 1, plus "a consumer check runs in the job": a check that records its call has not been called when `Request` returns with the workers held. The lookup stays under `detach.Bounded(ctx, r.requestTimeout)`; the job gets its own bound from the runner.
- [ ] **Step 2: Run red**, then implement as in 4.1 (`lookup` foreground; `runChecks`, `IssueWithin` and `send` in the job, over `cloneDetails`). Migrate tests.
- [ ] **Step 3: Run** lane D's scoped commands. Expected: PASS.
- [ ] **Step 4: Commit** `feat(passwordreset): issue reset tokens in the background`.

### Task 4.3: Magic-link `Request` on the runner

**Files:**
- Modify: `authenticate/magiclink/links.go` and `links_options.go`
- Test: `authenticate/magiclink/links_background_test.go`, plus migrations in `links_test.go` and `example_test.go`

**Interfaces:** The same names as Task 4.1, on `*Links`.

- [ ] **Step 1: Test** `TestLinksRequest_Background`: the rows of 4.1's Step 1, plus:
  - "the link is bound to the result's nonce": the issued token's binding equals `result.BindingNonce`;
  - "the same shape": a known and an unknown address both return a non-empty nonce with binding on, and an empty one with binding off;
  - "details copied at enqueue" also covers `next`, captured by value.
- [ ] **Step 2: Run red**, then implement: the nonce and `resolve` in the foreground; `IssueWithin` (with `onetime.WithBinding(nonce)`), the render and the send in the job. Migrate tests.
- [ ] **Step 3: Run** lane D's scoped commands. Expected: PASS.
- [ ] **Step 4: Commit** `feat(magiclink): issue sign-in links in the background`.

### Task 4.4: The chain's `Shutdown`, and conformance migration

**Files:**
- Modify: `httpsec/chain.go` (`Shutdown`), `httpsec/recovery.go` (keep the built `Recoverer`)
- Test: `httpsec/chain_shutdown_test.go`; migrations in `httpsec/password_reset_test.go`, `httpsec/magiclink_test.go`, the recovery tests, and `test/httpsecconformance/{password_reset,recovery,magiclink}_scenarios.go`

**Interfaces:**
- Produces: `func (c *Chain) Shutdown(ctx context.Context) error`. It shuts down the `Recoverer` the chain built, if any. It is idempotent, and a nil ctx is `ErrConfig`.

- [ ] **Step 1: Test** `TestChain_Shutdown`:
  - it drains a queued recovery start;
  - a nil ctx gives `ErrConfig`;
  - a second call returns nil;
  - with `recovery.WithIssuanceRunner(r)` passed through `EnableRecovery`, `r` is not shut down (a mock `Runner` with no shutdown);
  - a chain without recovery returns nil.
- [ ] **Step 2: Run red**, implement, then migrate the scenarios: after the 202, call the drain hook the suite exposes (`Shutdown` of the manager or chain, or `require.Eventually` on the outbox) before asserting `outbox.Messages()`.
- [ ] **Step 3: Run** lane D's scoped commands. Expected: PASS.
- [ ] **Step 4: Commit** `feat(httpsec): shut down the recovery runner the chain built`.

### Task 5.1–5.2: `Recover`'s same path

**Files:**
- Modify: `recovery/recover.go` (`resolveForRecover`, `verify`, the `verified` struct's new `dummy bool`)
- Test: `recovery/recover_samepath_test.go`

**Interfaces:**
- Consumes: `identity.DummySubject` and `identity.IsDummySubject` (Task 1.1).
- Produces: no new exported API.

- [ ] **Step 1 (5.1): Write the failing test.** `TestRecover_UnknownTakesKnownPath`. It uses recording doubles for the user limiter, the code limiter, the code store and the `onetime` store (mockgen `-typed`, with an `InOrder` call log). Rows:
  - an unknown username;
  - a deactivated user;
  - a user with an empty ID;
  - "malformed saved code" for an unknown username.

  Each row is compared with the known user `u-1` given the same proofs (a wrong saved code plus a wrong issued code, or the malformed code). The assert closure compares:
  - the ordered call log (method names, keys with the subject normalised);
  - `errors.Is(err, recovery.ErrRefused)`, and that `RefusedAfterValidCode(err)` is false for both;
  - the reported events, with no user in either;
  - that no `Spend` or `Consume` was called.
- [ ] **Step 2: Run** `-run TestRecover_UnknownTakesKnownPath`. Expected: FAIL. The unknown rows have an empty call log.
- [ ] **Step 3 (5.2): Write the failing tests.**
  - `TestRecover_DummyAtUserLimit`: five refusals for `nobody`, then the sixth is refused with only `Exceeded` called after the lookup.
  - `TestRecover_DummyLimiterOutage`: the `Exceeded` error gives the same error and events as the same outage for `u-1`.
  - `TestRecover_DummyNeverPasses`: a code store `Match` returns true for the dummy; the result is `ErrRefused`, with no password check, MFA lookup or `Spend` called.
  - `TestRecover_DummyNeverLogged`: across all rows, no record's attrs or message contains `identity.DummySubjectPrefix`.
- [ ] **Step 4: Implement D5.** For not found, inactive or an empty ID, return details with `ID: identity.DummySubject(username)` and `v.dummy = true`. Compute the dummy before the lookup on every call (D4). After `checkCodes` succeeds with `v.dummy`, `return nil, r.refuse(ctx, v.user, ErrRefused, false)`. An outage stays the unavailable error.
- [ ] **Step 5: Run** lane E's scoped commands. Expected: PASS. The existing "Unknown and wrong look alike" tests still pass.
- [ ] **Step 6: Commit** `fix(recovery): run an unknown username through a known user's checks`.

### Task 6.1–6.3: Login's dummy account

**Files:**
- Modify: `httpsec/login.go` (`resolveIdentifier`, `:697`), `policy/policy.go` (the `Input.Account` godoc), `policy/lockout/lockout_observer.go` (report the identifier for a dummy account), and wherever the failed-login event attaches a user
- Test: `httpsec/login_dummy_test.go`, `policy/lockout/lockout_observer_dummy_test.go`; scenario updates in `test/httpsecconformance`

**Interfaces:**
- Consumes: `identity.DummySubject` and `identity.IsDummySubject`.
- Produces: no new exported API. `Input.Account` may now hold a dummy subject.

- [ ] **Step 1 (6.1): Write the failing test.** `TestLogin_UnknownIdentifierKeyedOnDummy` table, over a resolving `UsernamePasswordAuthenticator` and a recording `policy.AttemptStore` that implements `AttemptPairRecorder`. Rows:
  - known `ada` with a wrong password;
  - unknown `nobody`;
  - an empty ID record;
  - an empty identifier;
  - an authenticator without a resolver.

  Assert:
  - the ordered store calls are equal for the known, unknown, empty-ID and empty-identifier rows;
  - `RecordFailures` gets two distinct keys for those rows, the unknown one being `policy.AccountKey(identity.DummySubject("nobody"))`;
  - five failures lock `nobody`;
  - the no-resolver row keys on `policy.IdentifierKey("nobody")`.
- [ ] **Step 2: Run red.** Expected: the unknown row records one key.
- [ ] **Step 3 (6.2): Write the failing tests.**
  - `TestLockoutObserver_DummyReportsIdentifier`: the observer's key for `nobody`'s fifth failure is `IdentifierKey("nobody")`.
  - `TestLogin_FailedEventCarriesNoDummy`: the `authn_login_fail` event's `User` is empty for `nobody`.
  - A log scan: no record contains `DummySubjectPrefix`.
- [ ] **Step 4: Implement D6.**
  - In `resolveIdentifier`, when `resolved.Details == nil || resolved.Details.ID == ""`, set the account to `identity.DummySubject(identifier)`. Only where a resolver exists; the dummy is computed for every call.
  - The observer maps an `AccountKey` whose account `IsDummySubject` to `IdentifierKey(in.Username)`.
  - Event and log sites skip a dummy user.
- [ ] **Step 5 (6.3): Update** the "Unknown identifier" and "Account without a user identifier" conformance scenarios to expect the dummy key. Run them first against the old expectation to see red, then the new one.
- [ ] **Step 6: Run** lane F's scoped commands. Expected: PASS.
- [ ] **Step 7: Commit** `fix(httpsec): count an unresolved login identifier under a dummy account`.

### Task 7.1–7.2: Documentation

**Files:**
- Modify: `recovery/start.go` and `recovery/recover.go` (godoc), `authenticate/passwordreset/doc.go`, `authenticate/magiclink/doc.go` and `links.go` (the `Request` godoc), `background/doc.go`, `CHANGELOG.md`

- [ ] **Step 1:** Rewrite each timing paragraph to D2–D6. State the remaining accepted residue: the enqueue, the decode of a found record, consumer loaders, and case-folded email variants under lockout. State the crash-loss window. Keep each section's existing heading.
- [ ] **Step 2:** CHANGELOG entries, exactly as tasks.md 7.2 lists them.
- [ ] **Step 3: Run** `go vet ./...` and `gofmt -l .`. The reviewer checks the wording against `design.md`.
- [ ] **Step 4: Commit** `docs: describe the equalised enumeration timing`.

### Task 8.1: Harness path checks

**Files:**
- Modify: `test/timing/enumeration_fixtures_test.go` (the `want` call counts for `Recover` and login; the issuing flows' wait), `test/timing/classify.go` if the path classifier lives there
- Test: the ungated tests in `test/timing/measure_test.go`

- [ ] **Step 1: Write the failing tests.** Update the ungated path-check rows:
  - an unknown `Recover` expects user `{exceeded 1, records 1}` and code `{charges 1}`;
  - an unknown login expects two keys;
  - "a known subject that recorded two keys passes" stays;
  - "an unknown subject that recorded two keys fails" is inverted to pass.

  Run them against the old fixtures. Expected: FAIL.
- [ ] **Step 2: Implement.** Update the fixtures. Issuing flows wait for the outbox message and then for the manager's queue to be empty (`Shutdown` is not used mid-run). Use a per-flow `WithIssuanceRunner` pool the harness owns, so it can observe the drain.
- [ ] **Step 3: Run** `(cd test && go test -race -count=1 ./timing/...)` without `SCRTY_TIMING`. Expected: PASS, with the measurement skipped.
- [ ] **Step 4: Commit** `test(timing): check the equalised paths`.

### Task 8.2 and 9.1: Main session only

- **8.2:** run the measurement as tasks.md states, and record the table in `design.md` under Measurements. A flow still observable goes to the owner.
- **9.1:** the whole-branch review (Opus, against every requirement in `specs/`), then `make check`, `make conformance` and `make spec-check`, read by the main session.
