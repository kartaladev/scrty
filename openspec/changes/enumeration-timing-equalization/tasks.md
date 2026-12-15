# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step; a stub that compiles and answers wrongly is the red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`; test doubles follow `use-mockgen`; PostgreSQL comes from the `test` module's helpers (`use-testcontainers`). Goroutine leaks are checked with goleak where a task names it.

**Scoped verification** (`test-scope.md`). Each group names its changed packages. `plans.md` lists, per lane, the transitive dependents across every workspace module, found with the `go list` recipe. Every group ends with `go vet` and `gofmt -l` over what it touched. The full suite runs once, in group 10.

## 0. Before any code

- [ ] 0.1 Confirm the gate and the base: the release carrying `admin-endpoints` is published, and `admin-delegation` has not landed (if it has, stop and equalize its scoped single-user load in group 2 first). Re-check design.md's line references against the starting commit.
- [ ] 0.2 The main session runs `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/` in `test` at the starting commit, with the harness unmodified, and records the table in `design.md` under Measurements as the baseline (D10). The figures of 2026-12-03 predate the charge-first lockout and recovery limit.

## 1. Identity: dummy subject and matched forms (D6)

- [ ] 1.1 Add `TestDummySubject` in `identity`, a table:
  - deterministic;
  - `nobody` ≠ `Nobody`;
  - `""` is valid;
  - length 57 with the `scrty.unknown.` prefix;
  - a fixed vector computed from the formula;
  - `IsDummySubject` is true for derived values, false for a UUID, `""`, the prefix alone, and a wrong length.

  Implement `DummySubject` and `IsDummySubject`. The godoc states the reserved form.
- [ ] 1.2 Add `TestMatchedForms`, a table:
  - default username form is exact (`Ada` stays `Ada`);
  - default email form is lowercased (`Ada@Example.COM` becomes `ada@example.com`);
  - a loader implementing `identity.MatchForms` has its forms used;
  - a typed-nil `MatchForms` falls back to the defaults.

  Implement `identity.MatchForms` and `identity.UsernameForm(loader any, s string)` / `EmailForm(loader any, s string)`. The godoc states the non-ASCII limit.

## 2. One-statement user load (D1)

- [ ] 2.1 Add a statement-counting test per default store, in `test/sqlstore`, `test/pgxstore` and `test/gormstore`, where PostgreSQL is available. It counts through a counting `DBTX`, a pgx tracer and a GORM callback. Loads by username, email and id, each for:
  - a found user with an organization in a group and three grants;
  - a found user with an organization without a group;
  - a missing user.

  Every load must be one statement. Red: found users count 2 to 4.
- [ ] 2.2 Before changing the query, add load cases to the identity conformance suite (`test/identity/conformance.go`), run through `test/{sqlstore,pgxstore,gormstore}`:
  - grant order with a tie at one position (ordered by id);
  - an organization without a group;
  - an organization reference naming no row;
  - no grants;
  - NULL validity times;
  - a changed email's `email_changed_at`, and a NULL one;
  - a non-UTC session time zone, with times equal to the microsecond;
  - fifty grants.

  For each case, make a red step against the new query's first draft. At minimum, the tie case must fail against `ORDER BY is_primary DESC, position`.
- [ ] 2.3 Add the one-statement queries to `internal/pgschema`, with grants as `json_agg` in `is_primary DESC, position, id` order and times as epoch microseconds. Switch the three stores' loads to them. Verify 2.1, 2.2 and the unchanged conformance suite on all three stores.
- [ ] 2.4 Add the equal-cost paragraph to the `UserLoader` and `EmailLoader` godoc (`identity-model`). Docs only; the reviewer checks it against the spec.

## 3. Jobs outside the request's transaction (D9)

- [ ] 3.1 Add `storekit.WithoutAmbientTx(ctx)`. For each default store, add a test in the `test` module showing that a write under that marker ignores both `WithTx` and a `TxResolver`. Red: the write joins the transaction and is rolled back with it.

## 4. Background runner (D2, D3)

- [ ] 4.1 `TestNewPool`, a table: the defaults; each option; zero or negative values give `ErrConfig`; a nil logger gives `ErrConfig`; no goroutine is started before the first `Run` (goleak).
- [ ] 4.2 `TestPool_Run`:
  - a job runs on the context it carries;
  - full queue: workers held by a barrier and 256 jobs queued, so the next `Run` returns `ErrQueueFull` within 50 ms, unlogged;
  - `Pending()` counts queued and running jobs;
  - a nil job gives `ErrConfig`.
- [ ] 4.3 `TestPool_PanicAndGoexit`:
  - a panicking job gives one ERROR record with `panic_type`, not the panic's text, and the next job runs;
  - a `Goexit` job: the next job runs;
  - a log handler that panics during that record: the process continues.
- [ ] 4.4 `TestPool_Shutdown`:
  - it drains;
  - a short context gives `ctx.Err()`;
  - it is idempotent;
  - a nil context gives `ErrConfig`;
  - `Run` afterwards gives `ErrShutdown`;
  - shutdown before any `Run` returns nil.

  Also `TestPool_RunRacingShutdown` under `-race`: every `Run` that returned nil had its job run.
- [ ] 4.5 `background.Coalescer`. Add `TestCoalescer`:
  - a second admit while a job is pending is refused;
  - an admit within the cooldown after `Done` is refused, and one after it is admitted;
  - entries expire;
  - at capacity, a new key is refused;
  - concurrent admits for one key admit exactly one (barrier, `-race`);
  - a zero or negative cooldown or capacity gives `ErrConfig`.

  It uses the injected clock.

## 5. Issuing flows on the runner (D2–D5, D9)

- [ ] 5.1 Recovery `Start`. Add `TestStart_Background`:
  - with workers held, `Start` returns before `IssueWithin`, and the code is issued and sent afterwards;
  - unknown, inactive and empty-ID usernames hand no job to the runner;
  - `RecoveryStarted` is reported for every start;
  - the details are copied at enqueue;
  - the job runs outside a `WithTx` transaction on the request context;
  - a flood of 500 starts for one user gives one job, and one more after the cooldown;
  - full queue, a full coalescing table, a refusing runner, a panicking runner and after-shutdown each give one sampled ERROR naming the flow and type;
  - the reporters for the defaults and for sized options;
  - `WithSynchronousIssuance` issues before return, under the job bound;
  - a consumer runner is used, its jobs arrive detached and bounded, and `Shutdown` leaves it alone;
  - `ErrConfig` for a nil runner, a typed-nil runner, a runner with sizing options, a runner with synchronous issuance, and a zero cooldown;
  - `Shutdown` drains;
  - goleak: a manager whose construction fails starts nothing.

  Implement, then migrate the tests in `recovery` that read results right after `Start` (`start_test.go`, `recoverer_test.go`, `events_test.go`, `start_porterr_test.go`, `misc_porterr_test.go`, `detached_deadline_test.go`, `example_test.go`). Add `t.Cleanup(Shutdown)` wherever a test builds a manager.
- [ ] 5.2 Password reset `Request`: the same set of tests as 5.1, plus:
  - a consumer check runs in the job;
  - `WithRequestTimeout` bounds only the lookup, and the job is bounded by `WithIssuanceTimeout`;
  - the "synchronous delivery" scenario: the message is sent within the job, and before return only with synchronous issuance too;
  - the email-change cool-down refuses in the foreground and hands no job to the runner.

  Implement, then migrate the `authenticate/passwordreset` tests.
- [ ] 5.3 Magic-link `Request`: the same set of tests as 5.1, plus:
  - the issued link is bound to `result.BindingNonce`;
  - known and unknown results have the same shape;
  - `next` is captured by value.

  Implement, then migrate the `authenticate/magiclink` tests.
- [ ] 5.4 `(*httpsec.Chain).Shutdown`. Add `TestChain_Shutdown`:
  - it drains the `Recoverer` the chain built, then closes the session signals;
  - nil context gives `ErrConfig`;
  - it is idempotent;
  - a consumer runner passed through `recovery.WithIssuanceRunner` stays running;
  - a chain with recovery off returns nil;
  - goleak: a chain whose construction fails after building the `Recoverer` leaks nothing.

  Implement, then migrate `httpsec/password_reset_test.go`, `httpsec/magiclink_test.go` and the recovery tests, plus `test/password_reset_test.go`, `test/httpsecconformance/{password_reset,recovery,hold,passkey}_scenarios.go` and `authenticate/passkey/recovery_kind_test.go`.
- [ ] 5.5 The magic-link request guard (D5). Add tests:
  - an eleventh request from one source within an hour is answered as any request is, with the cookie set, and the store not called;
  - a consumer limiter set through `WithMagicLinkRequestLimiter` replaces the default;
  - an unattributable source is answered alike.

  Implement it in `httpsec/magiclink*.go`.
- [ ] 5.6 The stop order. Add a test: shutting the `QueuedSender` down before a manager's drain gives the failure record for each drained message. The godoc of each `Shutdown` states the order.
- [ ] 5.7 `Trigger` and `Invite` stay in the foreground (D11). Add `TestTriggerAndInvite_Foreground`:
  - with workers held and the queue full, each hands its message to the sender before it returns, and the runner's mock expects no call;
  - a trigger within `Request`'s cooldown is queued, and a trigger starts no cooldown for `Request`;
  - both still work after `Resets.Shutdown`;
  - a sender that refuses still makes the trigger revoke its token and fail as unavailable.

  These pin behaviour that 5.2 must not change, so they pass once 5.2 is in. Watch each fail first by routing the call through the runner temporarily.

## 6. `Recover`'s same path (D7)

- [ ] 6.1 Add `TestRecover_UnknownTakesKnownPath`. Rows:
  - an unknown username;
  - an inactive user;
  - an empty-ID user;
  - a malformed saved code for an unknown username.

  Each row is compared with known `u-1` given the same proofs: the ordered limiter and code-store calls (`Charge`, and no `Refund`, for a wrong code), a bare `ErrRefused` without `RefusedAfterValidCode`, the same event with no user, and nothing spent. Red: the unknown rows make no calls.
- [ ] 6.2 Add tests:
  - the dummy at its limit is refused at the limit check;
  - an unknown username during a limiter outage is answered as a known one;
  - a code-store outage, and a caller that leaves, refund the dummy's charge as a known user's;
  - 20 concurrent recoveries for one unknown name against a limit of 5 check at most 5 codes (barrier, `-race`);
  - the guard: a code store stubbed to match the dummy still gives `ErrRefused`, with no password check, MFA or spend, and the charge kept;
  - a consumer loader with `MatchForms` folding usernames: `Nobody` and `nobody` share one limit;
  - no log record or event contains `identity.DummySubjectPrefix`.

  Implement D7.

## 7. Login: matched-form key and shadow row (D8)

- [ ] 7.1 Add tests in `httpsec`, for form login and Basic, over the lockout policy's view (which charges), a pair-recording store without a charge, and a two-write store:
  - an unknown identifier's wrong password makes the same lockout store calls as a known user's, and writes two rows, the second under the shadow key;
  - on the charging path, both rows are written before the password is compared;
  - a caller that hangs up after the charge has both rows refunded, over the in-memory store and, in the `test` module, over each durable store;
  - pre-authentication reads only the identifier's own key;
  - `Nobody@x` and `nobody@x` with login by email share one count;
  - an identifier of whitespace only takes the same path;
  - a known user is unchanged.

  Red: the unknown charge writes one row. Update `httpsec/login_account_key_test.go` (`TestLogin_ResolvesBeforeLockout`) to the new expectations, red first.
- [ ] 7.2 Add tests:
  - the lockout observer is never told of a shadow key, on the charging, pair or two-write path;
  - an operator reset of `nobody` clears `nobody`'s lock;
  - the failed-login event carries no user;
  - no log names a dummy.

  Implement D8 in `httpsec/login.go` and `httpsec/login_charge.go` (one helper for the second key), `authenticate` (the resolver's matched-form `Key`) and `policy/lockout` (the observer's guard). Update the godoc of `lockout.Charger`, `Policy.Charge` and `policy.AttemptPairRecorder`, which say an unknown identifier passes one key as both, and document the in-memory store's halved capacity and what a full store denies.

## 8. Documentation

- [ ] 8.1 Rewrite the timing godoc of `recovery.(*Recoverer).Start` and of the `recovery.Request` type, the `# Timing` section of `authenticate/passwordreset/doc.go`, and the "What the uniform result does not close" section of `authenticate/magiclink/doc.go`. Say what now holds, and the residue the failure modes accept: the enqueue and coalescing lookup, the decode, consumer loaders, consumer hooks, case folding beyond ASCII, and the crash window. Add the package godoc for `background`. Docs only; the reviewer checks against D1–D10.
- [ ] 8.2 CHANGELOG:
  - `### Security`: the timing gaps closed in the five flows, under the audit's finding F11 from the archived `enumeration-timing-measurement` proposal; the flood channel closed by coalescing; the magic-link request guard.
  - `### BREAKING`:
    - the `Shutdown` methods and the stop order;
    - issuance no longer complete when the call returns, with `WithSynchronousIssuance`;
    - magic-link requests limited per source;
    - unknown email identifiers counted under their lowercased form.

## 9. Measurement (D10)

- [ ] 9.1 Update `test/timing`:
  - seed realistic users (two grants, an organization in a group);
  - path checks: an unknown `Recover` charges the user and code limiters and refunds neither; an unknown login's charge writes two rows;
  - issuing flows wait on the outbox and on the default pool's `IssuancePending() == 0`.

  Red: the old checks fail. The ungated tests run in every build.
- [ ] 9.2 Add the flood-then-canary pass. Per issuing flow and candidate class, interleaved: 500 requests for the candidate, then a timed canary request for an unrelated known account and the canary's delivery time. Its statistics reuse the A/B helper. Ungated tests run on stub flows.
- [ ] 9.3 The main session runs `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 90m -v ./timing/` in `test`, and records both passes in `design.md` under Measurements, at the commit measured. Pass: every flow is not observable in both passes and both environments, with every A/A pass valid. Any flow still observable is put to the owner before 10.1.

## 10. Gate

- [ ] 10.1 Whole-branch review against every requirement in this change's specs. Then `make check`, `make conformance` and `make spec-check`, read by the main session, after the last code edit.

## Workflow follow-up

- Merge the proposal PR. The implementation goes on its own branch and PR.
- `/opsx:verify enumeration-timing-equalization`, `/code-review high <PR>`, merge, then `/opsx:archive` with sync.
