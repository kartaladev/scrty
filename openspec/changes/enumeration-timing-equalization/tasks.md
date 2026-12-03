# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`; test doubles follow `use-mockgen`; PostgreSQL comes from the existing testcontainers helpers (`use-testcontainers`).

**Scoped verification** (`test-scope.md`). Each group names its changed packages. Their transitive dependents are found with the `go list` recipe and listed per lane in `plans.md`. Every group ends with `go vet` and `gofmt -l` over what it touched. The full suite runs once, in group 9.

## 1. Dummy subject (D4)

- [ ] 1.1 Add `TestDummySubject` in `identity`, a table covering:
  - the same identifier twice gives equal values;
  - `nobody` and `Nobody` differ;
  - the empty identifier gives a valid dummy subject;
  - the length is 57 and the value starts with `scrty.unknown.`;
  - a fixed vector pins the derivation;
  - `IsDummySubject` is true for derived values, and false for a UUID, the empty reference, the prefix alone, and the prefix with a wrong length.

  Implement `identity.DummySubject` and `identity.IsDummySubject`. The godoc states the reserved form and that consumer references in it are unsupported. Verify: the test, plus `go test ./identity/...`.

## 2. One-statement user load (D1)

- [ ] 2.1 Add a statement-counting test for each default store (`sqlstore`, `pgxstore`, `gormstore`). It counts statements through a counting `DBTX`, a pgx tracer, or a GORM callback. Cases:
  - load by username, by email and by id, for a found user with an organization in a group and three grants (the second one primary), and for a missing user;
  - each load is exactly one statement.

  Red: a found user counts 2 or more.
- [ ] 2.2 Add the one-statement load queries to `internal/pgschema`: user row, `json_agg` of grants ordered primary first then by position, and organization and group by `LEFT JOIN`. Switch the three stores' loads to them. Verify:
  - 2.1 passes;
  - the store conformance suite's load cases pass for all three stores, unchanged;
  - new conformance cases pass: grant order, an organization without a group, an organization reference naming no row, a user without grants, and grant validity times equal to the microsecond.
- [ ] 2.3 Add to the `identity.UserLoader` and `identity.EmailLoader` godoc the equal-cost expectation and its consequence (`identity-model`). This is docs only, so it has no red step; the reviewer checks it against the spec text.

## 3. Background runner (D2)

- [ ] 3.1 `background.NewPool` construction. Add `TestNewPool`, a table: defaults reported as 2, 256 and 30 s; each option replaces its default; zero or negative workers, queue size or timeout gives `ErrConfig`; a nil logger gives `ErrConfig`.
- [ ] 3.2 `Run`. Add tests:
  - a job runs with the caller's values and without its cancellation (the caller's ctx is cancelled before the job runs);
  - the job's context ends at the job timeout;
  - a full queue returns `ErrQueueFull` at once, without waiting (barrier: the workers are held busy and the queue is filled);
  - a nil job or a nil context gives `ErrConfig`.
- [ ] 3.3 Panic containment. Add a test where a panicking job, then a normal job, gives one ERROR record carrying the panic value's type and not its text, and the second job runs. Also cover `runtime.Goexit` in a job: the worker is replaced and later jobs still run.
- [ ] 3.4 `Shutdown`. Add tests:
  - queued jobs are drained and it returns nil;
  - a stalled job with a short context returns that context's error;
  - a second call is idempotent;
  - a nil ctx gives `ErrConfig`;
  - `Run` after shutdown gives `ErrShutdown`;
  - a race test: `Run` calls racing `Shutdown` under `-race`, where every `Run` that returned nil has its job run.

## 4. Issuing flows on the runner (D2, D3)

The three sub-lanes, 4.1–4.3, own disjoint packages and can run in parallel once group 3 lands.

- [ ] 4.1 Recovery `Start`. Add tests:
  - with workers held busy, `Start` for an active user returns before `IssueWithin` is called, and the code is issued and sent once released;
  - an unknown, inactive or reference-less username hands no job to the runner (a mock `Runner`);
  - `RecoveryStarted` is still reported for every start;
  - `WithSynchronousIssuance` issues before return;
  - `WithIssuanceRunner` uses the consumer runner and `Shutdown` leaves it running;
  - a refusing runner gives one ERROR naming the type;
  - a nil or typed-nil runner, a runner with sizing options, and a runner with synchronous issuance each give `ErrConfig`;
  - `Shutdown` drains.

  Implement the options, the reporters and `Shutdown` on `Recoverer`. Migrate the existing `recovery` tests that read the outbox or token store right after `Start`: they wait for the drain, or use `WithSynchronousIssuance` where the test is about issuance itself.
- [ ] 4.2 Password reset `Request`: the same set of tests as 4.1, plus "a consumer check runs in the job, not before return". The lookup stays under `detach.Bounded`. Implement and migrate `authenticate/passwordreset` tests.
- [ ] 4.3 Magic-link `Request`: the same set of tests as 4.1, plus "the job's link is bound to the nonce returned in the result" and "the result for a known and an unknown address has the same shape". Implement and migrate `authenticate/magiclink` tests.
- [ ] 4.4 `httpsec`. Add a test: `(*Chain).Shutdown(ctx)` drains the `Recoverer` the chain built; a nil ctx gives `ErrConfig`; it is idempotent; it does not shut down a runner the consumer passed through `recovery.WithIssuanceRunner`. Implement. Migrate the `httpsec` tests and the `test/httpsecconformance` scenarios (password reset, recovery, magic link) that read the outbox right after the 202, so they wait on the drain.

## 5. `Recover`'s same path (D5)

- [ ] 5.1 Add `TestRecover_UnknownTakesKnownPath`, a table over an unknown username, an inactive user and a reference-less user, each against a known user with a wrong saved code and a wrong issued code. It uses recording limiter and code-store doubles and asserts:
  - the same calls in the same order;
  - the same error (bare `ErrRefused`, not `RefusedAfterValidCode`);
  - the same event with no user;
  - nothing spent.

  Red: the unknown rows make no calls.
- [ ] 5.2 Add tests:
  - the dummy subject at its user limit is refused at the limit check, after five refusals within 15 minutes;
  - a failing user limiter during an unknown recovery is answered as for a known user;
  - the guard: a code store stubbed to match for the dummy subject is still refused with `ErrRefused`, with no password check, MFA or spend called;
  - no log record or event names the dummy subject.

  Implement D5 in `recovery/recover.go`.

## 6. Login's dummy account (D6)

- [ ] 6.1 Add tests in `httpsec`, with a resolving authenticator over the in-memory attempt store:
  - an unknown identifier's refused password makes the same lockout store calls, in the same order, as a known user's, and writes two failures in one pair write;
  - its failures are counted under the dummy account, and the fifth locks it;
  - a record with an empty ID is keyed the same way;
  - an authenticator with no resolver still counts under the identifier as presented;
  - a known user's key is unchanged.

  Red: the unknown identifier writes one failure.
- [ ] 6.2 Add tests:
  - the lockout observer, for a dummy account's lock, is told the identifier as submitted;
  - the failed-login event carries no user;
  - no log record names the dummy subject.

  Implement D6 in `httpsec/login.go` and `policy/lockout`. Update the `policy.Input.Account` godoc.
- [ ] 6.3 Update the existing `security-policy` conformance scenarios in `test/httpsecconformance` for the new key of an unknown identifier ("Unknown identifier", "Account without a user identifier"), red first against the old expectation.

## 7. Documentation

- [ ] 7.1 Rewrite the timing godoc of `recovery.Start` and `recovery.Request`, the `# Timing` section of `authenticate/passwordreset/doc.go`, and the "What the uniform result does not close" section of `authenticate/magiclink/doc.go`, to what now holds, and name the remaining accepted residue from the failure modes. Add package godoc for `background`. Docs only; the reviewer checks it against design D2–D6.
- [ ] 7.2 CHANGELOG:
  - `### Security`: the closed timing gaps in the five flows, and F11.
  - `### BREAKING`:
    - the `Shutdown` methods, including the chain's;
    - issuance no longer complete when the call returns, with `WithSynchronousIssuance`;
    - `Input.Account` set for unknown identifiers;
    - the lockout key change for unknown identifiers.

## 8. Measurement (D7)

- [ ] 8.1 Update the `test/timing` per-call path checks:
  - an unknown `Recover` charges the user and code limiters as a known one does;
  - an unknown login records two keys;
  - an issuing flow's job has completed before the next pair: wait on the outbox, then confirm the queue is drained.

  Red: the old checks fail against the new paths. Their ungated tests run in every build.
- [ ] 8.2 The main session runs `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/` in `test`. It records the table in `design.md` under Measurements, in the same form as the archived measurement, at the commit measured. Pass: every flow is not observable in both environments, with every A/A pass valid. Any flow still observable is put to the owner before 9.1.

## 9. Gate

- [ ] 9.1 Whole-branch review against every requirement in this change's specs. Then `make check`, `make conformance` and `make spec-check`, read by the main session, after the last code edit.

## Workflow follow-up

- `/opsx:verify enumeration-timing-equalization`, `/code-review high <PR>`, merge, `/opsx:archive` with sync.
