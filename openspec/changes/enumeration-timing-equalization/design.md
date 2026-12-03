# Design

## Context

See proposal.md for why. What the code does today, read on 2026-12-03 (no counter was run; counts are from the code):

- **The lookup.** All three default stores share `internal/pgschema`'s queries. A load (`store/sqlstore/identity.go:810`, and the pgx and gorm equivalents) reads the user row. If found, it reads `GrantsByUser`, then `OrganizationByID` and the group when the user has an organization. Not found costs 1 statement; found costs 2, or 4 with an organization.
- **Issuing flows.** After the lookup, a known account runs the consumer's checks (password reset only), the contact resolver (recovery; pure by default), `IssueWithin`, and the send. `IssueWithin` is one READ COMMITTED transaction: an advisory lock, a count and an insert (`store/sqlstore/onetime.go:138`). `notify.QueuedSender.Send` only enqueues. Code reading accounts for 6 of the about 7 measured round trips per issuing flow. The seventh is unexplained, and it is inside the work this change moves off the response path.
- **`Recover`** with a wrong code, as measured: a known user runs `userLimiter.Exceeded` (1 statement), the saved-code limiter `Charge` (a transaction), `store.Match` (1) and `userLimiter.RecordFailure` (a transaction). An unknown username returns a bare `ErrRefused` right after the lookup. Both report the same refusal event naming no user, answer 401, and are charged to the source.
- **Login** already does the same password work for both classes, reads one lockout key for both, and records a failure through one pair write (`AttemptRecordPair`). That write stores two rows for a known user (the account key and the identifier as typed) and one for an unknown, because the two keys are equal. Code reading accounts for 1 of the about 2 measured round trips (the grants query). The second row is the likely rest; that is **unverified**.
- **Lifecycle.** Components with goroutines start them in their constructor or in `Start`, and offer an idempotent `Shutdown(ctx)` that waits with `lifecycle.Await` (`notify/queued.go:414`, `expiry/sweep/sweeper.go:497`). `Recoverer`, `Resets`, `Links` and the `httpsec` chain have none today. `httpsec` builds the `Recoverer` itself (`httpsec/recovery.go:314`); the consumer builds `Resets` and `Links` and passes them in.
- **No dummy subject exists anywhere.** The only decoys are login's reference hash and magic link's decoy binding value.

## Goals / Non-Goals

**Goals:**
- Response time does not depend on whether the account exists, in the five measured flows, for the default stores. The harness checks this.
- Defaults that need no configuration, and every default replaceable (`library-design.md`).

**Non-Goals:**
- **Consumer loaders.** Their cost is theirs. The loader contract states the expectation and the consequence (D1).
- **Other flows.** Registration, email change and the OIDC provider's flows were not measured. They are not covered here, and the harness is the tool for a later change.
- **Moving `notify.QueuedSender` onto the new runner.** It works, and its tests pin its contract; sharing code is a later refactor.
- **A durable runner.** The port allows one; the library ships the in-memory pool only.

## Decisions

### D1. The default stores load a user in one statement (owner, 2026-12-03)

- **Default.** New `pgschema` load queries read the user row and, in the same statement, its grants as an ordered `json_agg` (primary first, then position, as `GrantsByUser` orders them) and its organization and group by `LEFT JOIN`. There is one query each by username, by email and by id. `sqlstore`, `pgxstore` and `gormstore` decode the result into the same `identity.Details` as today. A missing user returns no row, so both classes cost one statement.
- **Why `json_agg`** over two result sets, an array of composites, or a `UNION`: it is one row in one statement on every driver, `database/sql`, pgx and GORM's raw path alike. The values decode with the standard library. Timestamps in JSON keep PostgreSQL's microsecond precision, which is the column's own.
- **Override.** A consumer's loader is the consumer's. The `UserLoader` and `EmailLoader` godoc states that a loader whose found and not-found costs differ reopens the gap, and the library cannot correct for it.
- **Alternative rejected: background the lookup in the issuing flows.** Login and `Recover` must look up in the foreground anyway, so the store fix is needed regardless. A background lookup would also let a flood of unknown addresses fill the queue (magic link has no per-source guard).

### D2. A bounded runner, one per issuing manager by default (owner, 2026-12-03)

- **The port**, in a new package `background`:

  ```go
  type Runner interface {
      // Run accepts job or refuses it, without waiting for it to run.
      Run(ctx context.Context, job func(context.Context)) error
  }
  ```

  `background.NewPool(opts...) (*Pool, error)` is the default implementation:
  - workers start in the constructor;
  - it uses a buffered channel and never waits for space: a full queue is `ErrQueueFull`, a pool after shutdown is `ErrShutdown`;
  - each job gets `context.WithoutCancel(ctx)` bounded by the job timeout;
  - a job's panic is recovered and logged with its type;
  - `Shutdown(ctx)` closes the queue under the write lock, as `QueuedSender` does, and waits with `lifecycle.Await`.

  Defaults are 2 workers, 256 jobs and 30 s, matching `QueuedSender`, since a job's longest part is the same mail hand-off.
- **Each manager starts its own pool** when built, so a consumer who configures nothing is protected. Options on each of `recovery`, `passwordreset` and `magiclink`:
  - `WithIssuanceWorkers`, `WithIssuanceQueue` and `WithIssuanceTimeout` size the pool;
  - `WithIssuanceRunner(r)` replaces the pool. It is a configuration error together with the sizing options or with `WithSynchronousIssuance`.
  - Reporters `IssuanceWorkers()`, `IssuanceQueue()` and `IssuanceTimeout()` return the values in force; zero means the consumer's runner or synchronous issuance.
- **`Shutdown(ctx)`** on `Recoverer`, `Resets` and `Links` shuts down the pool they built and leaves a consumer's runner alone. **`(*httpsec.Chain).Shutdown(ctx)`** is new: it shuts down the `Recoverer` the chain built. It is the chain's first lifecycle method, needed because the consumer never holds that `Recoverer`.
- **What a job is.** Each flow's known-account work, unchanged in order, as one closure over the looked-up details:
  - recovery: the resolver, `IssueWithin` and the send;
  - reset: the checks, `IssueWithin` and the send;
  - magic link: `IssueWithin` with the binding drawn in the foreground, the render and the send.

  The job logs exactly what the synchronous code logs today, on the job's context. A refusal from `Run` is logged once at ERROR, naming the flow and the error's type.
- **Alternatives rejected:**
  - a required shared runner, which adds wiring to every consumer;
  - a synchronous default with an optional runner, which keeps the leak by default.

### D3. Synchronous issuance is an explicit opt-out

`WithSynchronousIssuance()` on each manager runs the job inline, before the call returns, and starts no pool. Its godoc states that response time then reveals which accounts exist, in the words `WithSynchronousDelivery` already uses. The existing requirement that the sender be non-blocking stays: under the default it bounds how long a job holds a worker, and under the opt-out it still keeps delivery off the response.

### D4. The dummy subject (owner, 2026-12-03)

- `identity.DummySubject(identifier string) UserID` returns `"scrty.unknown." + base64url(SHA-256("scrty/unknown-subject/v1\x00" + identifier))`, unpadded, 57 characters. `identity.IsDummySubject(UserID) bool` checks the prefix and the length.
  - The library's stores assign UUIDs, so they cannot collide.
  - A consumer reference in that form is unsupported, and the godoc says so.
- **Computed for every request, known or not**, before the lookup returns. This is a SHA-256 of a short string, under a microsecond, so the unknown path is not the only one that hashes.
- **Unkeyed.** It is the same on every replica with no configuration, and a shared limiter therefore sees one bucket. The stores see a hash of a name someone typed. Login already stores unknown typed identifiers in clear, so the hash discloses nothing new.
- **Taken from the identifier exactly as submitted**, as `policy.IdentifierKey` is.

### D5. `Recover` runs a known user's path against the dummy subject

- `resolveForRecover` returns, for not found, inactive or no reference, details whose `ID` is the request's dummy subject, marked as a dummy. It no longer returns `ErrRefused` directly. An outage is still the unavailable error, as today.
- `verify` then runs unchanged: `checkUserLimit`, `checkCodes` (the saved code's `Charge` and `Match`; the issued code's `Check`, whose subject never matches) and `refuse`, which records the failure under the dummy's user-limit key.
- **A hard guard** after `checkCodes`: a dummy subject that passed is refused through `refuse(…, ErrRefused, false)`, exactly as a wrong code is. Nothing past the codes runs for it: no password check, MFA or spend. Codes are never stored for a dummy subject, so the guard is defence, and a test drives it with a code store stubbed to match.
- **Events.** The refusal event already names no user. No event or log carries the dummy (`IsDummySubject` is checked where a user would be attached).
- **Every recovery checks at least one code**, by the two-proof rule, so a dummy is always refused at or before the codes, as a wrong-code known user is.

### D6. Login keys an unresolved identifier on the dummy account

- In `httpsec.resolveIdentifier`, a resolution that finds no user, or a record with an empty ID, sets the attempt's account to `identity.DummySubject(identifier)`. The policy input therefore carries it as `Input.Account`, and `Input.AttemptKey()` is `AccountKey(dummy)`. The identifier-as-typed record stays. The pair write therefore stores two rows for both classes. The pre-authentication read, the lock, the hold, the clear and the failure record all run on the same terms.
- **Where no resolver exists**, nothing changes: attempts stay on the identifier as presented. A dummy there would change who an operator's clearing of that identifier clears.
- **Consumer policies see `Input.Account` set for an unknown identifier.** `Input.Account`'s godoc says to test it with `identity.IsDummySubject`. This is listed under BREAKING. A policy that loaded the account by reference gets "user not found" for a dummy, which it must already handle for a user deleted mid-request.
- **Reports.** The lockout observer, given a dummy account, reports `IdentifierKey(in.Username)`, as the spec has always said ("the account, else the identifier as submitted"). The failed-login event carries no user, and logs never name the dummy.
- **Alternative rejected:** a new `Input` field for the attempt's key. It would split the one key derivation that keeps judging and recording on the same key (`login.go:655`).

### D7. Acceptance is the harness's verdict

- **Store work, in every run.** Parity tests count the dependency calls of both classes:
  - for `Recover`: limiter and code-store calls, in order;
  - for login: the lockout store's calls and rows written;
  - for the loaders: statements per load, through a counting `DBTX` or pgx tracer.
- **Timing, opt-in.** The `test/timing` harness, unchanged in method, is rerun at the end in both environments. Its per-call path checks are updated for the new paths:
  - an unknown `Recover` now charges the limiters;
  - an unknown login records two keys;
  - an issuing flow's job has run before the next pair (the harness waits on the outbox as it does today, and on a drained queue).
- **Pass:** every flow reads as not observable in both environments, with every A/A pass valid.
- **Fail:** a flow still observable is recorded in Measurements with its gap and the samples needed, and put to the owner before archive. It is never accepted silently.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Queue full under a burst or flood | Handled, tested | The same answer; the job dropped; one ERROR record with the queue size and flow, no address |
| A request after shutdown | Handled, tested | The same answer; the job refused; one ERROR record |
| The process crashes or ends without `Shutdown` with jobs queued | Accepted, documented | The user's code, link or reset never arrives. They request again, within their issuance limit |
| A job's dependency stalls | Handled, tested | Cut off at the job bound through its context; logged as today |
| A dependency that ignores its context holds a worker | Accepted, documented as `QueuedSender` does | Fewer free workers until it returns; further jobs queue, then drop |
| A job panics (consumer check, renderer, sender) | Handled, tested | Recovered; ERROR with the panic's type; the worker continues |
| The request's context is cancelled before the job runs | Handled, tested | The job runs on a detached context with the request's values |
| A consumer `Runner` refuses or panics in `Run` | Handled, tested | Refusal: the same answer and an ERROR by type. Panic in `Run`: recovered on the request goroutine, the same answer, an ERROR |
| A nil, typed-nil or contradictory runner option | Handled, tested | `ErrConfig` at construction |
| Shutdown with a nil context, called twice, or racing requests | Handled, tested | `ErrConfig`; idempotent; a job accepted before the close is run by the drain |
| The chain's `Shutdown` while the consumer also shuts down a runner they passed | Handled, tested | The chain shuts down only what it built |
| Tests or consumers that read the outbox right after the call | Handled (tasks migrate them) | They wait on the drain or choose synchronous issuance |
| The single-statement load returns a different record (grant order, null organization, missing group, time precision) | Handled, tested | The store conformance suite's existing load cases run against the new query, plus cases for grant order and nulls |
| A load query with an organization reference naming no row | Handled, tested | `LEFT JOIN` yields no organization, as today |
| A dummy subject passes a check (a stub, a corrupt store) | Handled, tested | Refused with `ErrRefused` by the guard; nothing spent |
| A dummy subject reaches an event, log, notification or issuance | Handled, tested | `IsDummySubject` guards; the tests assert no record names it |
| A consumer reference in the reserved dummy form | Accepted, documented | Unsupported; such a user would share limiter buckets with the unknown name that hashes to it, which is computationally infeasible to aim at |
| Lockout counts for unknown identifiers recorded before upgrade | Accepted (Migration) | They age out within the lockout window; the new key starts from zero |
| A consumer policy that treats a non-empty `Input.Account` as a resolved user | Accepted, BREAKING, documented | It must test `IsDummySubject`; the CHANGELOG says so |
| Case variants of an email whose loader folds case: a known account shares one budget, an unknown name's variants do not | Accepted | Visible only through lock behaviour. With locks concealed (the default) a lock is answered as a wrong password; the residue is stated in the security-policy godoc |
| The foreground still differs below the store: an enqueue, grants JSON decoded only for a found user | Accepted, measured (D7) | Sub-microsecond to a few microseconds of CPU; the harness rerun decides; a flow still observable goes to the owner |
| A consumer loader whose found and not-found costs differ | Accepted, documented (D1) | The gap stays for that consumer; the port godoc states it |
| Background work runs with the request context's values but outlives the request | Handled | Values only (`WithoutCancel`), as `QueuedSender` does; a value that is request-scoped and invalid later (a closed transaction) is the consumer's, and the godoc says so |

## Risks / Trade-offs

- [The lost-on-crash window is new for token issuance; before, a 202 meant the token existed] → Stated in the godoc and CHANGELOG. `WithIssuanceRunner` takes a durable runner for consumers who need one.
- [A flood of requests for known addresses fills the queue and drops real users' requests] → Per-source guards bound recovery and reset at 10/h. Magic link has none (stated in the measurement change), and its godoc names the queue as the bound. Sizing is an option.
- [The harness may still find a flow observable] → D7 makes that a recorded result put to the owner, not a silent pass.
- [The single-statement query is slower than two small ones for a user with many grants] → One round trip saved outweighs a JSON aggregate over tens of grants. If needed, `store-conformance` benchmarks it.

## Migration Plan

- Consumers add `Shutdown` calls for `Resets`, `Links` and the chain to their stop sequence, or pass one runner of their own and shut it down.
- Tests that assert delivery right after the call wait for the drain, or opt into synchronous issuance.
- No schema migration: D1 changes queries only.
- Rollback is a revert. Lockout rows under dummy keys age out within the window.

## References

### Researched (accessed 2026-12-03)

- **The decision (D2, D5, D6).**
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): a consistent response time "could be achieved by using asynchronous calls or by making sure that the same logic is followed".
  - [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): a login that goes through the same process whatever the user or the password.
- **Practice (D2, D5).**
  - [Drupal issue 3316209](https://www.drupal.org/node/3316209): proposes answering before the mail is sent, or running the reset on a fake user. Search snippet only, so **unverified**.
  - [Auth0 community thread on a reset timing side channel](https://community.auth0.com/t/password-reset-endpoint-leaks-account-existence-via-timing-side-channel/202325): a reported gap even with queued mail, from work done before queuing. One user's report, **unverified**. It is why D1 also equalises the lookup.
  - [keycloak-user mailing list, October 2017](https://lists.jboss.org/pipermail/keycloak-user/2017-October/012064.html): a report of login timing revealing valid usernames despite brute-force detection. Search snippet only, **unverified**.

### Primary documentation

- **The requirement.** [ASVS 5.0.0 V6.3.8](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x15-V6-Authentication.md): no deducing valid users from response times.
- **Measurability (D7).** [Crosby, Wallach, Riedi, "Opportunities and limits of remote timing attacks", ACM TISSEC 12(3), 2009](https://www.cs.rice.edu/~dwallach/pub/crosby-timing2009.pdf).
- **D1.** [PostgreSQL 18 aggregate functions, `json_agg` with `ORDER BY`](https://www.postgresql.org/docs/18/functions-aggregate.html).
- **D2.** [Go `context.WithoutCancel`](https://pkg.go.dev/context#WithoutCancel).
- **The measurements and the flows' current behaviour.** Reasoned from scrty's own settled specs and the archived `enumeration-timing-measurement` design.
