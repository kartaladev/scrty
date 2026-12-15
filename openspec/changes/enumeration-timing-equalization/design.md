# Design

## Context

See proposal.md for why. What the code does today. The counts come from reading the code, not from a counter. The three adversarial audits of 2026-12-03 corrected and checked them. The `Recover`, login, reset and line references were re-read on 2026-12-15 at `69e09f4f`, after `security-sweep-fixes` and `admin-password-reset-trigger`.

- **The lookup.** All three default stores share `internal/pgschema`'s queries. A load (`store/sqlstore/identity.go:829`, and the pgx and gorm equivalents) reads the user row (`email_changed_at` included), and only if it is found, the grants (`GrantsByUser`, ordered `is_primary DESC, position, id`), then the organization and its group. Statement counts:

  | User | Statements |
  |---|---|
  | Not found | 1 |
  | Found, no organization | 2 |
  | Found, organization without a group or with a dangling group | 3 |
  | Found, organization in a group | 4 |

- **Issuing flows.** After the lookup, a known account runs the consumer's checks (password reset only), the contact resolver (recovery; pure by default), `IssueWithin` (`token/onetime/tokens.go:335`, which calls `InsertWithin`, `store/sqlstore/onetime.go:143`: one READ COMMITTED transaction holding an advisory lock, a count and an insert), and the send. `notify.QueuedSender.Send` only enqueues.
  - **Inside a caller's transaction, the token insert joins it.** The stores read an ambient transaction from the context, through `WithTx` or a consumer `TxResolver` (`store/sqlstore/tx.go:71-110`).
  - **Password reset's lookup also judges the email-change cool-down** (`authenticate/passwordreset/request.go`, `lookup`). It compares a loaded field with the clock, so it adds no store work to either class.
  - A request past the per-user issuance limit still runs the whole lookup and the locked count.
- **`Resets.Trigger` and `Resets.Invite`** load by reference and issue in the foreground. `Trigger` reports its outcome, has budgets of its own, issues under the purpose `password-reset-admin`, and revokes the token when the sender refuses the message (`authenticate/passwordreset/trigger.go:199`).
- **`Recover`** with a wrong code. A known user runs these, in order:
  1. `userLimiter.Charge`, atomically, before any proof (`checkUserLimit`, `recovery/recover.go:524`);
  2. the saved-code limiter's `Charge`;
  3. `store.Match`.

  The wrong code then marks the user charge kept (`rejectProof`). `settle` refunds the charge on every outcome that judged no proof wrong, so a wrong code makes no `Refund` call.

  `checkCodes` stops at the first refused code (`recovery/recover.go:576`), so with a wrong saved code the issued code is never checked. Every recovery presents at least one code (`shape`), so `checkCodes` never passes for want of one. An unknown username returns a bare `ErrRefused` right after the lookup, charging no user limit. Both classes report the same refusal event naming no user, answer 401, and are charged to the source.
- **Login** already does the same password work for both classes and reads one lockout key for both. Since `security-sweep-fixes`, it charges the lockout **before** the password check (`chargeAttempt`, `httpsec/login_charge.go:81`, for form login and Basic), then settles the charge: `Fail` for a wrong password, `Refund` when nothing was judged.
  - The charge is one transaction (an advisory lock, a window read and `AttemptRecordPair`), with the same statements for both classes. `AttemptRecordPair` writes:
    - 2 rows for a known user: the account key and the identifier as typed;
    - 1 row for an unknown user, because the two keys are equal.
  - `Refund` deletes by row id whatever the charge wrote.
  - A store that offers no `lockout.Charger` is recorded into after the check instead (`recordAttemptFailure`, `httpsec/login.go:1335`), through the pair write or two writes, with the same difference.

  The known path's extra round trip is the grants query. The second row costs no extra round trip, but it is extra work inside the one statement.
  - Email loads match ignoring case (`internal/pgschema/identity.go:44`). Username loads match exactly.
  - Unknown identifiers are counted under the identifier exactly as typed, so case variants of an unknown email each get their own budget, while a known account's variants share one.
  - The same resolver runs for form login and Basic (`httpsec/basic.go:206`).
- **Lifecycle.** Components with goroutines offer an idempotent `Shutdown(ctx)` that waits with `lifecycle.Await` (`notify/queued.go:428`, `expiry/sweep/sweeper.go:508`).
  - `Recoverer`, `Resets` and `Links` have none.
  - The `httpsec` chain has `CloseSessionSignals` (`httpsec/signals_close.go:104`) and no general shutdown. It builds the `Recoverer` itself (`httpsec/recovery.go:314`), and can still fail after that (`:330-340`). The consumer builds `Resets` and `Links`.
- **The magic-link request endpoint has no per-source guard** (`httpsec/magiclink.go:377`). Recovery start and reset requests have one: 10 per source per hour.
- **The user reference is opaque.** The identity-model spec forbids deriving meaning from its format. A dummy subject needs a carve-out (D6).

## Goals / Non-Goals

**Goals:**
- For the default stores, response time does not depend on whether the account exists in the five measured flows, one request at a time or under a flood. The harness checks both (D10).
- Defaults that need no configuration, and every default replaceable (`library-design.md`).

**Non-Goals:**
- **Consumer loaders.** Their cost is theirs. The loader contract states the expectation and the consequence (D1).
- **Other flows.** The library has no self-service registration or email change. The OIDC provider's flows were not measured.
- **Sharing code with the existing pools** (`notify.QueuedSender`, the back-channel logout pool, the sign-in notice bound). Each keeps its tested contract; consolidating them is a later refactor.
- **A durable runner.** A job is a closure over loaded details, which cannot be persisted, so the port does not support a durable runner. A request lost to a crash is requested again.

## Decisions

### D1. The default stores load a user in one statement (owner, 2026-12-03)

- **Default.** New `pgschema` queries by username, email and id read the user row and, in the same statement:
  - its grants as a `json_agg` ordered `is_primary DESC, position, id`, with timestamps as epoch microseconds (integers);
  - its organization and group, by `LEFT JOIN`.

  The user columns are those of today's `UserRecordBy…` queries, `email_changed_at` included: the reset cool-down reads it, and a load that dropped it would turn the cool-down off silently.

  A missing user returns no row, so both classes cost one statement. `sqlstore`, `pgxstore` and `gormstore` decode into the same `identity.Details` as today.
- **Why epoch microseconds:** PostgreSQL renders timestamps in JSON in the session's time zone. An offset with seconds, or `infinity`, would not parse as RFC 3339. Integers are exact, and need no time zone.
- **Why `json_agg`:** over two result sets, composite arrays or a `UNION`, it is one row in one statement on `database/sql`, pgx and GORM's raw path alike.
- **Other load paths** (`LockUserByUsername`, the admin loads) are not on a flow's response path and keep their queries.
- **Override.** A consumer's loader is theirs. The `UserLoader` and `EmailLoader` godoc states that a loader whose found and not-found costs differ reopens the gap, and the library cannot correct for it.
- **Residue.** Only a found user's row carries grant JSON to build and decode. That costs microseconds of CPU, not a round trip. It is measured with realistic users (D10). If it is observable, it goes to the owner, with a same-statement decoy row as the candidate fix.

### D2. A bounded runner per issuing manager (owner, 2026-12-03)

- **The port**, in a new package `background`:

  ```go
  type Runner interface {
      // Run accepts job or refuses it. It must return without waiting for
      // job, and its cost must not depend on job.
      Run(job func(context.Context)) error
  }
  ```

  The manager hands `Run` a job that already carries its own context (D9) and bound. So a consumer's runner cannot leave a job unbounded or tied to the request, and `Run` takes no context.
- **`background.NewPool(opts...)`** is the default runner.
  - **Workers start lazily**, on the first `Run`. A manager that never queues a job, or whose construction fails afterwards, has started nothing, so it cannot leak.
  - **`Run` never waits for space.** A full queue is `ErrQueueFull`, and a pool after shutdown is `ErrShutdown`. Both are returned unlogged: the manager logs them, because only it knows the flow.
  - **A panic** in a job is recovered, logged with its type through a panic-guarded handler (as `QueuedSender`'s `guardedHandler` is), and the worker continues. A `runtime.Goexit` replaces the worker.
  - **`Shutdown(ctx)`** closes the queue under the write lock and waits with `lifecycle.Await`.
  - **`Pending() int`** reports jobs queued or running, for operators and for the harness.
  - **Defaults:** 2 workers and 256 jobs, matching `QueuedSender`.
  - **The job bound (30 s by default) belongs to the manager**, not the pool. It is applied by `background.NewJob(ctx, timeout, fn)`, which also detaches the context (D9). A consumer's runner therefore receives jobs that are already bounded and detached.
- **Each manager owns one pool** by default. Options on `recovery`, `passwordreset` and `magiclink`:

  | Option | Effect |
  |---|---|
  | `WithIssuanceWorkers`, `WithIssuanceQueue` | Size the pool |
  | `WithIssuanceTimeout` | Bounds each job, with the default pool or a consumer runner |
  | `WithIssuanceCooldown`, `WithIssuanceCooldownCapacity` | D3 |
| `WithSynchronousIssuance()` | D4 |
  | `WithIssuanceRunner(r)` | Replaces the pool. A configuration error with the sizing options or with `WithSynchronousIssuance` |

  Reporters `IssuanceWorkers()`, `IssuanceQueue()`, `IssuanceTimeout()` and `IssuancePending()` return the values in force. The pool's figures are zero under a consumer runner or synchronous issuance.
- **Refusals.** A job `Run` refuses is logged at ERROR, naming the flow, the error's type and the queue size, through the chain's refusal sampler (`logsample`). A flood therefore cannot multiply records, and the cost of a refusal is the same sampled call for every refused job.
- **Shutdown.**
  - `Shutdown(ctx)` on `Recoverer`, `Resets` and `Links` shuts down the pool the manager built, and leaves a consumer's runner alone.
  - `(*httpsec.Chain).Shutdown(ctx)` shuts down what the chain built (the `Recoverer`'s pool), and then calls `CloseSessionSignals`. A consumer calls one method to stop the chain, and `CloseSessionSignals` stays for those who call it today.
  - **Stop order:** the HTTP server, then the chain and the managers, then the `QueuedSender`. Shutting the sender down first loses the drained jobs' mail after their tokens were issued and counted. The godoc of each `Shutdown` states this order.
- **What a job is.** Each flow's known-account work, unchanged in order, over a copy of the loaded details:
  - recovery: the resolver, `IssueWithin` and the send;
  - reset: the checks, `IssueWithin` and the send;
  - magic link: `IssueWithin` bound to the nonce drawn in the foreground, the render and the send.

  The job logs what the synchronous code logs today.
- **Password reset's `WithRequestTimeout`** now bounds the foreground lookup only, and `WithIssuanceTimeout` bounds the job. Under synchronous issuance the job runs inline under the issuance bound. Both godocs say so.
- **Alternatives rejected:**
  - a required shared runner, which adds wiring for every consumer;
  - a synchronous default, which keeps the leak;
  - a `Run(ctx, job)` port, which lets a runner keep the request's context.

### D3. Per-user coalescing closes the load channel (owner, 2026-12-03)

A job only a known account queues is visible through load. A flood for one candidate fills the workers and the queue with store work, which a canary request then feels, or is dropped by.

- **The rule.** A manager keeps, through a `background.Coalescer`, per user reference, whether a job is queued or running, and when the last one finished. A request whose user has a job pending, or whose last job finished within the cooldown, queues nothing. That is logged at DEBUG, sampled, and naming no user. The default cooldown is 60 seconds (`WithIssuanceCooldown`). Zero or less is a configuration error, so the guarantee cannot be switched off by accident.
- A flood of any size then costs one job per user per cooldown. A user who asks again within a minute gets the message already on its way.
- **Bound.** The table holds at most 10,000 users (`WithIssuanceCooldownCapacity`). Entries expire with the cooldown. When it is full, a new user's job is dropped and logged like a full queue: fail closed, never an unbounded map.
- **Scope.** The table is per process, so with N replicas a user gets at most N jobs per cooldown. It sits in the manager, before `Run`, so it holds for a consumer's runner too. Under synchronous issuance it still applies, so a synchronous flood cannot loop the store either.
- **Residue.** The table check runs only for a known account. It is an in-memory map operation (sub-microsecond), listed with the enqueue in the residue (D10).

### D4. Synchronous issuance is an explicit opt-out

`WithSynchronousIssuance()` runs the job inline, before the call returns, and starts no pool. Its godoc states that response time then reveals which accounts exist, in the words `WithSynchronousDelivery` uses. The non-blocking sender requirement stays: it bounds a worker's hold, and under the opt-out it still keeps delivery off the response.

### D5. The magic-link request endpoint gets a per-source guard (owner, 2026-12-03)

- The request endpoint checks the source with its own guard before the lookup, as reset and recovery start do: 10 requests per source per hour by default, from a limiter no other flow uses.
- A throttled source is answered as any request is, with the same cookie, and causes no lookup.
- `WithMagicLinkRequestLimiter` replaces the limiter. The redemption guard is unchanged.

### D6. The dummy subject, from the matched form (owner, 2026-12-03)

- `identity.DummySubject(matched string) UserID` returns `"scrty.unknown." + base64url(SHA-256("scrty/unknown-subject/v1\x00" + matched))`, unpadded, 57 characters. `identity.IsDummySubject(UserID) bool` checks the prefix (`identity.DummySubjectPrefix`) and the length.
  - The library's stores assign UUIDs, so they cannot collide.
  - The identity-model requirement that references are opaque is MODIFIED to carve out this reserved form, which only the library interprets.
- **The matched form** is the identifier as the loader matches it, so case variants that reach one real account also reach one dummy:
  - usernames exactly, as the default stores match;
  - emails lowercased (`strings.ToLower`), as the default stores match with `lower()`.

  A loader that folds differently declares it through an optional interface, `identity.MatchForms` (`UsernameForm(string) string`, `EmailForm(string) string`), which the library uses when present.
  - **Limit, stated in the godoc:** Go's and PostgreSQL's lowercasing can disagree on some non-ASCII letters under some collations. A consumer for whom that matters supplies `MatchForms`.
- **Computed for every request**, known or not. It is a SHA-256 of a short string, so the unknown path is not the only one that hashes.
- **Unkeyed.** It is the same on every replica with no configuration. The stores see a hash of a name someone typed, and login already stores typed identifiers in clear.

### D7. `Recover` runs a known user's path against the dummy subject

- `resolveForRecover` returns, for not found, inactive or no reference, details whose `ID` is the dummy of the username's matched form, marked as a dummy. An outage is still the unavailable error.
- `verify` then runs unchanged:
  - `checkUserLimit`;
  - `checkCodes` in order, up to the first refused code (the saved code's `Charge` and `Match`; the issued code's `Check`, whose subject never matches);
  - `rejectProof`, which keeps the charge under the dummy's user-limit key.

  `checkUserLimit` charges the dummy's key first, so concurrent recoveries for one unknown name are bounded as a known user's are. `settle` is unchanged: a dummy's charge is kept for a wrong code and refunded for an outage or a caller that left, as a known user's is.
- **A hard guard** after `checkCodes`: a dummy that passed is refused through `rejectProof(v, ErrRefused, false)`, as a wrong code is, so the charge is kept. A plain refusal would be refunded by `settle` and leave the guard's path uncounted. Nothing past the codes runs for it. A test drives the guard with a code store stubbed to match.
- **An outage of the user load** is still answered at once, with no dummy path. The settled requirement is that it answers as an unknown user does, and the answer still does. Its time no longer matches an unknown user's (failure modes).
- **Events and logs** never carry the dummy (`IsDummySubject` guards each place a user would be attached).
- **Unknown names now create user-limiter and code-limiter buckets.** The in-memory limiter refuses new keys when full (`ratelimit/memory.go:58-63`). A flood of unknown names from many sources could fill it and refuse real users' recoveries. The per-source guard bounds that. It is listed under failure modes with sizing guidance; durable limiters are unaffected.

### D8. Login: unknown identifiers keyed on the matched form, plus a shadow row (owner, 2026-12-03; carried onto the charge 2026-12-15)

- **Keying is unchanged in kind.** An identifier that resolves to no user is judged, locked, held, reported and cleared under an identifier key, as today. That key is now the identifier's **matched form** (D6), so `NOBODY@x` and `nobody@x` share one budget, as `ADA@x` and `ada@x` share Ada's. The resolver reports the matched form in `ResolvedIdentifier.Key`, which it already returns for the username to key on. The identifier as typed is still recorded as today, for the automation challenge.
- **The shadow row.**
  - Every charge writes two distinct rows. `chargeAttempt` passes the attempt's key and a **second key** to `Charger.Charge`. When the attempt's key and its typed identifier are equal (an unknown identifier typed in its matched form), the second key is the shadow key, `policy.AccountKey(identity.DummySubject(matched))`; otherwise it is the typed identifier, as today.
  - One helper on the attempt computes the second key, and `chargeAttempt` and `recordAttemptFailure` both use it, so the two paths cannot disagree. `passwordAttempt.typed` stays the typed identifier, which the automation challenge reads.
  - Nothing judges, reports or clears a shadow key. Its count ages out with the window, like any other.
  - Known and unknown charges therefore write two rows in one statement, and `Refund` deletes two.
  - The shadow is best effort, as the typed identifier is: a store that cannot hold it still charges the key (`ErrTypedRecordNotStored`).
  - A login that succeeds never has a shadow to clear: an unknown identifier cannot succeed.
  - Where the store offers no `lockout.Charger`, the failure is recorded after the check, as today: in one pair write, or, where the store is no `AttemptPairRecorder` either, in two writes with the shadow key unreported. The observer drops a shadow key on every path, for a consumer's wrapper that hides the unreported write.
- **What stays the same:**
  - `policy.Input.Account` stays empty for an unknown identifier;
  - admin and operator clearing of an identifier, the lockout observer, and `FirstOf` behave as today;
  - consumer policies are not affected.
- **Applies to form login and Basic alike**, through the shared resolver.
- **The in-memory attempt store** holds two entries per unknown identifier instead of one, so a flood of unknown names fills it (100,000 identifiers) at half the volume, about 50,000 names. Since the charge comes first, a full store now **denies** the login of every identifier it does not already hold, correct passwords included, until the flood ages out. This is stated in the store's godoc and the failure modes, with the sizing option.

### D9. A job never joins the request's transaction

`context.WithoutCancel(req)` would carry an ambient transaction into a job. The job's `IssueWithin` would then join a transaction that has committed or rolled back, or one the request goroutine is still using.

- The job's context is `WithoutCancel(req)` wrapped with `storekit.WithoutAmbientTx`, a marker every default store honours: `resolveConn` ignores both `WithTx` and a consumer `TxResolver` under it, and opens its own transaction.
- Other values (log route, tenant, trace) travel as today.
- A consumer's own store that reads an ambient transaction is told, in the `Runner` and `WithIssuanceRunner` godoc, to honour the marker.

### D10. Acceptance is measured, one request at a time and under a flood

- **Store work, in every run.** Parity tests count each dependency call of both classes:
  - for `Recover`: limiter and code-store calls, in order;
  - for login, form and Basic: the charge, fail and refund calls in order, and the rows written and deleted;
  - for the loaders: statements per load.
- **A new baseline before any code changes.** The figures of 2026-12-03 predate the charge-first lockout and recovery limit, so the harness is run unmodified at the starting commit, and its table is recorded beside the final one.
- **Timing, opt-in** (`SCRTY_TIMING=1`), at the end, in both environments:
  - **A/B, one request at a time.** The method is unchanged. The fixtures seed realistic users (two grants and an organization in a group) so D1's decode residue is in the measurement. The path checks are updated. Issuing flows wait on the outbox and on the default pool's `IssuancePending() == 0`.
  - **Flood then canary, undrained.** For a candidate, the harness sends a burst of 500 requests, then times a canary request for an unrelated account and the canary's delivery. It repeats this with the candidate known and unknown, interleaved. This measures D3.
- **Pass:** every flow is not observable in both passes and both environments, with every A/A pass valid.
- **Fail:** a flow still observable is recorded with its gap, its confidence interval and the samples needed, and is put to the owner before archive.

### D11. `Trigger` and `Invite` stay in the foreground (recorded 2026-12-15)

- **Default.** `Resets.Trigger` and `Resets.Invite` do not use the runner, the coalescer or the job bound. They load, judge, issue and hand over the message before returning, as today.
- **Why.**
  - Their caller is the administrator or the consumer's own code, which is told whether the account exists, so there is no enumeration to close.
  - `Trigger` promises an outcome, and that an unqueued message's token is revoked. A background job could keep neither promise.
- **Kept apart from `Request`.** A trigger or an invitation neither starts nor is held back by `Request`'s cooldown, so a flood of the public form cannot block an administrator. `Trigger`'s purpose, `password-reset-admin`, is not counted by `Request`'s `IssueWithin`.
- **After `Resets.Shutdown`** both still work, since they use no runner. They fail as today once the sender is shut down.
- **No override.** A consumer who wants a trigger in the background calls it from a goroutine of their own.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Queue full under a burst | Handled, tested | The same answer; the job dropped; a sampled ERROR with the flow, the type and the queue size |
| A flood for one user | Handled, tested (D3) | One job per user per cooldown; the rest queue nothing; sampled DEBUG |
| The coalescing table is full | Handled, tested | A new user's job is dropped and logged like a full queue |
| A request after shutdown | Handled, tested | The same answer; the job refused; a sampled ERROR |
| The process crashes, or ends without `Shutdown`, with jobs queued | Accepted, documented | The user's code, link or reset never arrives; they request again |
| `QueuedSender` shut down before the managers | Handled (documented order), tested | Drained jobs issue tokens whose mail fails; the godoc states the stop order; a test pins the failure record |
| A job's dependency stalls | Handled, tested | Cut off at the job bound through its context; logged as today |
| A dependency that ignores its context holds a worker | Accepted, documented as `QueuedSender` does | Fewer free workers; further jobs queue, then drop |
| A job panics, or calls `Goexit` | Handled, tested | Recovered, or the worker replaced; an ERROR with the panic's type; later jobs run |
| The consumer's log handler panics inside the pool's recovery | Handled, tested | A guarded handler swallows it, as `QueuedSender` does |
| A job would join the request's transaction | Handled, tested (D9) | It opens its own; tested for `WithTx` and for a `TxResolver` on each default store |
| A consumer `Runner.Run` refuses, panics or blocks | Refusal and panic: handled, tested. Blocking: accepted, documented | Refusal: the same answer and a sampled ERROR. Panic: recovered on the request goroutine. Blocking or inline: the godoc states that it reopens the gap, and the job is still bounded |
| A nil, typed-nil or contradictory runner option; a zero cooldown | Handled, tested | `ErrConfig` at construction |
| Construction fails after the pool would have started | Handled by design (lazy start), tested with goleak | Nothing started, nothing leaks |
| Shutdown with a nil ctx, twice, or racing requests | Handled, tested | `ErrConfig`; idempotent; a job accepted before the close is run by the drain |
| The chain's `Shutdown` with a consumer runner | Handled, tested | Only what the chain built is shut down; then the session signals close |
| A user deactivated or re-addressed between lookup and job | Accepted | The job uses the copied details; a redemption re-checks the account; the window is the queue latency |
| Tests and consumers that read the outbox right after the call | Handled (tasks migrate them) | They wait on the drain, or choose synchronous issuance |
| The one-statement load returns a different record (grant order and ties, null organization, missing group, times, many grants) | Handled, tested | The conformance suite's load cases run on all three stores, plus cases for each, and a non-UTC session time zone |
| A dummy passes a check (a stub, a corrupt store) | Handled, tested | Refused with `ErrRefused` by the guard; nothing spent; the user charge kept |
| A dummy's user charge is refunded where a known user's is kept, or the reverse | Handled, tested (D7) | `rejectProof` and `settle` run unchanged for both; the parity test counts `Charge` and `Refund` |
| The user load fails for one name and not another (a partial outage) | Accepted, documented | The same answer as for an unknown user; it returns sooner, since only an unknown user runs the dummy path. Nobody but the store decides which names fail |
| The shadow row outlives a refunded charge | Handled, tested (D8) | `Refund` deletes every row the charge wrote |
| The charge and the record-after fallback write different second keys | Handled by design (one helper), tested on both paths | The same two keys |
| The one-statement load drops `email_changed_at` | Handled, tested (2.2) | The reset cool-down still holds |
| A trigger is held back by, or starts, `Request`'s cooldown | Handled by design, tested (D11) | The trigger queues its message and reports its outcome |
| A dummy reaches an event, log, notification or issuance | Handled, tested | `IsDummySubject` guards; the tests assert no record names it |
| A consumer reference in the reserved dummy form | Accepted, documented | Unsupported; aiming a hash at one is computationally infeasible |
| Unknown names fill the in-memory recovery limiters or the attempt store | Accepted, documented, sized | New keys refused when full, which for login means 403 for every identifier not already held, at about 50,000 unknown names instead of 100,000; per-source guards bound the rate; durable stores unaffected; godoc gives sizing |
| Case folding where Go and the database disagree (non-ASCII, some collations) | Accepted, documented (D6) | Such variants of an unknown email do not share a budget; `MatchForms` fixes it for a consumer who needs it |
| Unknown email identifiers' counts recorded before the upgrade under their typed case | Accepted (Migration) | They age out within the window |
| A consumer loader whose found and not-found costs differ | Accepted, documented (D1) | The gap stays for that consumer |
| Synchronous consumer hooks that see the class: the `RecoveryStarted` event carries a user only for a known account; the observer is told an account key only for one | Accepted, documented | A sink or observer whose cost depends on that reopens the gap; the godoc's residue list names both |
| Remaining foreground differences: the enqueue, the coalescing lookup, grant JSON decode | Accepted, measured (D10) | Sub-microsecond to microseconds; an observable flow goes to the owner |

## Risks / Trade-offs

- [A 202 no longer means the token exists, and a crash loses queued jobs] → Stated in the godoc and CHANGELOG. The port does not claim durability.
- [The cooldown drops a legitimate quick second request] → The first message is on its way, and the cooldown is configurable.
- [The magic-link source guard throttles a NAT-shared source] → Same default and override as reset and recovery start.
- [The harness may still find a flow observable] → D10 makes that a recorded result put to the owner.

## Migration Plan

- **Stop sequence:** the HTTP server, then `Chain.Shutdown`, `Resets.Shutdown` and `Links.Shutdown`, then the `QueuedSender`. A consumer who passes one runner of their own shuts it down after the managers.
- **Tests** that assert delivery right after the call wait for the drain, or opt into synchronous issuance.
- **Magic-link request endpoints** are now rate-limited per source. A consumer who needs more allowance replaces the limiter.
- **No schema migration.** D1 changes queries only. Unknown-email lockout counts under typed case age out within the window.
- **Rollback** is a revert. Shadow rows age out with their own `retain_until`.

## References

### Researched (accessed 2026-12-03)

- **The decision (D2, D7, D8).**
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): a consistent response time "could be achieved by using asynchronous calls or by making sure that the same logic is followed".
  - [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): a login that goes through the same process whatever the user or the password.
- **Practice (D2, D7).**
  - [Drupal issue 3316209](https://www.drupal.org/node/3316209): proposes answering before the mail is sent, or running the reset on a fake user. Search snippet only, so **unverified**.
  - [Auth0 community thread on a reset timing side channel](https://community.auth0.com/t/password-reset-endpoint-leaks-account-existence-via-timing-side-channel/202325): a gap reported even with queued mail, from work done before queuing. One user's report, **unverified**. It is why D1 also equalises the lookup.
  - [keycloak-user mailing list, October 2017](https://lists.jboss.org/pipermail/keycloak-user/2017-October/012064.html): login timing revealing valid usernames despite brute-force detection. Search snippet only, **unverified**.
  - [Red Hat build of Keycloak, mitigating security threats](https://docs.redhat.com/en/documentation/red_hat_build_of_keycloak/26.0/html/server_administration_guide/mitigating_security_threats): lockout answered as a generic failure, and the denial-of-service trade-off of lockout (D3, D8).
- **The audits.** Three adversarial reviews of this change's documents, 2026-12-03: threat model, facts and spec conflicts, failure modes. D3, D5, D8's design, D9 and D10's flood pass came out of them.

### Primary documentation

- **The requirement.** [ASVS 5.0.0 V6.3.8](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x15-V6-Authentication.md): no deducing valid users from response times.
- **Measurability (D10).** [Crosby, Wallach, Riedi, "Opportunities and limits of remote timing attacks", ACM TISSEC 12(3), 2009](https://www.cs.rice.edu/~dwallach/pub/crosby-timing2009.pdf).
- **D1.** [PostgreSQL 18 aggregate functions, `json_agg` with `ORDER BY`](https://www.postgresql.org/docs/18/functions-aggregate.html).
- **D2, D9.** [Go `context.WithoutCancel`](https://pkg.go.dev/context#WithoutCancel).
- **The measurements and the flows' current behaviour.** Reasoned from scrty's own settled specs and the archived `enumeration-timing-measurement` design.
- **The 2026-12-15 refresh (D7, D8, D11).** Reasoned from scrty's own settled specs and code, and the archived `security-sweep-fixes` and `admin-password-reset-trigger` designs. No outside source was consulted.
