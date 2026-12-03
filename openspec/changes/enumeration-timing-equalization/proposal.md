# Proposal

## Why

`enumeration-timing-measurement` (archived 2026-12-03) measured five flows against the default PostgreSQL stores. In every flow, response time tells a known account from an unknown one, and 1 to 319 samples resolve the gap, within the default limits' budget. The owner decided the fix on 2026-12-03:

- the issuing flows move to **asynchronous issuance**;
- `Recover` and password login take **the same logic path** for an unknown subject, against a deterministic dummy subject.

This change implements that decision. Reading the code for it found one more gap the decision did not name: the default stores' user lookup itself costs 2 queries for a found user (the user row, then its grants) and 1 for a missing one. Left alone, that one round trip would still separate the classes in all five flows, because every flow looks the user up in the foreground. The owner chose, on 2026-12-03, to close it in the stores.

## What Changes

- **The default identity stores load a user in one round trip, found or not.** `sqlstore`, `pgxstore` and `gormstore` read the user row, its grants and its organization in a single statement. The identity-model loader contract says that a consumer's loader whose found and not-found costs differ reopens the timing gap in every flow that looks a user up.
- **Background issuance, a new shared mechanism.**
  - Recovery `Start`, password reset `Request` and magic-link `Request` do the lookup in the foreground, then hand the work only a known account does to a bounded background runner, and return without waiting for it. That work is the consumer's checks, the contact resolution, the bounded token insert and the send.
  - By default each component starts its own worker pool when it is built: 2 workers, a queue of 256 jobs and a 30-second bound on each job. A full queue drops the job and logs at ERROR. A consumer can pass a runner of their own (shared, or durable) through a small port.
  - **BREAKING:** `recovery.Recoverer`, `passwordreset.Resets` and `magiclink.Links` gain `Shutdown(ctx)`, which drains the queue. A process that ends without calling it loses the jobs still queued, as with `notify.QueuedSender`.
  - **BREAKING:** a request's message is no longer queued by the time the call returns. `WithSynchronousIssuance()` restores that, and its documentation states that response time then reveals which accounts exist.
- **The same logic path for `Recover` and login.**
  - An unknown, inactive or reference-less username in `Recover` runs the user-limiter check, the code checks and the failure record against a dummy subject, and is refused as before. It can never succeed.
  - A password login whose identifier resolves to no user is judged and recorded under a dummy account. Both classes then record a failure as two rows in the one pair write, and lock, hold and clear on the same terms.
  - The dummy subject is SHA-256 of a fixed scrty domain string and the submitted identifier, with a reserved prefix. It is the same on every replica, needs no configuration, and is recognisable through an exported predicate. It never appears in an event, an observer report, a policy decision's account or a log record as a user.
  - **BREAKING (stored data):** for an unknown identifier, the lockout key moves from the identifier as typed to the dummy account key. Counts recorded before the upgrade under typed identifiers of unknown names age out within the lockout window.
- **Acceptance by measurement.** The `test/timing` harness is rerun in both environments. Every flow must read as not observable. Any residue is recorded in `design.md` with the samples it needs, and put to the owner.

## Capabilities

### New Capabilities

- `background-issuance`: the bounded runner the issuing flows hand their known-only work to. It covers the defaults, the full-queue drop, draining on shutdown, the consumer's replacement port, job context and timeout, and panic containment.

### Modified Capabilities

- `account-recovery`: `Start` returns before its known-only work runs; `Recover` runs the same steps for an unknown, inactive or reference-less username against a dummy subject.
- `password-reset`: `Request` returns before its known-only work runs. "Response time does not reveal whether an account exists" now covers the lookup and the issuance, not only delivery.
- `magic-link`: `Request` returns before its known-only work runs; the binding nonce stays in the foreground.
- `security-policy`: an identifier that resolves to no user is counted under a dummy account derived from it, not under the identifier as presented. The observer still reports the identifier as submitted.
- `default-identity-store`: a load makes one store round trip whether the user is found or not.
- `identity-model`: the user-loader and email-loader contracts state the equal-cost expectation and what a loader that breaks it costs.

## Impact

- **Code:**
  - a new package for the runner, and its use in `recovery`, `authenticate/passwordreset` and `authenticate/magiclink`;
  - `recovery/recover.go`, `httpsec/login.go` and `policy` for the dummy subject;
  - an exported dummy-subject predicate in `identity`;
  - the three stores' load query in `internal/pgschema`, `store/sqlstore`, `store/pgxstore` and `store/gormstore`.
- **Tests:** unit and conformance tests that assert a message or token right after `Start` or `Request` returns either wait for the runner or use `WithSynchronousIssuance()`. The main ones are `recovery/start_test.go`, `authenticate/passwordreset/request_test.go`, `authenticate/magiclink/links_test.go`, `test/httpsecconformance/password_reset_scenarios.go` and `recovery_scenarios.go`.
- **Wiring:** a consumer adds three `Shutdown` calls to their stop sequence, or supplies one runner they shut down themselves.
- **Docs:** CHANGELOG `### Security` and `### BREAKING`. The `# Timing` godoc sections in recovery, password reset and magic link are rewritten from "stated rather than closed" to what now holds.
- **Dependencies:** none new.
