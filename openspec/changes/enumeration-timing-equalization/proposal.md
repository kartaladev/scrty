# Proposal

> **Status: deferred** (decided 2026-12-03) until `admin-endpoints` is released. It was archived on 2026-12-08, after v0.7.0, so the next release carries it.
>
> **Refreshed on 2026-12-15** against main at `69e09f4f`. Folded in: `admin-password-reset-trigger` (D11), and `security-sweep-fixes`, which charges the lockout and the recovery limit before any proof is checked (D7, D8). Still conditional: if `admin-delegation` lands first, the scoped single-user load it adds is equalized like the other lookups.

## Why

`enumeration-timing-measurement` (archived 2026-12-03) measured five flows against the default PostgreSQL stores. In every flow, response time tells a known account from an unknown one, and 1 to 319 samples resolve the gap, within the default limits' budget. The owner decided the fix on 2026-12-03:

- the issuing flows move to **asynchronous issuance**;
- `Recover` and password login take **the same logic path** for an unknown subject, against a deterministic dummy subject.

This change implements that decision. Reading the code for it found one more gap the decision did not name: the default stores' user lookup itself costs 2 queries for a found user (the user row, then its grants) and 1 for a missing one. Left alone, that one round trip would still separate the classes in all five flows, because every flow looks the user up in the foreground. The owner chose, on 2026-12-03, to close it in the stores.

## What Changes

- **The default identity stores load a user in one round trip, found or not.** `sqlstore`, `pgxstore` and `gormstore` read the user row, its grants and its organization in a single statement. The identity-model loader contract says that a consumer's loader whose found and not-found costs differ reopens the timing gap in every flow that looks a user up.
- **Background issuance, a new shared mechanism.**
  - Recovery `Start`, password reset `Request` and magic-link `Request` do the lookup in the foreground. The work only a known account does is handed to a bounded background runner, and the request returns without waiting. That work is the consumer's checks, the contact resolution, the bounded token insert and the send.
  - By default each manager owns a worker pool, started lazily on its first job: 2 workers, a queue of 256 jobs, and a 30-second bound on each job.
  - A refused job is dropped and logged through the chain's refusal sampling.
  - A job never joins the request's store transaction.
  - A consumer can pass a runner of their own (shared, not durable) through a small port, and receives each job already detached and bounded.
  - **Per-user coalescing** queues no job for a user who has one pending or had one within a cooldown (60 s by default). A flood of requests for one account therefore costs one job a minute, and cannot be felt through load or dropped mail.
  - **BREAKING:** `recovery.Recoverer`, `passwordreset.Resets` and `magiclink.Links` gain `Shutdown(ctx)`, and `httpsec.Chain` gains `Shutdown(ctx)`, which also closes its session signals. A process that ends without them loses queued jobs. The documented stop order is: server, then chain and managers, then sender.
  - **BREAKING:** a request's token and message no longer exist when the call returns. `WithSynchronousIssuance()` restores that, and its documentation states that response time then reveals which accounts exist.
- **`Resets.Trigger` and `Resets.Invite` stay in the foreground.** They answer an administrator, who may know that the account exists, and they report an outcome a background job could not. They use no runner, no cooldown and no shutdown.
- **The magic-link request endpoint is limited per source**, 10 per hour by default, like reset and recovery start. This is **BREAKING** for a consumer who relied on unlimited requests.
- **The same logic path for `Recover` and login.**
  - An unknown, inactive or reference-less username in `Recover` charges the user limit and runs the code checks against a dummy subject, keeps that charge as a known user's wrong code does, and is refused as before. It can never succeed.
  - The dummy subject is SHA-256 of a fixed scrty domain string and the identifier's **matched form**: the username exactly and the email lowercased, as the default stores match them; a loader can declare its own. It is the same on every replica, needs no configuration, is recognisable through an exported predicate, and never appears as a user.
  - A login for an unknown identifier charges the lockout with two failure rows in its one write, as a known user's does, and a refund gives both back. The second row goes under a shadow key that nothing reads. The charge rule, the observer, operator clearing and policy inputs are unchanged.
  - An unknown identifier is counted under its matched form, so case variants of an unknown email share one budget, as a known account's do. Counts recorded before the upgrade under other case variants age out within the window.
- **Acceptance by measurement.** The `test/timing` harness is rerun in both environments, with realistic users. It runs one request at a time and also floods a candidate, then times a canary. Every flow must read as not observable. Any residue is recorded in `design.md` with the samples it needs, and put to the owner.

## Capabilities

### New Capabilities

- `background-issuance`: the bounded runner the issuing flows hand their known-only work to: defaults and lazy start, per-user coalescing, sampled refusals, detachment from the request's cancellation and transaction, panic containment, draining on shutdown (the managers' and the chain's), the consumer's runner port, and the synchronous opt-out.

### Modified Capabilities

- `account-recovery`: `Start` returns before its known-only work runs; `Recover` runs the same steps for an unknown, inactive or reference-less username against a dummy subject.
- `password-reset`: "Response time does not reveal whether an account exists" now covers the issuance as well as delivery. `Request` returns before its known-only work runs. The trigger and invitations stay in the foreground.
- `magic-link`: `Request` returns before its known-only work runs, with the binding nonce kept in the foreground; request endpoints are limited per source.
- `security-policy`: an unknown identifier is counted under its matched form, and its charge writes two rows like a known one's.
- `default-identity-store`: a load makes one statement whether the user is found or not.
- `identity-model`: the opaque-reference rule carves out the reserved dummy form; matched forms; the dummy subject; the loaders' equal-cost expectation.

## Impact

- **Code:**
  - a new package `background`, and its use in `recovery`, `authenticate/passwordreset` and `authenticate/magiclink`;
  - `httpsec`: the chain's `Shutdown`, the magic-link request guard, and the login shadow key, in the lockout charge and in the record-after fallback, and the matched-form key;
  - `recovery/recover.go` for the dummy subject;
  - `identity` for the dummy subject and matched forms;
  - `internal/storekit` and the three stores, for the load query and the no-ambient-transaction marker;
  - `policy/lockout` for the observer's guard and the in-memory store's capacity godoc. The charge port is unchanged.
- **Tests:** unit and conformance tests that assert a message or token right after `Start` or `Request` returns either wait for the drain or use `WithSynchronousIssuance()`. Lane-by-lane lists are in plans.md.
- **Wiring:** consumers add `Shutdown` calls in the documented order. A consumer of magic links with a high request rate per source replaces the request limiter.
- **Docs:** CHANGELOG `### Security` and `### BREAKING`. The timing godoc in recovery, password reset and magic link is rewritten from "stated rather than closed" to what now holds and what residue remains.
- **Dependencies:** none new.
