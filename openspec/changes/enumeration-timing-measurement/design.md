# Design

## Context

- **Where the gaps are, as each package's godoc states.**
  - Recovery `Start` (`recovery/start.go:54-57`): the address resolution and the bounded token insert run only for a username that resolves. Both classes read the store to look the username up.
  - Recovery `Recover` (`recovery/recover.go:56-64`): for a known username, the per-user limiter and the saved-code and issued-code lookups.
  - Password reset `Request`: the `# Timing` section of `authenticate/passwordreset/doc.go`.
  - Magic-link issue: `authenticate/magiclink` ("What the uniform result does not close").
  - Password login: the decoy equalises the hash work, as the authentication spec requires ("identical in status, timing and the work spent"), but a known user's failure is also recorded in the per-user failure and lockout stores.
- **What is already uniform.**
  - Every flow answers the same on every branch.
  - Delivery is non-blocking. The settled requirements refuse a blocking sender unless the consumer opts in.
  - Events are emitted for both classes.
- **The handlers call these synchronously** (`httpsec/recovery.go:852`, `httpsec/magiclink.go:377`, `httpsec/password_reset.go:257`). "Detached" in the password-reset doc is `detach.Bounded` on the same goroutine, not a background goroutine. The handler adds only work common to both classes (source guard, event, write), so measuring the library entry points is representative.
- **Per-user limits change the path.** Recovery issues at most 5 codes (`recovery/recoverer.go:44`), password reset 3 per hour (`authenticate/passwordreset/passwordreset.go:32`), magic links 5 (`authenticate/magiclink/links.go:30`); past the limit, `InsertWithin` (`store/sqlstore/onetime.go:138`) locks and counts but does not insert, and nothing is sent. Recovery's `Recover` refuses a known user early after 5 failures per 15 minutes (`recovery/recoverer.go:47-48`). The recovery user limiter defaults to an in-memory limiter (`recovery/recoverer.go:377`); production shares one through the store.
- **The test database is not durable.** The test PostgreSQL runs with `fsync=off`, `synchronous_commit=off` and data on tmpfs (`test/testutils_pgserver.go:317-322`, `test/testutils.go:549`). A commit's real cost is absent, so a known class that commits is measured faster than in production.
- **The settled requirement's name says more than it covers.** password-reset's "Response time does not reveal whether an account exists" covers delivery only. The measurement shows whether that name holds for the rest.

## Goals / Non-Goals

**Goals:**
- Numbers good enough to choose between dummy work, a floor, and acceptance, per flow.

**Non-Goals:**
- **Any fix.** It is a separate change, decided with the numbers.
- **The HTTP layer.** Its added work is common to both classes; one endpoint-level cross-check for one flow confirms it (D1).

## Decisions

### D1. Harness shape

- **Where.** A package `test/timing` in the `test` module, using the existing PostgreSQL helper (`use-testcontainers`). It uses no mocks, since an in-memory store would have no round trip to measure.
- **Gate.** Each PostgreSQL measurement test calls `t.Skip` unless `SCRTY_TIMING=1`, before it starts any container. The statistics helper's tests run ungated, on synthetic data, so the helper cannot rot.
- **Flows (five).**
  - recovery `Start`;
  - recovery `Recover` with a wrong code, against a fixture that enrols saved codes and an issued code, so the wrong-code branch is the one reached;
  - password reset `Request`;
  - magic-link issue;
  - password login with a wrong password, through the authenticator with its decoy and the production attempt and lockout stores.
- **Production wiring.** The production stores, and production-shaped limiters: the recovery user limiter from `WithUserLimiterFactory` backed by PostgreSQL, not the in-memory default. A `QueuedSender`-style non-blocking sender whose inner sender is instant, so its queue never fills.
- **Limits.** The harness raises, in its own wiring only, `WithIssuanceLimit` (password reset, magic link), `WithIssuedCodeLimit` and `WithUserLimiter` (recovery), and the login lockout threshold, so that no known call crosses a limit. It also asserts per call that the intended path ran: one message in the sender for each known call, none for an unknown one, and no refusal. A disagreement fails the run, naming the flow.
- **Known and unknown subjects.**
  - It seeds at least as many known users as known samples, each used once, and a table of 100 000 users, so index probes cost what they cost on a real table.
  - Each unknown call uses a fresh identifier that resolves to nobody.
- **Sampling.**
  - At least 2,000 calls per class per flow, after 200 warm-up calls, with `runtime.GC()` before each flow.
  - Calls go in pairs, one per class, in a randomised order within each pair, with a short settle gap between calls so a queued sender's work does not land in the next call's window.
  - The harness reports timing against sample index, to show drift.
  - It runs without `-race` and with `GOMAXPROCS` fixed; the record states the host OS, since Docker Desktop on macOS adds a VM port-forward.
- **Statistic.**
  - The primary statistic is the p10 difference between classes (known minus unknown). p5 is reported beside it.
  - The confidence interval is a 1,000-resample **paired block bootstrap** over the call pairs, so the pairing that alternation creates is kept.
  - **Observable** means the CI's lower bound is above zero. The within-class spread (p25−p5 of the known class) is reported as context only.
  - The **self-comparison** splits the known class into random halves and must come out not observable; a run where it does not is invalid. One split alone is a one-sided 95% check, so it would void about one valid run in 40 by chance. The self-check therefore runs five shuffles and voids the run only when a majority come out observable.
  - With five flows and two environments, each verdict is read at the 95% level and the record says so; nothing is aggregated across flows.
- **Attacker's budget, not a fixed threshold.**
  - For each flow it reports the noise standard deviation and an estimate of the samples needed to resolve the gap, roughly `(sd / gap)²`.
  - It states the samples the default limits let an attacker take per candidate and per source, from the per-user issuance limits and the `httpsec` per-source guards (`httpsec/recovery.go:826`).
  - Crosby et al.'s 15–100 µs is reported as a reference for what is resolvable with tens of thousands of samples, not as a cut-off.
- **Two environments:**
  - (a) the container as the helper starts it;
  - (b) 1 ms ± 0.2 ms added to every store round trip by a delaying `DialContext` in the harness's own connection setup. This is the realistic case: latency amplifies only the class that makes extra round trips.
- **Where login is measured.** The login sequence (resolve, lockout pre-check, password check with the decoy, failure record) runs only in `httpsec`'s form login, so the login flow is timed at that handler, called in process. Its extra handler work is common to both classes.
- **Source guards.** The `httpsec` per-source guards stay at their defaults, and each call comes from a fresh client address, so no source is throttled. Both classes pay the same guard cost.
- **Cross-check.** For one flow (password reset), the harness also measures the `httpsec` endpoint over a loopback connection, to confirm the handler adds no class-dependent work.
- **Default and override:** none. This is a test-only harness and changes no library behaviour.

### D2. Recording and decision

- The main session runs the harness and pastes the summary table into **Measurements** below, with the machine, host OS, Go version and PostgreSQL image (`test-scope.md`: the main session reads and judges output).
- The table states that every gap is a **lower bound**: the test database does not commit durably, so production gaps are at least as large.
- Then it puts the decision to the owner, with the options and their failure modes as researched (see References), applied across every flow found observable.

## Measurements

**Environment:**
- Apple M4 Pro, darwin/arm64, go1.27.4, `GOMAXPROCS` 4, race detector off.
- PostgreSQL 18.6 (alpine), run by Docker Desktop's Linux VM and reached through its port-forward.
- Run on 2026-12-03 with `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/` in `test`. The run took 400 s.
- A `SELECT 1` round trip took 137 µs in (a) and 1.07 ms in (b).

**Lower bounds.** Every gap below is a lower bound. The test database runs without durable commits (`fsync=off`, tmpfs), the 100 000-user table fits in memory, and each user row is minimal. Each of these makes the known path cheaper than in production.

**Reading the table.** Each verdict is read alone, at the 95% level; nothing is aggregated across flows.

**Results.** Known minus unknown, 2,000 pairs per row, in µs:

| Flow | Env | Known p10 | Unknown p10 | p10 diff | p5 diff | 95% CI | Noise SD | Samples needed | Observable | Self-check |
|---|---|---|---|---|---|---|---|---|---|---|
| recovery `Start` | a | 1049.0 | 157.5 | 891.4 | 875.7 | [883.6, 896.4] | 1463.7 | 3 | yes | 0/5 |
| recovery `Recover` (wrong code) | a | 1477.3 | 150.1 | 1327.1 | 1247.3 | [1259.6, 1368.4] | 186.9 | 1 | yes | 0/5 |
| password reset `Request` | a | 1065.2 | 162.8 | 902.4 | 891.5 | [896.9, 909.4] | 235.4 | 1 | yes | 0/5 |
| password reset (HTTP endpoint) | a | 1731.6 | 828.5 | 903.0 | 894.7 | [898.4, 906.4] | 142.7 | 1 | yes | 0/5 |
| magic-link issue | a | 1036.4 | 157.1 | 879.3 | 814.0 | [844.4, 895.4] | 241.8 | 1 | yes | 1/5 |
| password login (wrong password) | a | 11065.1 | 10736.5 | 328.6 | 137.1 | [243.2, 400.3] | 1513.5 | 22 | yes | 0/5 |
| recovery `Start` | b | 10490.5 | 1398.4 | 9092.1 | 8913.7 | [9032.9, 9154.7] | 889.1 | 1 | yes | 0/5 |
| recovery `Recover` (wrong code) | b | 14501.1 | 1375.9 | 13125.2 | 12784.1 | [12819.8, 13537.6] | 3193.0 | 1 | yes | 0/5 |
| password reset `Request` | b | 9564.3 | 1259.8 | 8304.5 | 8211.7 | [8267.7, 8344.7] | 1442.7 | 1 | yes | 0/5 |
| magic-link issue | b | 9641.9 | 1287.1 | 8354.8 | 8181.1 | [8264.2, 8458.8] | 2109.2 | 1 | yes | 0/5 |
| password login (wrong password) | b | 23525.8 | 22035.9 | 1489.9 | 1519.3 | [1406.2, 1600.4] | 6288.2 | 18 | yes | 1/5 |

- **Self-check:** the number of shuffles, of five, that came out observable. No run was voided.
- **Where the gaps come from.** Each gap, divided by the round-trip cost, gives about the same count of extra store round trips in both environments:

  | Flow | Extra round trips |
  |---|---|
  | Issuing flows | 6–7 |
  | `Recover` | about 10 |
  | Login | about 1 |

  So the gaps are store round trips that only the known path makes, and they grow with store latency.
- **The handler adds nothing class-dependent.** The HTTP endpoint's gap matches the library's (903.0 against 902.4 µs).
- **A first run gave the same verdicts.** Every flow was observable there too, with gaps within about 10% of these.

**Attacker's budget.** From the library defaults:

| Flow | Samples per candidate | Samples per source |
|---|---|---|
| recovery `Start` | 5/h while codes are issued; unlimited on the limit-reached path | 10/h |
| recovery `Recover` | 5 per 15 min, then refused after the lookup and the limiter | 10 refusals per 15 min |
| password reset `Request` | 3/h while tokens are issued; unlimited on the limit-reached path | 10/h |
| magic-link issue | 5/h while links are issued; unlimited on the limit-reached path | none: the endpoint has no source guard |
| password login | about 34 per 24 h (5 free, then waits from 30 s to 1 h, ceiling 100) | 50 per 15 min |

**Verdict.** Every flow is observable in both environments:
- The issuing flows and `Recover` resolve in 1 to 3 samples.
- Login resolves in about 22 samples on loopback and 18 with 1 ms of store latency. Both are within its budget of about 34 per candidate per day.
- Past an issuance limit, the known path still makes extra round trips (the lookup and the locked count), so an attacker's samples there are not capped.

Crosby et al. resolve 15–100 µs over the Internet with tens of thousands of samples. Every gap here is larger, and needs far fewer.

## Decision

Taken by the owner on 2026-12-03, after the measurements below showed every flow observable. A follow-up change implements it; this change does not.

- **Issuing flows** (recovery `Start`, password reset `Request`, magic-link issue): **asynchronous issuance.**
  - Both classes do the same lookup, then return.
  - The work only a known account does runs in bounded background work that the response does not wait for: the consumer's checks, the address resolution, the bounded token insert and the enqueueing of delivery.
  - Rejected:
    - dummy round trips, which drift from the real path and give an attacker a lever on store load;
    - a response floor, which holds connections and leaks on its slow tail.
  - Costs the follow-up must design for:
    - a bounded queue with a drain on shutdown;
    - a request lost when the process crashes after the response;
    - a full queue drops the job and logs it.
- **Synchronous flows** (recovery `Recover` with a wrong code, password login with a wrong password): **the same logic path.**
  - For an unknown subject, the flow runs the same limiter, check and failure-record steps against a deterministic dummy subject, so the store work matches the known path.
  - Costs:
    - store rows and load for unknown names;
    - keeping the two paths aligned, which the harness in this change can check.
- **Every gap is unbounded in practice.** Past a per-user issuance limit, the known path still does the lookup and the locked count, so the per-candidate budgets in Measurements are not caps on an attacker's samples.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The measurement runs in CI and slows it | Handled, tested (1.1) | Skipped unless `SCRTY_TIMING=1`, before any container starts |
| The statistics helper rots because its tests never run | Handled (1.2) | Its tests run ungated on synthetic data |
| A known call crosses a per-user limit and takes the limit-reached path | Handled, tested (1.1) | Limits raised in the harness wiring; the per-call path check fails the run |
| One known user accumulates rows and drifts | Handled (1.1) | Each known user is used once; drift is reported by sample index |
| A flow errors for one class (a store error) | Handled, tested (1.1, ungated on stub flows) | The run fails and names the flow; no error is recorded as a sample |
| Fewer than 2,000 valid samples in a class | Handled by construction (1.1) | The loop returns exactly the measured pairs or an error naming the flow and class, so a short class never reaches the statistics. The error paths are tested on stub flows |
| Queued delivery from a known call lands in the next call's window | Handled (1.1) | Randomised order within pairs and a settle gap |
| The test database's commit cost is absent | Accepted, stated in Measurements | Gaps are reported as lower bounds |
| Noise from a shared machine or a macOS VM | Accepted, stated in Measurements | Results are tagged with the environment; an invalid self-comparison voids the run |
| The self-comparison comes out observable by chance on a valid run | Handled, tested (1.2) | Five shuffles, voided only on a majority; one alone would void about 1 run in 40 |
| Latency injection fails, or adds no latency | Handled (1.1) | Environment (b) fails with the reason. A skip would let a run without latency pass as complete |
| A known login subject fails to resolve and is measured as unknown | Handled, tested (1.1) | The path check counts the failures recorded: two keys for a known subject, one for an unknown |
| The run outlives `go test`'s default timeout | Handled (1.1) | The run states `-timeout 60m`, and fails early when the test deadline is too short |

## Risks / Trade-offs

- [Local measurements understate production gaps] → Gaps are reported as lower bounds, and the decision weighs the samples needed against the attacker's budget, not a single figure.

## Migration Plan

None.

## References

### Researched (accessed 2026-12-02)

- **The requirement.** [ASVS 5.0.0 V6.3.8](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x15-V6-Authentication.md), Level 3: no deducing valid users from response times, including in forgot-password flows.
- **Consistent response time.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
- **The same logic path.** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html).
- **D1, statistic and budget.** [Crosby, Wallach, Riedi, "Opportunities and limits of remote timing attacks", ACM TISSEC 12(3), 2009](https://www.cs.rice.edu/~dwallach/pub/crosby-timing2009.pdf): 15–100 µs over the Internet and about 100 ns on a LAN, each with tens of thousands of samples (13 000–68 000 per host per timing); low-percentile filters; the recommendation to keep differences to a few microseconds.
- **The decision.** Re-read on 2026-12-03:
  - [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html): a consistent response time "could be achieved by using asynchronous calls or by making sure that the same logic is followed, instead of using a quick exit method". This supports asynchronous issuance.
  - [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html): a login that "will go through the same process no matter what the user or the password is". This supports the same logic path for the synchronous flows.
- **Practice.**
  - [Ory Kratos account recovery](https://www.ory.com/docs/kratos/self-service/flows/account-recovery-password-reset): search snippet only, so **unverified**.
  - [Django ticket #20760](https://code.djangoproject.com/ticket/20760): dummy hashing for unknown users. Search snippet only, so **unverified**.

### Primary documentation

- **The flows and their documented gaps.** Reasoned from scrty's own settled specs (`account-recovery`, `password-reset`, `magic-link`, `authentication`).
