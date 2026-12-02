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
  - **Observable** means the CI's lower bound is above zero: a one-sided test at the 97.5% level. The within-class spread (p25−p5 of the known class) is reported as context only.
  - The **A/A pass** validates each flow's measurement under the run's real noise.
    - After the A/B pass, the flow runs a second pass of at least 2,000 pairs, alternated and timed the same way, whose two sides are both known calls, each on a fresh known user.
    - Classified like the A/B pass. The run is invalid when its CI excludes zero, in either direction, **and** its p10 gap is at least 10% of the flow's A/B p10 gap.
    - That is drift, ordering or noise large enough to explain a material part of the measured gap, which a shuffled split of one class cannot show.
    - The 10% bar is there because 11 A/A checks at a two-sided 95% level would void about 43% of clean runs by chance. A first run under the plain rule was voided by an HTTP-row A/A gap of 15 µs, against a 904 µs A/B gap. A voided run is rerun, not recorded.
    - It replaces the five-shuffle self-check, which an earlier review showed cannot detect drift.
  - With five flows and two environments, each verdict is read alone and the record says so; nothing is aggregated across flows.
  - **A call that errors inside the library is not a sample.** The flows log store errors and still answer uniformly, so the harness installs a logger on every wired component. It fails the run, naming the flow:
    - on any record at Error level;
    - on the library's dependency-failure records logged at Warn (an allowlist).

    The failure message keeps only the library's type-only attributes (`flow`, `reason`, `error_type`), and says that a record can belong to the previous call: a refusal-mode limiter whose last write failed answers the next check from its open breaker. The login key count counts a recorded failure only when the store accepted it.
  - **Limiter timeout.** The PostgreSQL limiter factory is wired with `WithLimiterOperationTimeout(5 * time.Second)` instead of the 250 ms default. Under environment (b)'s added latency, a tail stall otherwise fails the source guard, as the first full run showed. The guard is common to both classes, and a call under 250 ms runs the same statements either way, so this changes no measured cost; a stall becomes one slow sample, which p10 ignores.
- **Attacker's budget, not a fixed threshold.**
  - For each flow it reports the noise standard deviation, and the samples needed to resolve the p10 gap at the same one-sided 97.5% level. That is `n · (h / gap)²`, where `h` is the half-width of the bootstrap 95% CI from `n` pairs. It is taken from the p10 estimator's own spread, so the gap and the noise are the same statistic. At least 1; unbounded when the gap is not positive.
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

### D3. The OIDC callback reads its query strictly, alike on every adapter

- **The gap** (reproduced, task 5.1). Before the fix, the conformance scenarios `oidc callback refuses an issuer behind a semicolon`, `… an undecodable issuer` and `… a repetition hidden by a malformed pair` failed on net/http and Gin with `expected: 401 actual: 500`, `oidc: code exchange failed`: the callback passed the issuer and repetition checks and went on to redeem the code. `… an issuer after a raw hash` failed on Fiber the same way. Command, in `test`: `go test -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)/oidc_callback_refuses' .`. Two of the adapters read the same malformed pair differently:
  - net/http's `URL.Query()` drops a pair with an invalid percent-escape or a `;` separator, without error;
  - Fiber (fasthttp) keeps it.

  The callback reads `iss` through `Query` and `QueryValues`, so on net/http `?iss=https://evil.example;x` reads as absent. Under `Auto` without the advertised flag, or under `Ignored`, the issuer check then passes where Fiber refuses. The same drop lets `iss=a&iss=%zz` pass the repetition check. This breaks the requirement that every adapter answers alike, and the issuer check's purpose (RFC 9207).
- **Decision** (owner, 2026-12-03): refuse a malformed callback query on every adapter.
  - The callback parses `Request.RawQuery()` itself, with one strict parser in core `httpsec`, right after the unknown-provider check, so an unregistered path is still not found and only registered names are logged: split on `&` only, decode each key and value, and refuse on any undecodable pair, any `;`, or any raw `#`. Fiber's `RawQuery()` returns everything after the first `?` of the request line, because fasthttp cuts the query at a raw `#` while net/http keeps it; without both, `x=#&iss=…` would carry `iss` on net/http and Gin but not on Fiber.
  - The parameters it reads (`code`, `state`, `error`, `iss`) and the repetition check all come from that parse, so every adapter sees the same values.
  - A refusal is `oidc.ErrInvalidState`, like a repeated parameter. It is logged at WARN with the reason `malformed-query` only, never the query, and leaves the flow and its cookie in place.
- **Rejected:** refusing only a malformed `iss`. That leaves the adapters disagreeing on malformed `code`, `state` and `error` pairs.
- **Default and override:** none. A malformed query is never a legitimate authorization response, so refusing it is the safe default with no option to relax (`library-design.md` rule 4). The consumer's own handlers keep their adapter's parsing; only the callback changes.
- **Compatibility.** A callback net/http used to read past is now refused. CHANGELOG `### Security` states it, and corrects the migration snippet that reads `q.Get`/`q.Has`.

### D4. A mistyped issuer-response flag is logged

- **The gap** (reproduced, task 5.3). Before the fix, `TestCallback_MistypedIssuerFlagWarns` failed with `"[]" should have 1 item(s), but has 0`; command: `go test -race -count=1 -run TestCallback_MistypedIssuerFlagWarns ./authenticate/oidc/`. A discovery document whose `authorization_response_iss_parameter_supported` is not a boolean makes every `Auto` callback without `iss` fail as a discovery outage. `issuerResponseAdvertised` returns the error without logging it. It is not a fetch failure, so the cache's warning never fires, and the `httpsec` interceptor leaves outages to the manager. A provider's logins fail with a server error and nothing names the cause.
- **Decision:** the manager logs a WARN where the check meets the wrong type. The record names the provider and the reason `issuer-flag-mistyped`, never the value. It is logged at most once per provider per metadata load, so a run of callbacks against one cached document does not flood the log. The behaviour is unchanged otherwise:
  - the flag is not read as false;
  - discovery and authorization are unaffected;
  - only the `Auto` check of a response without `iss` fails, as an outage.
- **Default and override:** the manager's logger, as for every other manager record. No option.

## Measurements

**Environment:**
- Apple M4 Pro, darwin/arm64, go1.27.4, `GOMAXPROCS` 4, race detector off.
- PostgreSQL 18.6 (alpine), run by Docker Desktop's Linux VM and reached through its port-forward.
- Run on 2026-12-03 with `SCRTY_TIMING=1 go test -count=1 -run TestEnumerationTiming -timeout 60m -v ./timing/` in `test`, at commit `bd1efef6`. The run took 1,057 s and passed.
- A `SELECT 1` round trip took 126 µs in (a) and 1.19 ms in (b).

**Lower bounds.** Every gap below is a lower bound. The test database runs without durable commits (`fsync=off`, `synchronous_commit=off`, `full_page_writes=off`), the 100 000-user table fits in memory, and each user row is minimal. Each of these makes the known path cheaper than in production.

**Reading the table.**
- Each verdict is a one-sided test at the 97.5% level (the lower bound of the 95% CI above zero), read alone; nothing is aggregated across flows or environments.
- "Samples needed" is `n · (h / gap)²`, from the p10 estimator's own CI half-width, at the same level.
- Every A/A pass (known against known) had a CI including zero, so no flow is voided, even without the 10% bar.

**Results.** Known minus unknown, 2,000 pairs per pass, in µs:

| Flow | Env | Known p10 | Unknown p10 | p10 diff | 95% CI | Samples needed | Observable | A/A p10 diff [95% CI] |
|---|---|---|---|---|---|---|---|---|
| recovery `Start` | a | 1044.6 | 142.3 | 902.3 | [880.6, 929.5] | 2 | yes | −5.1 [−13.8, 8.8] |
| recovery `Recover` (wrong code) | a | 1513.4 | 157.4 | 1355.9 | [1277.0, 1384.9] | 4 | yes | 3.0 [−9.1, 7.6] |
| password reset `Request` | a | 1034.0 | 160.5 | 873.5 | [858.8, 890.0] | 1 | yes | 1.4 [−9.6, 8.1] |
| password reset (HTTP endpoint) | a | 1603.4 | 767.7 | 835.8 | [815.2, 851.5] | 1 | yes | 1.0 [−3.8, 8.2] |
| magic-link issue | a | 1033.9 | 158.7 | 875.2 | [853.3, 893.9] | 2 | yes | −1.0 [−5.3, 2.8] |
| password login (wrong password) | a | 11095.8 | 10833.5 | 262.3 | [151.8, 361.1] | 319 | yes | 3.7 [−104.0, 126.1] |
| recovery `Start` | b | 9832.8 | 1324.6 | 8508.1 | [8426.2, 8603.9] | 1 | yes | 15.2 [−75.0, 62.8] |
| recovery `Recover` (wrong code) | b | 15122.1 | 1417.7 | 13704.4 | [13454.6, 13908.7] | 1 | yes | −0.7 [−110.1, 111.6] |
| password reset `Request` | b | 10547.5 | 1444.7 | 9102.8 | [8947.3, 9305.0] | 1 | yes | −11.4 [−96.8, 65.6] |
| magic-link issue | b | 10600.3 | 1470.5 | 9129.9 | [8956.2, 9365.4] | 2 | yes | −37.0 [−120.1, 106.0] |
| password login (wrong password) | b | 24931.3 | 23200.9 | 1730.5 | [1573.7, 1878.9] | 16 | yes | −13.5 [−207.5, 146.6] |

- **Where the gaps come from.** Dividing each gap by the `SELECT 1` round trip gives the extra round trips the known path makes:

  | Flow | Extra round trips (a) | Extra round trips (b) |
  |---|---|---|
  | Issuing flows | 7.0–7.2 | 7.1–7.7 |
  | `Recover` | 10.8 | 11.5 |
  | Login | 2.1 | 1.5 |

  The counts agree across environments to within the noise of a minimum round trip, so the gaps are store round trips made only on the known path, and they grow with store latency.
- **The handler adds nothing class-dependent.** The HTTP endpoint's gap (835.8 µs) is within 5% of the library's (873.5 µs).
- **Earlier runs gave the same verdicts.** Two runs with the earlier statistics, and a run voided by an A/A gap of 15 µs, all showed every flow observable, with gaps within about 15% of these.

**Attacker's budget.** From the library defaults:

| Flow | Samples per candidate | Samples per source |
|---|---|---|
| recovery `Start` | 5/h while codes are issued; unlimited on the limit-reached path | 10/h |
| recovery `Recover` | 5 per 15 min, then refused after the lookup and the limiter | 10 refusals per 15 min |
| password reset `Request` | 3/h while tokens are issued; unlimited on the limit-reached path | 10/h |
| magic-link issue | 5/h while links are issued; unlimited on the limit-reached path | none: the endpoint has no source guard |
| password login | about 34 per 24 h (5 free, then waits from 30 s to 1 h, ceiling 100) | 50 per 15 min |

**Verdict.**
- **The issuing flows and `Recover`** are observable in both environments, and 1 to 4 samples resolve them. That is within the first hour's budget for one candidate.
- **Login** is observable in both environments:
  - on loopback it needs about 319 samples, roughly 10 days of the per-candidate budget;
  - with 1 ms of store latency, the realistic case, it needs about 16, within one day.
- **Past an issuance limit,** the known path still makes extra round trips (the lookup and the locked count), so an attacker's samples there are not capped.

Crosby et al. resolve 15–100 µs over the Internet with tens of thousands of samples. Every gap here is larger.

## Decision

Taken by the owner on 2026-12-03, after the measurements above showed every flow observable. A follow-up change implements it; this change does not.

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
| The measurement runs in CI and slows it | Handled (1.1) | Skipped unless `SCRTY_TIMING=1`, before any container starts |
| The statistics helper rots because its tests never run | Handled (1.2) | Its tests run ungated on synthetic data |
| A known call crosses a per-user limit and takes the limit-reached path | Handled, tested (1.1) | Limits raised in the harness wiring; the per-call path check fails the run |
| One known user accumulates rows and drifts | Handled (1.1) | Each known user is used once; drift is reported by sample index |
| A flow errors for one class (a store error) | Handled, tested (1.1, ungated on stub flows) | The run fails and names the flow; no error is recorded as a sample |
| Fewer than 2,000 valid samples in a class | Handled by construction (1.1) | The loop returns exactly the measured pairs or an error naming the flow and class, so a short class never reaches the statistics. The error paths are tested on stub flows |
| Queued delivery from a known call lands in the next call's window | Handled (1.1) | Randomised order within pairs and a settle gap |
| The test database's commit cost is absent | Accepted, stated in Measurements | Gaps are reported as lower bounds |
| Noise from a shared machine or a macOS VM | Handled (4.1), stated in Measurements | Results are tagged with the environment; an A/A gap that excludes zero and reaches 10% of the A/B gap voids the run |
| Drift or ordering that biases a flow's timing | Handled, tested (4.1, 4.5) | An A/A gap that excludes zero and reaches 10% of the A/B gap voids the run; a void is rerun |
| A clean run voided by chance | Handled (4.5) | The 10% bar stops noise-level A/A gaps from voiding a run; a void that still happens is rerun and not recorded |
| A real bias below 10% of the gap | Accepted | It cannot change a verdict: the gap stays observable with at least 90% of it unexplained by the harness |
| A limiter dependency failure logged at Warn, whose Error lands on the next call | Handled, tested (4.2) | Warn dependency-failure records fail the run too; the message says the record can belong to the previous call |
| A library dependency-failure Warn reworded, so it no longer matches the allowlist | Accepted | The allowlist matches exact text and says so; an Error-level record still fails the run |
| A component the harness cannot give a logger (`recovery.MFAEnrolments`) | Accepted | Not on a measured path; its records go to the default logger |
| A store error inside a flow, answered uniformly | Handled, tested (4.2) | Any Error-level record from a wired component fails the run, naming the flow; a refused failure record is not counted |
| Latency injection fails, or adds no latency | Handled (1.1) | Environment (b) fails with the reason. A skip would let a run without latency pass as complete |
| A known login subject fails to resolve and is measured as unknown | Handled, tested (4.2, ungated) | The path check counts the failures recorded: two keys for a known subject, one for an unknown |
| A callback query with a `;` or an undecodable pair, read differently by each adapter (D3) | Handled, tested (5.1, 5.2) | Refused as an invalid state on every adapter, before any check; the flow and cookie stay; WARN `malformed-query` |
| Consumer middleware on Fiber that calls fasthttp's `Request.RequestURI()`, `String()` or `Write` before the chain, so fasthttp rebuilds the request line already cut at a raw `#` (D3) | Accepted | The adapter cannot recover the lost bytes; `fibersec`'s `RawQuery` godoc states the limit and asks for the chain to run before such middleware. A net/http middleware that rewrites `RawQuery` has the same effect |
| Fiber middleware that rewrites the query through `URI().SetQueryString` without `SetRequestURI` (D3) | Accepted | `RawQuery` reads the request line, so the callback sees the query as sent, not the rewrite; a consumer rewriting a callback query is outside what the callback supports |
| Fiber endpoints other than the callback (authorize, client authentication, device, userinfo) and a raw `#` (D3) | Accepted, tested at the adapter (5.2) | `TestFiberExchange` pins the raw query past a `#`; no endpoint-level Fiber case sends one. Each endpoint parses the same raw query as on net/http, so it is only stricter |
| The cookie during a metadata outage on an error response | Handled, tested at the library (5.3) | `TestAbortFlowNext_DenialDuringMetadataOutage` pins the outage and the kept flow; the handler returns any manager error without clearing the cookie (`providerError`) |
| A raw `#` in the query, which fasthttp treats as a fragment (D3) | Handled, tested (5.2) | Refused as malformed on every adapter; Fiber's raw query is read from the request line |
| A repeated `iss` hidden by a malformed pair (D3) | Handled, tested (5.1, 5.2) | The query is malformed, so it is refused before the repetition check |
| A discovery flag of the wrong type turns `Auto` callbacks without `iss` into outages with no logged cause (D4) | Handled, tested (5.3, 5.4) | The callback still fails as an outage; one WARN per provider per metadata load names the provider and `issuer-flag-mistyped` |
| The parser refuses a legitimate callback | Accepted | A conforming authorization server form-encodes its response (RFC 6749 §4.1.2), so a malformed query never comes from one; the refusal is logged with its reason |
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
- **D3, query parsing** (accessed 2026-12-03).
  - [Go 1.17 release notes, URL query parsing](https://go.dev/doc/go1.17#semicolons): `URL.Query` ignores any setting that contains a semicolon, and `ParseQuery` returns the rest with an error. This is the net/http behaviour behind the gap.
  - [RFC 9207 §2.4](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4): a client MUST reject a response whose `iss` does not match, and one without `iss` from a server that supports it. Reading a sent `iss` as absent defeats both.
- **Practice.**
  - [Ory Kratos account recovery](https://www.ory.com/docs/kratos/self-service/flows/account-recovery-password-reset): search snippet only, so **unverified**.
  - [Django ticket #20760](https://code.djangoproject.com/ticket/20760): dummy hashing for unknown users. Search snippet only, so **unverified**.

### Primary documentation

- **The flows and their documented gaps.** Reasoned from scrty's own settled specs (`account-recovery`, `password-reset`, `magic-link`, `authentication`).
