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
- **Cross-check.** For one flow (password reset), the harness also measures the `httpsec` endpoint over a loopback connection, to confirm the handler adds no class-dependent work.
- **Default and override:** none. This is a test-only harness and changes no library behaviour.

### D2. Recording and decision

- The main session runs the harness and pastes the summary table into **Measurements** below, with the machine, host OS, Go version and PostgreSQL image (`test-scope.md`: the main session reads and judges output).
- The table states that every gap is a **lower bound**: the test database does not commit durably, so production gaps are at least as large.
- Then it puts the decision to the owner, with the options and their failure modes as researched (see References), applied across every flow found observable.

## Measurements

_To be filled by task 2.1._

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The measurement runs in CI and slows it | Handled, tested (1.1) | Skipped unless `SCRTY_TIMING=1`, before any container starts |
| The statistics helper rots because its tests never run | Handled (1.2) | Its tests run ungated on synthetic data |
| A known call crosses a per-user limit and takes the limit-reached path | Handled, tested (1.1) | Limits raised in the harness wiring; the per-call path check fails the run |
| One known user accumulates rows and drifts | Handled (1.1) | Each known user is used once; drift is reported by sample index |
| A flow errors for one class (a store error) | Handled, tested (1.1) | The run fails and names the flow; no error is recorded as a sample |
| Fewer than 2,000 valid samples in a class | Handled, tested (1.1) | The run fails with that statement |
| Queued delivery from a known call lands in the next call's window | Handled (1.1) | Randomised order within pairs and a settle gap |
| The test database's commit cost is absent | Accepted, stated in Measurements | Gaps are reported as lower bounds |
| Noise from a shared machine or a macOS VM | Accepted, stated in Measurements | Results are tagged with the environment; an invalid self-comparison voids the run |
| The self-comparison comes out observable by chance on a valid run | Handled, tested (1.2) | Five shuffles, voided only on a majority; one alone would void about 1 run in 40 |
| Latency injection fails | Handled (1.1) | Environment (b) is reported as skipped, with the reason |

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
- **Practice.**
  - [Ory Kratos account recovery](https://www.ory.com/docs/kratos/self-service/flows/account-recovery-password-reset): search snippet only, so **unverified**.
  - [Django ticket #20760](https://code.djangoproject.com/ticket/20760): dummy hashing for unknown users. Search snippet only, so **unverified**.

### Primary documentation

- **The flows and their documented gaps.** Reasoned from scrty's own settled specs (`account-recovery`, `password-reset`, `magic-link`, `authentication`).
