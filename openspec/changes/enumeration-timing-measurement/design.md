# Design

## Context

- **Where the gaps are, as each package's godoc states.**
  - Recovery `Start` (`recovery/start.go:54-63`) and `Recover` (`recovery/recover.go:56-63`): the address resolution and the bounded token insert run only for a username that resolves.
  - Password reset `Request`: the "Timing" section of `authenticate/passwordreset/doc.go`.
  - Magic-link issue: `authenticate/magiclink`.
- **What is already uniform.**
  - Every flow answers the same on every branch.
  - Delivery is non-blocking. The settled requirements refuse a blocking sender unless the consumer opts in.
  - Events are emitted for both classes.
- **The settled requirement's name says more than it covers.** password-reset's "Response time does not reveal whether an account exists" covers delivery only. The measurement shows whether that name holds for the rest.

## Goals / Non-Goals

**Goals:**
- Numbers good enough to choose between dummy work, a floor, and acceptance, per flow.

**Non-Goals:**
- **Any fix.** It is a separate change, decided with the numbers.
- **Login timing.** That is covered by the password decoy, a settled behaviour.

## Decisions

### D1. Harness shape

- **Where.** A test in the `test` module, gated by `SCRTY_TIMING=1`, using the existing PostgreSQL helper (`use-testcontainers`). It uses no mocks, since an in-memory store would have no round-trip to measure.
- **Flows.** Recovery `Start`, recovery `Recover` (with a wrong code), reset `Request`, and magic-link issue. Each uses the library's production stores and a `QueuedSender`-style non-blocking sender.
- **Sampling.**
  - At least 2,000 calls per class per flow, alternating the classes call by call.
  - Run after warm-up, with `GOMAXPROCS` fixed and nothing else running.
  - Rate limits are raised in the harness's own wiring, never in library defaults, so that throttling does not mask the gap.
- **Statistic.** As in Crosby et al., compare low percentiles (p5 and p10) of the two classes, not means. Report:
  - the difference;
  - a 1,000-resample bootstrap 95% CI;
  - the within-class p25−p5 spread of the resolving class run against itself.
- **Threshold.**
  - A flow's gap counts as **observable** when the CI's lower bound is above the within-class spread.
  - It counts as **remotely exploitable** when it also exceeds 100 µs, the top of Crosby et al.'s Internet resolution.
- **Two environments:**
  - (a) the container on loopback;
  - (b) with 1 ms ± 0.2 ms of latency added to the store connection, standing for a remote database.

  If the helpers cannot add latency, (b) is skipped and the omission is recorded.
- **Default and override:** none. This is a test-only harness and changes no library behaviour.

### D2. Recording and decision

- The main session runs the harness and pastes the summary table into **Measurements** below, with the machine, Go version and PostgreSQL image (`test-scope.md`: the main session reads and judges output).
- Then it puts the decision to the owner, with the options and their failure modes as researched (see References), applied across all four flows.

## Measurements

_To be filled by task 2.1._

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| The harness runs in CI and slows it | Handled (1.1) | Skipped unless `SCRTY_TIMING=1` |
| Rate limiting or lockout masks the gap | Handled (1.1) | Limits raised in the harness wiring only |
| Noise from a shared machine | Accepted, stated in Measurements | Results are tagged with the environment, and a rerun is advised |
| Latency injection unavailable | Accepted, stated in Measurements | Run (b) is skipped and recorded |

## Risks / Trade-offs

- [Local measurements understate production variance] → The decision uses the lower CI bound and the remote threshold, not a single mean.

## Migration Plan

None.

## References

### Researched (accessed 2026-12-02)

- **The requirement.** [ASVS 5.0.0 V6.3.8](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x15-V6-Authentication.md), Level 3: no deducing valid users from response times, including in forgot-password flows.
- **Consistent response time.** [OWASP Forgot Password Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html).
- **The same logic path.** [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html).
- **D1, statistic and threshold.** [Crosby, Riedi, Wallach, "Opportunities and limits of remote timing attacks", ACM TISSEC 12(3), 2009](https://www.cs.rice.edu/~dwallach/pub/crosby-timing2009.pdf): 15–100 µs over the Internet, about 100 ns on a LAN; low-percentile filters.
- **Practice.**
  - [Ory Kratos account recovery](https://www.ory.com/docs/kratos/self-service/flows/account-recovery-password-reset): search snippet only, so **unverified**.
  - [Django ticket #20760](https://code.djangoproject.com/ticket/20760): dummy hashing for unknown users. Search snippet only, so **unverified**.

### Primary documentation

- **The flows and their documented gaps.** Reasoned from scrty's own settled specs (`account-recovery`, `password-reset`, `magic-link`).
