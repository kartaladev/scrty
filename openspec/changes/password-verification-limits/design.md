# Design

## Context

See proposal.md for the finding and its reproduction. How a login is judged today:

```
  request --> sourceThrottled (Check, read-only)
          --> judgePassword --> authenticator.Authenticate
                                  resolve user --> enc.Match (64 MiB) | decoy Match (64 MiB)
          --> recordSourceFailure (after)
```

The source check reads, and the failure is recorded only after the verification. K concurrent requests all pass the check before any is recorded, which the guard documents. Nothing bounds how many `Match` calls run at once.

`password.Encoder.Match` takes no context. A bound inside the encoder could therefore neither honour cancellation nor report "busy" (it returns `bool`). The authenticator has the context and owns both `Match` call sites (the user's hash and the reference hash), so the bound belongs there.

## Goals / Non-Goals

**Goals:**

- Memory spent on verification is bounded by default.
- Over-capacity attempts are refused without being judged.
- The godoc tells the truth.

**Non-Goals:**

- **Charging sources before the check.** The rate-limiting spec pins check-then-record for source guards. Changing it would count in-flight attempts as failures for shared addresses, and needs its own decision.
- **Bounding guesses per burst below its concurrency.** The documented burst bound is unchanged.
- **Bounding the password-history comparisons of a password change, and the broker's bcrypt probe.** Both run only for an already-authenticated caller (see Failure modes).

## Decisions

### D1. Slots in the authenticator, taken before the user is resolved

**Choice.**

- `UsernamePasswordAuthenticator` holds a buffered channel of `slots` tokens.
- `Authenticate` and `VerifyDecoy` acquire a token before resolving the user and release it on every exit path (`defer`). Acquiring selects on the token, a timer of `maxWait`, and `ctx.Done()`.
- Acquiring before resolution keeps the busy answer independent of whether the user exists, and covers the decoy.

```
  attempt --> acquire slot ----------------+-- got slot --> resolve --> Match --> release
                 | wait <= maxWait         |
                 | or ctx done             +-- timeout --> ErrVerificationBusy
                 v                         +-- ctx done --> ErrVerificationBusy + ctx.Err()
```

**Default and override.**

- **Default:** `slots = max(1, runtime.GOMAXPROCS(0))` and `maxWait = 2s`.
- **Override:** `WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. `slots < 1` or `maxWait < 0` fails construction with `ErrConfig`, naming the argument.

**Why one slot per processor.** The default Argon2id already runs 4 threads per verification, so more concurrent verifications than processors add memory and no throughput. With the default encoder that is 64 MiB × processors: 256 MiB for a 4-CPU container.

**Why a bounded wait.** A short queue absorbs ordinary peaks, so legitimate logins are not refused at the first collision. The bound stops waiting goroutines from piling up without limit while every slot stays busy.

**Several authenticators.** Each authenticator has its own slots. A consumer who builds several and wants one shared budget passes each its share. The godoc says so. A shared-slots type was rejected as API the common case (one authenticator for form and Basic) does not need.

**Alternatives considered:**

- **Inside the encoder (`password.Limited`).** Rejected: `Match` has no context and no error channel.
- **A semaphore in the chain.** Rejected: it would miss other callers of the authenticator (the consumer's own handlers) and duplicate the place that already owns the cost.
- **Unbounded wait.** Rejected: the queue itself grows without bound.
- **No wait.** Kept as an override (`maxWait = 0`), not the default, because it refuses legitimate collisions.

### D2. `ErrVerificationBusy` and how the chain answers it

**Choice.**

- `authenticate.ErrVerificationBusy = errors.New("authenticate: password verification busy")` is a sibling of `ErrUnavailable`, not wrapped by it. When the wait ended because of the context, the error is `errors.Join(ErrVerificationBusy, ctx.Err())`.
- In `httpsec`, the password paths treat it like `ErrUnavailable` for recording: nothing is charged to the source and nothing is counted for the username.
- It maps to 503 with `Retry-After: 1`, a new row in the status table. A consumer error handler can replace that answer, as for every mapped error.
- `ErrUnavailable` stays 401 by default: a store failure that differs by user would leak account existence. Busy happens before resolution, so 503 reveals nothing per account.

**Ordering.** The source check runs before the authenticator, so a throttled source is refused without waiting for a slot. This is the spec scenario "Source limit still applies first".

### D3. Documentation corrections (F1 godoc, F5)

- **`NewArgon2idEncoder`.** Each verification allocates the configured memory. The authenticator's slot limit bounds how many run at once. The source limit bounds sustained guessing but not a concurrent burst. Applications calling `Match` themselves bound their own concurrency.
- **`Encoder` and `Upgrader`.** While stored hashes carry older parameters than the encoder's current ones, a user with such a hash costs that hash's parameters, while an unknown user costs the current ones. The time difference is observable until the hashes are upgraded. Keep that window short, using the login-time upgrade.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A concurrent burst exceeds the source limit | Accepted (rate-limiting spec, unchanged) | Up to K attempts are judged; the source is refused after the window fills |
| Burst beyond the slots | Handled, tested (1.2) | At most `slots` verifications in flight; others wait up to `maxWait`, then 503 |
| Context cancelled while waiting | Handled, tested (1.3) | The busy error joined with the context error; the slot count is unchanged after |
| Panic inside `Match` | Handled, tested (1.3) | The slot is released by `defer`; the panic propagates as before |
| Busy refusal charged as a failure | Handled, tested (2.1) | Nothing recorded; a NAT'd office is not locked out by a busy server |
| Busy answer differs for known and unknown users | Handled, tested (2.2) | Identical 503 |
| Invalid slots or wait | Handled, tested (1.1) | `ErrConfig` at construction |
| Consumer builds several authenticators | Accepted, documented (D1) | Each has its own slots; the total is their sum |
| Password-history comparisons on password change, and the broker's bcrypt probe | Accepted: they run for an authenticated caller and are bounded by the history length and the session | Unbounded by slots; documented in the godoc |
| A legacy-parameter hash is timed differently from the decoy (F5) | Accepted, documented (D3) | An observable difference during a parameter migration |

## Risks / Trade-offs

- **[A legitimate peak beyond the slots and the 2 s wait gets 503]** → The wait absorbs ordinary peaks, and `Retry-After` tells clients when to retry. Consumers raise the slots when memory allows.
- **[Defaults depend on `GOMAXPROCS` at construction]** → Documented. Go reads the container's CPU quota, so defaults follow the deployment.

## Migration Plan

Ship it in the next release under **Security** and *Changed*. No consumer action is needed. Consumers with large login peaks review the default slots.

## References

### Researched (accessed 2026-12-02)

- **D1, why memory per verification matters.** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) recommends Argon2id parameters (19–46 MiB and up). Memory-hard hashing makes verification concurrency a server resource to plan.
- **D1, the parameter guidance and the memory cost per call.** [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106): §4 gives parameter choice; each call allocates `m` KiB.
- **D2, a temporary-unavailability answer with a retry hint.** [RFC 9110 §15.6.4 (503) and §10.2.3 (Retry-After)](https://www.rfc-editor.org/rfc/rfc9110).

### Primary documentation

- **Non-Goals and D2, the burst bound and source-guard ordering.** Reasoned from scrty's own settled specs (`rate-limiting`: "Source guards keep their burst bound"; `password-encoding`: "A mismatch costs the same work as a match") and the `ratelimit/guard.go` godoc.
