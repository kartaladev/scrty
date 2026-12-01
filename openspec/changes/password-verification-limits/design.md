# Design

## Context

See proposal.md for the finding and its reproduction. How the chain judges a password today:

```
  request --> sourceThrottled (Check, read-only)
          --> judgePassword
                resolveIdentifier  (loads the user)
                pre-authentication (lock, hold, policy) --locked--> refuseLocked --> VerifyDecoy (64 MiB)
                verifyPassword --> Authenticate(WithResolved) --> enc.Match (64 MiB)
          --> charge() / recordFailure (after)
          --> runRehash (encode, 64 MiB) on success with an outdated hash
```

The source check reads, and the failure is recorded only after the verification. K concurrent requests all pass the check, which the guard documents. Nothing bounds how many derivations run at once.

**Where a bound can go.**

- **Not in the encoder.** `password.Encoder.Match` takes no context and returns a bool, so a bound there could neither honour cancellation nor report busy.
- **Not only inside the authenticator.** In the chain, the user is already resolved and the lock already judged when `Authenticate` runs. A slot taken there would make "busy" depend on the account: a locked account goes to the decoy, `DecoyVerifier.VerifyDecoy` cannot report busy, and so the account state would show.
- **Before the account is judged.** That is where the slot must be taken, for every flow that will verify a password.

## Goals / Non-Goals

**Goals:**

- Memory spent on password derivation is bounded by default.
- An over-capacity attempt is refused before anything account-specific runs, identically for every account, and without being judged or charged.
- The godoc tells the truth.

**Non-Goals:**

- **Charging sources before the check.** The rate-limiting spec pins check-then-record for source guards.
- **Bounding guesses per burst below its concurrency.** The documented burst bound is unchanged.
- **Bounding password-history comparisons on a password change.** They run for an authenticated caller, bounded by the history length.

## Decisions

### D1. Slots offered through a port, taken before the account is judged

**Choice.**

- **The port:**
  ```go
  // VerificationSlots is offered by an Authenticator whose verifications are bounded.
  type VerificationSlots interface {
      AcquireVerification(ctx context.Context) (held context.Context, release func(), err error)
  }
  ```
- **Acquiring:**
  - `AcquireVerification` checks `ctx.Err()` first, then selects on a token from a buffered channel, a stopped-on-exit `time.NewTimer(maxWait)`, and `ctx.Done()`.
  - It returns a context marked with this authenticator's identity, a release function that is idempotent and safe to `defer`, or the busy error.
  - A wait of 0 takes a free slot at once, and refuses only when none is free.
- **Inside the authenticator:** `Authenticate` and `VerifyDecoy` skip acquiring when the context carries their own mark. Otherwise:
  - `Authenticate` acquires as above, for direct callers, before loading the user unless the resolution is carried;
  - `VerifyDecoy` waits on the context alone, with no `maxWait`, so the settled decoy requirement still holds: it always verifies unless the context ends.
- **The mark is per authenticator** (the key holds the authenticator's pointer). One authenticator's slot never satisfies another's, and with 1 slot, re-entry cannot deadlock.
- **`FirstOf`** implements the port by delegating to its first delegate that implements it. When none does, it is not a `VerificationSlots`, and the chain then takes no slot.

```
  request --> source check --(throttled: 429, no wait)
          --> AcquireVerification --busy--> 503 Retry-After: 1   (no load, no charge, no event)
          |        held ctx
          v
          resolve --> lock? --> decoy (under held slot) | Authenticate (under held slot)
          --> runRehash (under held slot)  --> release
```

**Default and override.**

- **Default:** `slots = max(1, runtime.GOMAXPROCS(0))` at construction, and `maxWait = 2s`.
- **Override:** `WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. `slots < 1` or `maxWait < 0` gives `ErrConfig`, naming the argument.
- **Why `GOMAXPROCS`.** The bound is for memory: 64 MiB × slots with the default encoder, or 256 MiB on a 4-CPU container. Each Argon2id call already uses 4 lanes, so throughput saturates near `GOMAXPROCS/4` concurrent calls. More slots than that buy queueing, not speed, but they keep a short burst from turning into refusals. A host with many CPUs and little memory sets the slots from its memory budget, and the godoc says so.

**Why a bounded wait.** It absorbs ordinary peaks. Without it, waiting goroutines would pile up while every slot is busy.

**Alternatives considered:**

- **A slot inside `Authenticate` only.** Rejected: busy would depend on the account, through the decoy and the lock.
- **Changing `DecoyVerifier` to return an error.** Rejected: that breaks every consumer implementation, and still runs the user load before busy is known.
- **A semaphore owned by the chain.** Rejected: it would not bound direct callers, and it would duplicate the owner of the cost. The chain takes the authenticator's slots instead.

### D2. `ErrVerificationBusy` and the chain's answer

**Choice.**

- `authenticate.ErrVerificationBusy = errors.New("authenticate: password verification busy")` is a sibling of `ErrUnavailable`, never wrapped by it.
- When the context ended the wait, the error is `errors.Join(ErrVerificationBusy, context.Cause(ctx))`, as the authenticator's other context errors are reported.
- `porterr.SanitizeTo` keeps it, because it is walkable.

**In `httpsec`, per flow:**

- **Form login, Basic and re-proof** acquire right after the source check (`attemptPassword`, `basic.go`'s flow, `reauth_password.go`), and hold the slot until after `runRehash`.
- **A busy branch of its own, ahead of the generic error handling:**
  - no `charge()`, no `recordFailure`, no refusal event;
  - a sampled refusal log under the reason key `verification_busy`;
  - `credentialRefused` excludes busy.
- **The answer:**
  - the flow sets `Retry-After: 1` on the writer before returning the error, as Basic sets its challenge;
  - a new status row maps `ErrVerificationBusy` to 503.
- **Why 1 second.** A slot frees within one verification, tens of milliseconds, and 1 second is the smallest the header can say. It is independent of `maxWait`, which the chain cannot see.

**Ordering.** The source check runs first, so a throttled source is refused without waiting.

### D3. Recovery takes the slot before checking codes

**Choice.**

- `recovery.Recoverer.Recover` acquires from its authenticator, when that authenticator offers the port, before the codes are checked. It holds the slot through the password proof.
- On busy it returns the busy error without checking codes, counting or marking.
- `httpsec/recovery.go`:
  - `countsAgainstRecoverySource` returns false for busy;
  - the endpoint sets `Retry-After: 1` and answers 503.

**Why before the codes.** If the slot were taken after them, a busy answer would appear only when the codes were valid, which is a code-validity oracle.

### D4. Documentation corrections (F1 godoc, F5)

- **`NewArgon2idEncoder`.** Each derivation allocates the configured memory. The authenticator's slots bound how many run at once. The source limit bounds sustained guessing, not a concurrent burst. Callers of `Match` outside the authenticator bound their own concurrency.
- **`Encoder` and `Upgrader`.** While stored hashes carry older parameters than the encoder's current ones, such a user costs that hash's parameters and an unknown user costs the current ones. Keep that window short with the login-time upgrade.
- **`VerificationSlots`.** A consumer's own authenticator gets no bound unless it implements the port.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A concurrent burst exceeds the source limit | Accepted (rate-limiting spec, unchanged) | Up to K attempts judged; the source refused after the window fills |
| Burst beyond the slots | Handled, tested (1.2) | At most `slots` derivations in flight; others wait up to `maxWait`, then 503 |
| Busy reveals account state (locked, unknown, held) | Handled, tested (2.2) | The slot is taken before resolution; identical 503 for every account |
| Busy reveals valid recovery codes | Handled, tested (3.1) | The slot is taken before the codes; identical 503 |
| Busy charged as a failure, against the source, username or recovery limit | Handled, tested (2.1, 3.1) | Nothing recorded; no event |
| Busy refusals spending a user load | Handled, tested (2.1) | No user-store call before the slot is held |
| Context already cancelled with a slot free | Handled, tested (1.3) | Busy joined with the cause; no slot taken |
| Context cancelled while waiting | Handled, tested (1.3) | Busy joined with the cause; slot count unchanged after |
| Panic inside `Match` | Handled, tested (1.3) | The slot is released by `defer`; the panic propagates as before |
| Re-entry with 1 slot (the chain holds it, then `Authenticate` and the decoy run) | Handled, tested (1.3) | No second acquisition; no deadlock |
| Another authenticator's slot in the context | Handled, tested (1.3) | Its own slot is taken |
| Timer leak with many waiters | Handled, tested (1.3) | The timer is stopped on every exit |
| Hash-upgrade encode after success | Handled (D2) | Runs under the held slot, and is counted in the bound |
| A distributed attacker keeps every slot busy with wrong passwords | Accepted: each source is still limited, and busy refusals cost no user load. Bounding total login capacity is the point; spreading it fairly across sources is out of scope | Legitimate logins get 503 with `Retry-After` while the attack lasts |
| A direct `Authenticate` caller's slot held across a slow user load | Accepted, documented | Throughput drops with a slow store; memory stays bounded |
| A many-CPU host with little memory | Accepted, documented (D1) | The default may exceed the memory budget; set the slots from memory |
| A consumer authenticator without the port | Accepted, documented (D4) | No bound; the chain takes no slot |
| A legacy-parameter hash timed differently from the decoy (F5) | Accepted, documented (D4) | An observable difference during a parameter migration |
| Password-history comparisons on a password change | Accepted (Non-Goals) | Not bounded by the slots |

## Risks / Trade-offs

- **[A legitimate peak beyond the slots and the 2 s wait gets 503]** → The wait absorbs ordinary peaks, and `Retry-After` tells clients when to retry. Consumers raise the slots when memory allows.
- **[A new optional port]** → It is one method, and offered by the built-in authenticator. It is the only way to take the slot before the account is judged without changing `DecoyVerifier`.

## Migration Plan

Ship it in the next release under **Security** and *Changed*. No consumer action is needed. Consumers with large login peaks review the default slots.

## References

### Researched (accessed 2026-12-02)

- **D1, why memory per verification matters.** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) recommends Argon2id parameters (19–46 MiB and up). Memory-hard hashing makes verification concurrency a server resource to plan.
- **D1, parameter choice, memory per call and lanes.** [RFC 9106, Argon2](https://www.rfc-editor.org/rfc/rfc9106): §4 gives parameter choice; each call allocates `m` KiB across `p` lanes.
- **D2, a temporary-unavailability answer with a retry hint.** [RFC 9110 §15.6.4 (503) and §10.2.3 (Retry-After)](https://www.rfc-editor.org/rfc/rfc9110).

### Primary documentation

- **Non-Goals, D1 and D3, the burst bound, decoy and recovery rules.** Reasoned from scrty's own settled specs:
  - `rate-limiting`: "Source guards keep their burst bound";
  - `authentication`: "A refusal made before checking a password can cost the same password work";
  - `http-security-chain`: "A locked account's login refusal looks like a wrong password by default";
  - `account-recovery`: "An unavailable user store is not a failed recovery proof";
  - `password-encoding`: "A mismatch costs the same work as a match";
  - and the `ratelimit/guard.go` godoc.
