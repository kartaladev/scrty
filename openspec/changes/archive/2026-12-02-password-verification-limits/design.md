# Design

## Context

See proposal.md for the finding and its reproduction. How the chain judges a password today:

```
  request --> sourceThrottled (Check, read-only)
          --> automation challenge (if configured)
          --> judgePassword
                resolveIdentifier  (loads the user)
                pre-authentication (lock, hold, policy) --locked--> refuseLocked --> VerifyDecoy (64 MiB)
                verifyPassword --> Authenticate(WithResolved) --> enc.Match (64 MiB)
          --> charge() / recordFailure (after)
          --> completeLogin (session, tokens)
          --> runRehash --> PasswordUpgrade.Result: encode (64 MiB), then store write
```

The source check reads, and the failure is recorded only after the verification. K concurrent requests all pass the check, which the guard documents. Nothing bounds how many derivations run at once.

**Where a bound can go.**

- **Not in the encoder.** `password.Encoder.Match` takes no context and returns a bool.
- **Not as a refusal inside the authenticator.** In the chain, the user is resolved and the lock judged before `Authenticate` runs. A locked account goes to `VerifyDecoy`, which cannot report busy. A busy refusal there would make the account state show.
- **The design that follows:** inside the authenticator, derivations *wait* for a slot and are never refused. "Busy" is decided only by an acquisition that the caller makes before anything account-specific.

**Recovery's password proof.** `recovery.Recoverer` holds no authenticator. Its proof is a `PasswordCheck` function wired in `httpsec/recovery.go`, and `verify` loads the user and checks its limit before the codes (`recover.go:228-240`).

## Goals / Non-Goals

**Goals:**

- Memory spent on password derivation is bounded by default, for every caller of the built-in authenticator.
- An over-capacity attempt in the chain is refused before anything account-specific runs, identically for every account, and without being judged or charged.
- The godoc tells the truth.

**Non-Goals:**

- **Charging sources before the check.** The rate-limiting spec pins check-then-record for source guards.
- **Bounding guesses per burst below its concurrency.** The documented burst bound is unchanged.
- **Bounding `password.Policy` derivations.** These are password-history comparisons and the new hash's encode. They run for a signed-in caller or, once `password-reset` lands, for the holder of a single-use reset token, so they are listed as Accepted below.

## Decisions

### D1. Derivations wait for a slot; only up-front acquisition refuses as busy

**Choice.**

- **Inside the authenticator.** `UsernamePasswordAuthenticator` holds a buffered channel of `slots` tokens. `Authenticate`, `VerifyDecoy` and the upgrade encode, run without a held slot, take one waiting on their context alone (`select` on the token and `ctx.Done()`). They never refuse as busy, and they release on every exit path (`defer`).
- **The port:**
  ```go
  // VerificationSlots is offered by an Authenticator whose derivations are bounded.
  type VerificationSlots interface {
      AcquireVerification(ctx context.Context) (held context.Context, release func(), err error)
  }
  ```
- **Acquiring:**
  - `AcquireVerification` checks `ctx.Err()` first, then selects on a token, a `time.NewTimer(maxWait)` stopped on exit, and `ctx.Done()`.
  - A wait of 0 takes a free slot at once and refuses only when none is free.
  - It returns a context marked with a per-acquisition token, plus an idempotent release.
- **The mark.** It holds the authenticator's pointer and the token. It counts only while the token is unreleased, so a context kept after release does not skip acquisition. A derivation under a valid mark of this authenticator takes no second slot, so with 1 slot, re-entry cannot deadlock.
- **`FirstOf`.** It always implements the port. It takes the slot of the member that decides passwords: the identifier resolver, else the first password provider, as `NewFirstOf` already determines for the decoy (`OffersDecoy`), nested `FirstOf`s included. When no member offers slots, it returns `(ctx, no-op, nil)`.
- **The upgrade encode.** It moves under a slot inside `PasswordUpgrade.Result` (`authenticate/password_upgrade.go:125`). It takes this authenticator's slot, waiting on the context only: the login is already decided, so no oracle arises. The slot is released before the store write.

```
  chain:  source check --> challenge --> AcquireVerification --busy--> 503 Retry-After: 1
                                              | held ctx (no load, no charge, no event)
                                              v
                    resolve --> lock? --> decoy | Authenticate   (under the held slot)
                    <-- release when judgePassword returns
          completeLogin --> runRehash --> Result: encode (own slot, waits on ctx) --> release --> store write

  direct caller:  Authenticate --> wait for a slot (ctx only) --> derive --> release
```

**Default and override.**

- **Default:** `slots = max(1, runtime.GOMAXPROCS(0))` read at construction, and `maxWait = 2s` for acquisition.
- **Override:** `WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. `slots < 1` or `maxWait < 0` gives `ErrConfig`, naming the argument.
- **Why `GOMAXPROCS`.** The bound is for memory: 64 MiB × slots with the default encoder, or 256 MiB on a 4-CPU container. Each Argon2id call already uses 4 lanes, so throughput saturates near `GOMAXPROCS/4` concurrent calls. The extra slots let a short burst queue instead of being refused. A host with many CPUs and little memory sets the slots from its memory budget, and the godoc says so.

**Alternatives considered:**

- **Refusing busy inside `Authenticate`.** Rejected: busy would depend on the account through the decoy and the lock, and a wrapper hiding the port would bring that back.
- **Changing `DecoyVerifier` to return an error.** Rejected: that breaks consumer implementations, and the user load still runs before busy is known.
- **A semaphore owned by the chain.** Rejected: it would not bound direct callers. The chain takes the authenticator's slots instead.

### D2. `ErrVerificationBusy` and the chain's answer

**Choice.**

- `authenticate.ErrVerificationBusy = errors.New("authenticate: password verification busy")` is a sibling of `ErrUnavailable`, never wrapped by it.
- When the context ended the acquisition, the error is `errors.Join(ErrVerificationBusy, context.Cause(ctx))`.
- `porterr.SanitizeTo` keeps it, because it is walkable.

**Where the slot is held:**

- **Form login, Basic and re-proof** acquire after the source check and the automation challenge (`login.go:525-529`, `basic.go:166-175`). A failed challenge therefore costs no slot, and verifier I/O holds none.
- They release when `judgePassword` returns. The session work in `completeLogin` and `postAuthenticate`, and the rehash, hold no slot. The rehash encode takes its own (D1).

**A busy branch of its own, ahead of the generic error handling:**

- no `charge()`, no `recordFailure`, no refusal event;
- `credentialRefused` excludes busy;
- a sampled refusal log under the reason key `verification_busy`, except when the caller hung up during acquisition (`hangup.ByCaller`), which is logged as a hangup, as today.

**The answer:**

- The flow sets `Retry-After: 1` on the writer before returning, a pattern with precedent (`oidc_client_auth.go:286`).
- The http-error-propagation table gains a 503 row, and the stable public error list gains the busy error (MODIFIED).
- **Why 1 second.** A slot frees within one derivation, tens of milliseconds, and 1 second is the smallest the header can say. It is independent of `maxWait`, which the chain cannot see.

### D3. Recovery takes the slot at the endpoint, before the user is loaded

**Choice.**

- In `httpsec/recovery.go`, `complete` acquires from the login authenticator after `sessionBinding` and before `Recover`, only when the request carries a password proof. It releases when `Recover` returns.
- On busy, the endpoint answers 503 with `Retry-After: 1`, and `countsAgainstRecoverySource` returns false.
- Under the held slot, `checkPassword`'s inner `Authenticate` takes no second slot.
- The recovery core changes in one place: a `PasswordCheck` that returns `ErrVerificationBusy` (a consumer's own check) is neither counted nor marked refused. The built-in check never returns it, because it waits under the held slot.

**Why at the endpoint, before the user is loaded.** `verify` loads the user and checks its limit before the codes. A slot taken any later would let busy show user existence, the at-limit state, or valid codes.

### D4. Documentation corrections (F1 godoc, F5)

- **`NewArgon2idEncoder`.** Each derivation allocates the configured memory. The authenticator's slots bound how many run at once. The source limit bounds sustained guessing, not a concurrent burst. Callers of `Match` outside the authenticator bound their own concurrency.
- **`Encoder` and `Upgrader`.** While stored hashes carry older parameters, such a user costs that hash's parameters and an unknown user costs the current ones. Keep that window short with the login-time upgrade.
- **`VerificationSlots` and the option.**
  - A wrapper around the built-in authenticator forwards `VerificationSlots`, as it forwards `IdentifierResolver` and `DecoyVerifier`. Without it, the chain cannot answer busy and requests wait instead.
  - The budget is per authenticator. Separate login and Basic authenticators each have their own.
  - `GOMAXPROCS` is read once, at construction.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A late busy rendered through a problem-details handler that gives `ErrUnavailable` and `ErrAuthenticationFailed` different types | Accepted (review): this is how every outage already renders beside a concealed lock; it is not specific to busy | The problem type differs from a failed sign-in's; the default handler answers both identically |
| A consumer `AcquireVerification` that returns an error both unavailable and busy | Accepted, documented (review): answered as the outage (401, no `Retry-After`), and not charged, since no account work ran | 401 |
| Recovery holds its slot across session issue, revocation and the notice send | Handled, tested (review fix): the slot is released as soon as the password check returns | Slow mail or revocation does not turn other logins into 503s |
| `FirstOf` over a consumer wrapper that forwards `VerificationSlots` | Handled, tested (review fix): `FirstOf` takes the slots of the first member, in offer order, that offers them, looking through nested `FirstOf`s. This supersedes D1's "the identifier resolver's slots": a slot-offering member placed ahead of the resolver is the one used | The wrapper's slots bound the chain |
| A consumer authenticator or `PasswordCheck` returns busy after account-dependent steps (lockout check, code check) | Handled, tested (review fix): a late busy is answered as the outage it stands for, never as 503, so it reveals no account or code state | `ErrUnavailable` (401) as for an outage, charged to the source as outages are and recorded against no account; only the chain's up-front acquisition answers 503 |
| A consumer's slot release is not idempotent | Handled, tested (review fix): the chain wraps every release once | One release per acquisition |
| An error that is both busy and unavailable | Handled, tested (review fix): the outage takes precedence everywhere, as in the status table | 401 outage, charged as outages are, no `Retry-After` |
| A recovery completion that will be refused for its shape, under load | Handled, tested (review fix): the slot is taken only once the request's shape is accepted | 400, not 503 |
| The upgrade encode after a success, under saturated slots | Handled, tested (review fix): it waits at most the configured wait, then skips the upgrade (logged) | The login answers at once; the hash is upgraded on a later login |
| Slots held across the user load and the attempt store, so a slow store turns logins into 503s | Accepted (review): the busy answer must come before the account is touched, or it would reveal account state; holding the slot across the load is the price. A store slow enough to fill every slot answers fast 503s instead of queueing | 503 with `Retry-After: 1` until the store recovers |
| A concurrent burst exceeds the source limit | Accepted (rate-limiting spec, unchanged) | Up to K attempts judged; the source refused after the window fills |
| Burst beyond the slots, through the chain | Handled, tested (2.1) | At most `slots` derivations; others wait up to `maxWait`, then 503 |
| Burst beyond the slots, for a direct caller | Handled, tested (1.2) | At most `slots` derivations; others wait on their context |
| Busy reveals account state (locked, unknown, held) | Handled, tested (2.2) | The slot is taken before resolution; identical 503 for every account |
| A wrapper hides the port | Handled, tested (2.2), documented (D4) | No busy answer; locked and unlocked both wait for a slot; memory still bounded |
| Busy reveals user existence, limit state or valid recovery codes | Handled, tested (3.1) | The slot is taken before the user is loaded; identical 503 |
| A recovery with no password proof | Handled, tested (3.1) | No slot taken |
| Busy charged as a failure (source, username, recovery limit) | Handled, tested (2.1, 3.1) | Nothing recorded; no event |
| Busy refusals spending a user load | Handled, tested (2.1) | No user-store call before the slot is held |
| Context already cancelled at acquisition | Handled, tested (1.3) | Busy joined with the cause; no slot taken |
| Context cancelled while waiting | Handled, tested (1.2, 1.3) | The context's error, joined with busy at acquisition; slot count unchanged |
| Caller hangs up during acquisition | Handled, tested (2.2) | Logged as a hangup, not as `verification_busy` |
| A direct caller with `context.Background()` while slots stay busy | Accepted, documented | It waits as long as the slots stay busy; the caller supplies a deadline |
| Panic inside `Match` | Handled, tested (1.3) | The slot is released by `defer`; the panic propagates as before |
| Re-entry with 1 slot (chain → `FirstOf` → authenticator → decoy) | Handled, tested (1.3, 2.1) | No second acquisition; no deadlock |
| A context kept after release | Handled, tested (1.3) | The mark no longer counts; the next derivation takes a slot |
| Another authenticator's mark | Handled, tested (1.3) | Its own slot is taken |
| Timer leak with many acquirers | Handled, tested (1.3) | The timer is stopped on every exit |
| Hash-upgrade encode | Handled, tested (1.3) | Takes its own slot, waiting on its context; released before the store write |
| Slot held across store I/O | Handled (D2) | The chain releases when the judgement returns; session work and the rehash write hold no slot |
| A distributed attacker keeps every slot busy with wrong passwords | Accepted: each source is still limited, and busy refusals cost no user load. Bounding total login capacity is the point; fairness across sources is out of scope | Legitimate logins get 503 with `Retry-After` while the attack lasts |
| A direct caller's slot held across a slow user load | Accepted, documented | Throughput drops with a slow store; memory stays bounded |
| A many-CPU host with little memory; separate login and Basic authenticators | Accepted, documented (D1, D4) | The default may exceed the budget; set the slots from memory |
| `GOMAXPROCS` changed after construction | Accepted, documented (D4) | The slot count keeps its construction value |
| A consumer authenticator without slots | Accepted, documented (D4) | No bound and no busy answer |
| `password.Policy` derivations, including by a reset-token holder once `password-reset` lands | Accepted: each request is authenticated or holds a single-use token; cost per request is one encode plus the history length | Not bounded by the slots |
| A legacy-parameter hash timed differently from the decoy (F5) | Accepted, documented (D4) | An observable difference during a parameter migration |

## Risks / Trade-offs

- **[A legitimate peak beyond the slots and the 2 s wait gets 503]** → The wait absorbs ordinary peaks, and `Retry-After` tells clients when to retry. Consumers raise the slots when memory allows.
- **[A new optional port]** → It is one method, offered by the built-in authenticator and `FirstOf`. It is the only way to refuse before the account is judged without changing `DecoyVerifier`.

## Migration Plan

Ship it in the next release under **Security** and *Changed*. No consumer action is needed. Consumers with wrappers around the authenticator forward `VerificationSlots` to get busy answers.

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
  - `http-error-propagation`: "One public table maps refusals to a status";
  - `password-encoding`: "A mismatch costs the same work as a match";
  - and the `ratelimit/guard.go` godoc.

## Implementation decisions (2026-12-02)

Made while implementing tasks 1.1–1.3, within the decisions above:

- **Acquisition is re-entrant per authenticator.** A context that already holds this authenticator's slot is granted at once with a no-op release, so a flow that acquires ahead and then calls through `FirstOf` cannot deadlock on itself. Another authenticator's mark does not count.
- **Derivations without a held slot wait on their context and are never refused as busy.** `Authenticate` holds one slot for the whole attempt, the user load included; a context that ends while waiting returns the existing "caller ended" error. `VerifyDecoy` reports handled without hashing, and the upgrade encode skips the upgrade (logged at Info). Only `AcquireVerification` answers `ErrVerificationBusy`.
- **A cancelled context** is refused at acquisition with `ErrVerificationBusy` joined with the context's error and cause, and takes no slot.
- **Accepted:** a derivation that has already read its context's mark can finish without a slot if the holder releases at that instant. The chain releases only after the judgement returns, so this does not arise through the chain.
- **A client already gone before acquisition** (its context cancelled) is refused as busy joined with the cancellation: no password work runs and nothing is charged to the source. Before, it was charged. A sender who disconnects at once gains no answer and spends no derivation, so not charging it gives nothing away. A hang-up during the user load, after the slot is held, is still charged as before. The busy refusal is logged at Warn under `verification_busy`, a hang-up at Debug under `verification_caller_ended`.
