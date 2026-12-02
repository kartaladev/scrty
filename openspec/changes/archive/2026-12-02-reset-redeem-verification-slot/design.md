# Design

## Context

- **Where the derivations run.** `passwordreset.Resets.Redeem` (`authenticate/passwordreset/redeem.go:92`):
  1. `route` finds the issuing token manager by `onetime.Tokens.Check` on the reset manager, then the invitation manager. That is up to two store reads, and no derivation.
  2. `tokens.Redeem` runs the check callback `admit` and then consumes the token. `admit` loads the user, runs the date, invitation and consumer checks, and calls `Policy.Check`. `Policy.Check` runs the breach lookup (outbound HTTP) and the reuse rule, which derives one Argon2id key per remembered password (`authenticate/password/reuse.go:226`).
  3. `change` runs `Policy.Change` detached and bounded by `changeTimeout` (10 s): a second `Check`, then the encode, then the write.
  4. `endSignIns` (session and grant revocation, 10 s bounds each), then `notifyChanged` (the notice, a 30 s bound, `notify.go:15`).
- **What the handler does before `Redeem`.** `httpsec`'s redeem handler throttles the source, reads the body and calls `Redeem` (`httpsec/password_reset.go:302`). It takes no slot.
- **How the other flows bound derivations** (`password-verification-limits`):
  - An acquisition through `acquireVerification` (`httpsec/login.go:866`) waits up to the configured time, then the handler answers busy with `answerBusy` (`httpsec/login.go:941-947`): 503 and `Retry-After: 1`. A busy refusal records nothing.
  - Login and recovery release the slot as soon as the derivation returns; "the session work and rehash hold none" (`httpsec/login.go:522-526`, `releaseAfterCheck` in `httpsec/recovery.go`).
  - Recovery takes the form-login authenticator's slot (`httpsec/recovery.go:309`), and only when a password is present and its shape is valid (`:485-491`).
- **The port.** `authenticate.VerificationSlots.AcquireVerification(ctx) (held context.Context, release func(), err error)` (`authenticate/authenticate.go:269-287`). A busy refusal matches `authenticate.ErrVerificationBusy`.

## Goals / Non-Goals

**Goals:**
- Every Argon2id derivation a redemption triggers is bounded by the chain's slots on a chain that has them.
- The slot is held only from the token's discovery to the password's write: never by a request without a live token, and never across sign-in revocation or mail.
- A busy refusal never spends a token.

**Non-Goals:**
- **Bounding a Basic-only chain.** Recovery takes form login's slots only, and this follows it. Accepted (see Failure modes).
- **Bounding a direct caller who passes no slots.** The option is the consumer's to pass; the godoc says so.

## Decisions

### D1. A per-call redeem option carries the slots into `Redeem`

- **Mechanism.**
  - `type RedeemOption func(*redeemConfig)` and `func WithVerificationSlots(slots authenticate.VerificationSlots) RedeemOption` in `passwordreset`. A nil `slots` is ignored: no bound, as for no option.
  - `Redeem(ctx context.Context, token, newPassword string, opts ...RedeemOption) (Result, error)`.
  - After `route` succeeds and before `tokens.Redeem`, `Redeem` calls `slots.AcquireVerification(ctx)`. On error it returns at once: the token is not consumed. The error keeps matching `authenticate.ErrVerificationBusy`, joined with the context's error when the caller hung up.
  - It passes the held context into `tokens.Redeem` (so `admit` and `Policy.Check` run under it) and into `change`.
  - It calls `release` right after `change` returns, before `endSignIns` and `notifyChanged`, and by a deferred call on every earlier exit, panics included. `release` is wrapped in `sync.OnceFunc`, so a non-idempotent consumer release runs once.
- **Why per call, not a manager option.** The manager is built by the consumer before the chain exists, and the slots belong to the chain's form login. A manager-level option could not be filled by `httpsec`, and a context value would be an invisible contract.
- **Why after `route`.** `route` reads the store and derives nothing, so a garbage, unknown, expired or already-spent token is refused without a slot. Only a live token reaches the acquisition, and only a live token's redemption can derive.
- **Why hold through `change`.** `Policy.Check` runs before the consume and `Policy.Change` after it. Releasing between them would need a second acquisition after the token is spent, which would turn a busy refusal into a spent token, breaking check-then-consume (`openspec/config.yaml`).
- **What the hold covers.** The user load, the consumer's checks, the breach lookup, the reuse derivations, the consume, the second check, the encode and the write. The longest parts are bounded: the breach client's own timeout, and `changeTimeout` for `change`. Session revocation and the notice hold no slot.
- **Default:** a direct caller who passes no option gets today's behaviour.
- **Override:** the slot count and wait come from the authenticator's `WithPasswordVerificationLimit`. A direct caller passes their own `VerificationSlots`.
- **Rejected:**
  - **A slot taken in the handler, before `Redeem`** (the first draft): every request, including garbage tokens, took a login slot, and the slot was held across sign-in revocation and the notice, up to tens of seconds, so a few slow redemptions could answer every login with 503.
  - **Leaving it documented** (audit option b): an invitation burst is a realistic, legitimate load the bound exists for.

### D2. `httpsec` passes form login's slots

- **Mechanism.** `wirePasswordReset` (`httpsec/password_reset.go:129`) sets the interceptor's `slots` from `c.formLogin()`, as recovery does. `redeem` calls `Redeem(ctx, token, password, passwordreset.WithVerificationSlots(i.slots))` when the chain has form login.
- **Busy.** When `Redeem`'s error matches `authenticate.ErrVerificationBusy`, the handler calls `answerBusy`, before `chargesSource`: nothing is charged and no refusal event is emitted. `Referrer-Policy` and `Cache-Control` are already set (`password_reset.go:283-284`).
- **Encoder sizing.** `Policy.Change` encodes with the reset manager's policy encoder (`authenticate/password/policy.go:577`), while the slots are sized for form login's encoder. The bound on concurrent derivations holds either way. The memory bound holds when both encoders are configured alike, or when the slots are sized for the larger. The `EnablePasswordReset` godoc says so.
- **Default:** on, wherever the chain has form login.
- **Override:** none beyond the slot settings. A switch to turn it off would only reopen the unbounded path (`library-design.md` rule 4).

### D3. Documentation

- The `Redeem` and `WithVerificationSlots` godoc: when the slot is taken and released, what a busy refusal returns, that the token stays unspent.
- The `EnablePasswordReset` godoc: the redeem path holds a form-login slot, may answer busy, and the encoder-sizing note.
- `authenticate/passwordreset/doc.go`, the `# Timing` section.
- The CHANGELOG `### Security` entry (F1 follow-up).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Garbage, unknown, expired or spent token | Handled, tested (1.2) | The invalid-reset answer; no slot is taken |
| Empty body, missing token, or a body that does not parse | Handled, tested (2.1) | The invalid-reset answer; no slot is taken, since `route` refuses an empty token |
| All slots taken past the wait, live token | Handled, tested (1.2, 2.1) | 503 with `Retry-After`. The token is unspent |
| Repeated busy refusals from one source | Handled, tested (2.1) | No limiter charge, and no refused-redemption event |
| An invitation burst | Handled (D1) | Redemptions beyond the slot count wait, then answer busy; logins compete for the same slots for at most the hold of D1, never for revocation or mail |
| Slow session store or mail relay after the write | Handled, tested (1.3) | The slot is already free; logins are unaffected |
| Breach lookup slow while the slot is held | Accepted, documented (D1) | Held up to the breach client's own timeout |
| `admit` refuses (policy, deactivated user, consumer check) | Handled, tested (1.3) | Refused as today, token usable, slot released by the deferred call |
| `change` fails after the consume | Handled (existing requirement "Failures after the consume spend the token…") | Unchanged; the slot is released |
| A panic in the check path | Handled, tested (1.3) | The deferred release runs |
| The slot port returns a foreign error | Handled, tested (1.2) | `Redeem` returns the library's own `ErrVerificationBusy` (joined with the context's error on a hang-up) and logs the port's error; the handler answers busy. The port's error and text are never returned, even when it already matches busy |
| `WithVerificationSlots` is given a typed-nil pointer inside the interface | Handled, tested (1.2) | Treated like an untyped nil, with the project's nil check for consumer ports: no bound, as for no option |
| A redemption is refused busy | Handled, tested (2.1) | The chain logs it through its sampled refusal log under the busy reason, at warn (debug on a hang-up), as login and recovery do, so a burst that starves the slots is visible to the operator |
| The caller's context is cancelled with a cause that cannot be walked (cyclic or oversized) while waiting for a slot | Handled, tested (1.2) | The busy refusal leaves that cause out and keeps `ErrVerificationBusy` and the context's error, as the authenticator and login do, so `errors.Is` stays bounded and the chain still answers a hang-up |
| The chain has several form logins backed by different authenticators | Accepted (D2) | Redemption takes the first form login's slots, as account recovery does; a consumer who needs another bound calls `Redeem` with its own `WithVerificationSlots` |
| The consumer's release is not idempotent | Handled (`sync.OnceFunc`) | Released once |
| Client hangs up while waiting for a slot | Handled, tested (1.2) | An error matching the context's error and `ErrVerificationBusy`; the token is unspent |
| Reset encoder larger than form login's | Accepted, documented (D2) | The count bound holds; the memory bound needs the slots sized for the larger encoder |
| Chain without form login, or Basic-only | Accepted, documented (D2) | No slot. Behaviour unchanged |
| `Redeem` called directly without the option | Accepted, documented (D3) | Unbounded, as today |

## Risks / Trade-offs

- [`Redeem`'s signature gains a variadic parameter] → Source-compatible for every caller. A method value stored as `func(context.Context, string, string) (Result, error)` stops compiling; this is 0.x and stated in the CHANGELOG.
- [The slot is held across the consume and the write] → Bounded by `changeTimeout`, and required so that a busy refusal never spends a token.

## Migration Plan

None. A consumer who calls `Redeem` directly may pass their own slots.

## References

### Researched (accessed 2026-12-02)

- **D1, limits on resource-demanding functions.** [ASVS 5.0.0 V15](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md): 15.1.3 documents resource-demanding functions and their availability defences, including limits on parallel processing, and 15.2.2 has those defences in place.
- **D1, hashing cost as a denial-of-service vector.** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

### Primary documentation

- **D1 and D2, slot semantics, early release, order and wiring.** Reasoned from scrty's own settled specs (`password-reset`, `authentication`, `account-recovery`) and the `password-verification-limits` design.
