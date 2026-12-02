# Design

## Context

- **Where the encode runs.** `passwordreset.Manager.Redeem` (`authenticate/passwordreset/redeem.go`) checks everything before it consumes the token at step 7. It then calls `Policy.Change` at step 8, which runs the Argon2id encode, and writes the result. The encode therefore runs after the token is spent.
- **What the handler does before `Redeem`.** `httpsec`'s redeem handler (`httpsec/password_reset.go`, `redeem`) throttles the source, reads the body and calls `Redeem` (line 302). It takes no verification slot.
- **How the other flows bound derivations** (`password-verification-limits`, decision D1):
  - An up-front acquisition through `acquireVerification` (`httpsec/login.go:866`): wait up to the configured time, then refuse as busy with 503 and `Retry-After: 1`. A busy refusal records nothing.
  - Recovery takes the **form-login authenticator's** slot when the chain has form login (`httpsec/recovery.go:309`, `:490`).
  - With no bounded authenticator on the chain, there is no slot to take.
- **Who reaches the encode.** Only a holder of a valid 256-bit reset or invitation token, after the redeem limiter. Invitations last 72 hours.

## Goals / Non-Goals

**Goals:**
- Every Argon2id encode that the chain triggers is bounded by the same slots on a chain that has them.
- A busy refusal never spends a token.

**Non-Goals:**
- **Moving the slot inside `passwordreset`.** The library manager does not know the chain's authenticator. A slot taken between the consume and the encode would turn a busy refusal into a spent token. That breaks the check-then-consume rule in `openspec/config.yaml`.

## Decisions

### D1. Take the slot in the redeem handler, before `Redeem`

- **Mechanism.**
  - The password-reset interceptor gets `slots authenticate.Authenticator`, wired from the chain's form login the way recovery does it.
  - In `redeem`, after the source throttle and the body read, and before `Redeem`, it calls `acquireVerification(ctx, i.slots, busyDeps)`.
  - It defers the release, and passes the held context to `Redeem`.
  - A busy refusal is returned before `Redeem`. It is not passed to `chargesSource`, so nothing is charged and no refusal event is emitted.
- **Order inside the handler.** Throttle, then read the body, then take the slot. A malformed or oversized body is answered as before, however busy the slots are, as recovery does. The slot is then held across `Redeem`'s store I/O as well as its encode. That is accepted:
  - holding one slot per redemption is the bound we want;
  - the I/O is short next to Argon2id;
  - redemptions are rare.
- **Default:** on, wherever the chain has form login.
- **Override:** the slot count and wait come from `WithPasswordVerificationLimit`, the existing option. This change adds no switch to turn the slot off. A switch would only reopen the unbounded path, and `library-design.md` rule 4 says not to accept that silently.
- **Rejected:**
  - **Leaving it documented** (audit option b): an invitation burst is a realistic, legitimate load the bound exists for.
  - **A slot inside `Redeem`**: covered under Non-Goals.

### D2. Documentation

- The `EnablePasswordReset` godoc: the redeem path holds a slot on a chain with form login, and may answer busy.
- `authenticate/passwordreset/doc.go`: the encode is bounded by the HTTP layer, not by the manager. A consumer calling `Redeem` directly bounds it themselves.
- The CHANGELOG **Security** entry (F1 follow-up).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| All slots taken past the wait | Handled, tested (1.2) | 503 with `Retry-After`. The token is unspent |
| Repeated busy refusals from one source | Handled, tested (1.2) | No limiter charge, and no refused-redemption event |
| The slot port (a consumer's authenticator) returns a foreign or unwalkable error | Handled by `acquireVerification` (existing, tested) | Bare busy refusal |
| The consumer's release is not idempotent | Handled by `acquireVerification`'s `sync.OnceFunc` (existing) | Released once |
| `Redeem` fails after the consume (the encode or write fails) | Handled (existing requirement "Failures after the consume spend the token…") | Unchanged, and the slot is released by the deferred call |
| Client hangs up while waiting for a slot | Handled by `acquireVerification` (waits on ctx) | Answer for a cancelled request. The token is unspent |
| Chain without form login | Accepted, documented (D2) | No slot. Behaviour unchanged |
| `Redeem` called directly by a consumer, outside `httpsec` | Accepted, documented (D2) | Unbounded unless the consumer takes a slot |

## Risks / Trade-offs

- [The slot is held across the store I/O] → Accepted under D1. It is the same choice recovery made.

## Migration Plan

None.

## References

### Researched (accessed 2026-12-02)

- **D1, limits on resource-demanding functions.** [ASVS 5.0.0 V15](https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/en/0x24-V15-Secure-Coding-and-Architecture.md): 15.1.3 documents resource-demanding functions and their availability defences, including limits on parallel processing, and 15.2.2 has those defences in place.
- **D1, hashing cost as a denial-of-service vector.** [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

### Primary documentation

- **D1, slot semantics, order and wiring.** Reasoned from scrty's own settled specs (`password-reset`, `authentication`, `account-recovery`) and the `password-verification-limits` design.
