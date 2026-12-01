# Proposal

## Why

A security audit of v0.7.0 (finding F1) reported that a concurrent burst of logins from one source runs far more password verifications than the source limit allows. Each verification allocates the encoder's memory: 64 MiB with the default Argon2id. **REPRODUCED** in a disposable v0.7.0 export by `TestFormLogin_BurstIsBoundedByTheSourceLimit`:

- **Concurrent:** 40 concurrent wrong-password requests from one IP, against a source limit of 5, ran 40 verifications with 40 in flight at once. Every request got 401 and none was throttled. The result was the same for known users, unknown users (the decoy path) and Basic auth.
- **Serial control:** the same 40 requests sent one at a time ran 5 verifications.
- **Memory:** with the real encoder, process memory grew by about 2.4 GiB for one burst. This figure is indicative, from a single run.

The overshoot of the source limit is **documented and spec-pinned**. `ratelimit/guard.go` says a burst can exceed the limit "by up to the burst's concurrency", and the rate-limiting spec keeps check-then-record for source guards, with the scenario "Source guards keep their burst bound". It is not a defect, and this change does not alter it.

Two real gaps remain:

1. **No bound on concurrent verifications.** Memory is linear in attacker concurrency, so a burst, or many sources at once, can exhaust the process.
2. **Wrong godoc.** `NewArgon2idEncoder` says "What bounds the total is the rate limit on login attempts, not this encoder", which the guard's own documentation contradicts.

Finding F5 is the companion. During a parameter migration, a stored hash with older parameters costs its own parameters while the decoy for an unknown user costs the current ones. **REPRODUCED** as a parameter difference by `TestPassword_DecoyCostMatchesLegacyHash`; wall-clock time was not measured. The password-encoding spec promises equal cost only for hashes with the same parameters, so the remedy is documentation.

## What Changes

- **A bound on concurrent verifications, on by default.** The built-in password authenticator holds a fixed number of verification slots: `runtime.GOMAXPROCS(0)` at construction, at least 1. A slot is taken before the user is resolved, so known and unknown users wait alike, and it covers the decoy verification too.
- **A bounded wait.** A request that cannot get a slot waits at most 2 seconds by default, or less if its context ends first. It is then refused with the new `authenticate.ErrVerificationBusy`.
- **One override:** `authenticate.WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. Slots must be at least 1 and the wait at least 0, where 0 means refuse at once. Any other value is a configuration error.
- **How the chain answers a busy refusal.**
  - Form login, Basic auth, re-proof and recovery's password proof answer 503 with `Retry-After: 1`.
  - Nothing is recorded against the source or the username, because no password was judged.
  - The refusal is logged through the sampled refusal log.
- **Documentation.**
  - Correct the `NewArgon2idEncoder` sizing paragraph: the slot bound caps memory, and the source limit caps sustained guessing, not concurrency.
  - Document the F5 migration window next to `Upgrader` and in the password-encoding godoc.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `authentication`: a new requirement bounds concurrent password verifications by default, with an override.
- `http-security-chain`: a new requirement answers a busy verification with 503 and records nothing.

## Impact

- **Code:**
  - `authenticate/password.go`: the slots, the option, and acquiring a slot in `Authenticate` and `VerifyDecoy`;
  - `authenticate/authenticate.go`: the sentinel;
  - `httpsec/login.go` and `httpsec/errors.go`: no recording, and the 503 mapping;
  - godoc in `authenticate/password/argon2id.go` and `encoder.go`.
- **Behaviour change:** a large legitimate burst beyond the slots and the wait now gets 503 instead of waiting without bound. Recorded under **Security** and *Changed* in `CHANGELOG.md`.
- **Unchanged:** source guards, lockout, and the rate-limiting spec.
- **Dependencies:** none.
