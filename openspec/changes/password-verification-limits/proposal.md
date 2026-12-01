# Proposal

## Why

A security audit of v0.7.0 (finding F1) reported that a concurrent burst of logins from one source runs far more password verifications than the source limit allows. Each verification allocates the encoder's memory: 64 MiB with the default Argon2id.

**REPRODUCED** in a disposable v0.7.0 export by `TestFormLogin_BurstIsBoundedByTheSourceLimit`, run with `go test -run TestFormLogin_BurstIsBoundedByTheSourceLimit -count=1 -v ./httpsec/`:
- **Concurrent:** 40 concurrent wrong-password requests from one IP, against a source limit of 5, ran 40 verifications with 40 in flight. The output read `Match calls=40 peak in-flight=40 responses 401=40 throttled=0`. The result was the same for unknown users (the decoy path) and for Basic auth.
- **Serial control:** the same 40 requests sent one at a time ran 5 verifications.
- **Memory:** process memory grew by about 2.4 GiB with the real encoder. This figure is indicative, from a single run.

The overshoot of the source limit is **documented and spec-pinned**:
- `ratelimit/guard.go` says a burst can exceed the limit "by up to the burst's concurrency";
- the rate-limiting spec keeps check-then-record for source guards, with the scenario "Source guards keep their burst bound".

It is not a defect, and this change does not alter it. Two real gaps remain:

1. **No bound on concurrent verifications.** Memory is linear in attacker concurrency, from one burst or from many sources at once.
2. **Wrong godoc.** `NewArgon2idEncoder` says "What bounds the total is the rate limit on login attempts, not this encoder".

Finding F5 is the companion. During a parameter migration, a stored hash with older parameters costs its own parameters, while the decoy for an unknown user costs the current ones. **REPRODUCED** as a parameter difference by `TestPassword_DecoyCostMatchesLegacyHash` (`go test -run TestPassword_DecoyCostMatchesLegacyHash -count=1 -v ./authenticate/`), with output `decoy(unknown user)=argon2id$19456$4$4 legacy-hash user=argon2id$19456$2$4`. Wall-clock time was not measured. The password-encoding spec promises equal cost only for hashes with the same parameters, so the remedy is documentation.

## What Changes

- **Verification slots, on by default.** The built-in password authenticator holds `runtime.GOMAXPROCS(0)` slots, at least 1, read at construction.
  - It offers them through a new optional port, `authenticate.VerificationSlots`. `FirstOf` forwards it to its first delegate that offers it.
  - An attempt that cannot get a slot within the wait bound (2 s by default, or sooner if its context ends) is refused with the new `authenticate.ErrVerificationBusy`.
  - Override: `authenticate.WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. Slots below 1 or a negative wait is a configuration error.
- **The slot is taken before anything account-specific.**
  - Form login, Basic auth and re-proof take it right after the source check, before the identifier is resolved or the lock judged.
  - Account recovery takes it before the codes are checked.
  - The slot is held through the verification and any hash-upgrade encode.
  - So a busy answer is the same for every account and every account state (locked, unknown, held), and costs no user-store load.
  - A direct caller of `Authenticate` gets the slot taken inside the authenticator. The decoy takes one only when none is held, waiting on its context alone, so it always does its work.
- **How the chain answers a busy refusal.**
  - Form login, Basic auth, re-proof and the recovery endpoint answer 503 with `Retry-After: 1`.
  - Nothing is recorded against the source, the username or the recovery limit, because nothing was judged.
  - No refusal event is emitted, and the refusal is logged through the sampled refusal log.
- **Documentation.**
  - Correct the `NewArgon2idEncoder` sizing paragraph.
  - Document the F5 migration window next to `Upgrader`.
  - Say that a consumer's own authenticator gets no slots unless it offers the port.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `authentication`: new requirements bound concurrent verifications by default and define the slot port.
- `http-security-chain`: a new requirement takes the slot before resolution in the password flows and answers busy with 503, recording nothing.
- `account-recovery`: a new requirement takes the slot before the codes are checked, and answers busy without counting or marking.

## Impact

- **Code:**
  - `authenticate/password.go`, `authenticate/authenticate.go` and `authenticate/firstof.go`: the slots, the port, the sentinel and the option;
  - `httpsec/login.go`, `httpsec/basic.go`, `httpsec/reauth_password.go`, `httpsec/recovery.go` and `httpsec/errors.go`: acquire, answer and status;
  - `recovery/recover_complete.go` and `recovery/recover.go`: acquire before the codes are checked; busy is neither counted nor marked;
  - godoc in `authenticate/password/argon2id.go` and the encoder doc.
- **Behaviour change:** a legitimate burst beyond the slots and the wait now gets 503 instead of waiting without bound. Recorded under **Security** and *Changed* in `CHANGELOG.md`.
- **Unchanged:** source guards, lockout, the decoy's signature, and the rate-limiting spec.
- **Dependencies:** no behavioural dependency. Shared files need a rebase in whichever order the changes land:
  - `httpsec/errors.go` and `errors_test.go` with `session-cookie-duplicates`, `session-bearer-confinement` and `password-reset`;
  - `httpsec/login.go` with `session-bearer-confinement`.
