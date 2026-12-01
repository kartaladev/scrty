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

- **Derivations bounded, on by default.** The built-in password authenticator runs at most `runtime.GOMAXPROCS(0)` derivations at once, at least 1, read at construction. That covers verifications, decoys and the encode of a hash upgrade. Inside the authenticator, a derivation without a held slot **waits** for one, bounded only by its context, and is never refused. This keeps memory bounded for every caller, without letting a busy answer depend on what the authenticator found.
- **Busy exists only at acquisition.** The new optional port `authenticate.VerificationSlots` takes a slot ahead of an attempt. It waits at most the acquisition wait (2 s by default) and otherwise refuses with the new `authenticate.ErrVerificationBusy`.
  - `FirstOf` offers the port through the member that decides passwords. When none offers slots, it grants one at once.
  - Override: `authenticate.WithPasswordVerificationLimit(slots int, maxWait time.Duration)`. Slots below 1 or a negative wait is a configuration error.
- **Where the chain takes the slot.**
  - Form login, Basic auth and re-proof take it after the source check and the automation challenge, before the identifier is resolved or the lock judged. They release it when the password judgement returns.
  - The recovery endpoint takes it before the user is loaded, only when the completion carries a password proof.
  - A busy answer is therefore the same for every account and account state, and costs no user-store load.
- **How the chain answers a busy refusal.**
  - 503 with `Retry-After: 1`, set by each flow on the writer.
  - Nothing is recorded against the source, the username or the recovery limit, and no refusal event is emitted.
  - It is logged through the sampled refusal log, apart from a caller that hung up.
- **The status table and the public error list gain the busy error** (http-error-propagation, MODIFIED).
- **Documentation.**
  - Correct the `NewArgon2idEncoder` sizing paragraph.
  - Document the F5 migration window next to `Upgrader`.
  - Advise wrappers to forward `VerificationSlots`. Without it there is no busy answer, only waiting.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `authentication`: new requirements bound derivations by default and define the slot port, where only acquisition can refuse as busy.
- `http-security-chain`: a new requirement takes the slot before resolution in the password flows and answers busy with 503, recording nothing.
- `account-recovery`: a new requirement takes the slot before the user is loaded, for a completion with a password proof.
- `http-error-propagation`: the status table gains the 503 row, and the stable public error list gains the busy error.

## Impact

- **Code:**
  - `authenticate/password.go`, `authenticate/password_upgrade.go`, `authenticate/authenticate.go` and `authenticate/firstof.go`: the slots, the port, the sentinel, the option and the upgrade-encode slot;
  - `httpsec/login.go`, `httpsec/basic.go`, `httpsec/reauth_password.go`, `httpsec/recovery.go` and `httpsec/errors.go`: acquire, answer and status;
  - `recovery/recover.go`: busy from a password check is neither counted nor marked;
  - godoc in `authenticate/password/argon2id.go` and the encoder doc.
- **Behaviour change:** a legitimate burst beyond the slots and the wait now gets 503 instead of waiting without bound. Recorded under **Security** and *Changed* in `CHANGELOG.md`.
- **Unchanged:** source guards, lockout, the decoy's signature, and the rate-limiting spec.
- **Dependencies:** no behavioural dependency. Shared files need a rebase in whichever order the changes land:
  - `httpsec/errors.go`, `errors_test.go` and the http-error-propagation table with `session-cookie-duplicates`, `session-bearer-confinement` and `password-reset`, which add rows or sentinels;
  - `httpsec/login.go` with `session-bearer-confinement`.

  `password-reset` makes `Policy.Change` reachable by a reset-token holder. Its derivations are not bounded by these slots (Failure modes).
