# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step: add a no-op stub first.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Concurrency tests use a gate-blocking test encoder, atomics, and request contexts with a deadline, never wall-clock assertions.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./authenticate/... ./httpsec/... ./recovery/... ./session/... ./oidcprovider/... ./policy/... ./internal/... ./store/sqlstore/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd authenticate/passkey/webauthn && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./authenticate/... ./httpsec/... ./recovery/...` and `gofmt -l`

## 1. Slots in the authenticator (D1)

- [x] 1.1 Add `WithPasswordVerificationLimit(slots int, maxWait time.Duration)` and its validation, as a table:
  - `0` slots and `-1` slots → `ErrConfig`, naming slots;
  - a negative wait → `ErrConfig`, naming the wait;
  - `1, 0` → accepted;
  - no option → `GOMAXPROCS` slots and 2 s, read through an `export_test.go` accessor.

  Verified by `go test -run TestNewUsernamePasswordAuthenticator_VerificationLimit -count=1 ./authenticate/`.
- [x] 1.2 Add `TestUsernamePassword_BoundsConcurrentDerivations`, with 2 slots, a gate encoder, and 10 concurrent direct `Authenticate` calls. It asserts:
  - peak in-flight `Match` ≤ 2;
  - none is refused;
  - after the gate opens, all 10 are judged.

  Further rows:
  - unknown usernames (the decoy);
  - a context cancelled while waiting → the context's error, and no slot leaks.

  Red: on today's code the peak is 10. Verified by `go test -run TestUsernamePassword_BoundsConcurrentDerivations -race -count=1 ./authenticate/`.
- [x] 1.3 Add `VerificationSlots`, `AcquireVerification`, the mark, `FirstOf`, and the upgrade-encode slot in `password_upgrade.go`. Table rows:
  - acquisition with 1 slot held and wait 0 → busy;
  - wait 0 with a free slot → granted;
  - an already-cancelled context → busy and the cause, with no slot taken;
  - taken ahead, then `Authenticate` through `FirstOf` → no second wait;
  - a context kept after release → the next derivation takes a slot;
  - another authenticator's mark → takes its own slot;
  - release called twice → no extra token;
  - a `Match` that panics → released (recover in the test, then a second attempt succeeds);
  - `goleak` shows no goroutine or timer left;
  - the decoy, with every slot held and no held slot → waits, then verifies once;
  - the upgrade encode, with every slot held → waits; the slot is released before the write (the store mock checks the free count);
  - `FirstOf` over a resolver and a second password provider → uses the resolver's slots;
  - nested `FirstOf` → resolved;
  - `FirstOf` with no member offering slots → granted at once, release is a no-op.

  Verified by `go test -run 'Verification|FirstOf|Upgrade' -race -count=1 ./authenticate/`.

## 2. Chain password flows (D2)

- [x] 2.1 Add `ErrVerificationBusy` → 503 in the status table and to `TestStatusForErrorCoversEverySentinel`. In form login (`attemptPassword`), Basic and re-proof, acquire after the source check and the automation challenge, and release when `judgePassword` returns. Tests use the real authenticator (1 slot, wait 0), a gate encoder holding the slot, request contexts with a deadline, and mocks. A busy attempt gives:
  - 503 with `Retry-After: 1`;
  - the user loader, `RecordFailure`, the attempt store and the event sink called `Times(0)`;
  - one sampled refusal log under `verification_busy`;
  - the slot count back to full after every path: pre-auth deny, resolver failure, wrong password, success.

  Red: without acquisition, the attempt waits until its deadline and is never answered 503. Verified by `go test -run 'Busy|TestStatusForErrorCoversEverySentinel' -count=1 ./httpsec/`.
- [x] 2.2 Add rows:
  - with every slot held, a concealed locked account and an unlocked one → byte-identical 503 responses;
  - a resolver-failure path while busy → the same 503, with no resolver call;
  - a throttled source, or a failed automation challenge, while every slot is held → refused by that, without waiting;
  - a consumer wrapper that hides the port, with every slot held → no 503, and locked and unlocked both wait until the deadline;
  - a busy error returned by a consumer's own authenticator → 503, not recorded;
  - a client that hangs up during acquisition → logged as a hangup, not `verification_busy`.

  Verified by `go test -run 'Busy' -count=1 ./httpsec/`.
- [x] 2.3 Add a problem-details rendering test: through `prblmsec` on net/http, gin and fiber, a busy refusal keeps `Retry-After: 1` and status 503. Verified by `(cd httpsec/prblmsec && go test -run Busy -count=1 ./...)`, `(cd httpsec/ginsec && go test -run Busy -count=1 ./...)` and `(cd httpsec/fibersec && go test -run Busy -count=1 ./...)`.

## 3. Recovery (D3)

- [x] 3.1 In `httpsec/recovery.go`, `complete` acquires after `sessionBinding` and before `Recover`, only when the request carries a password proof. On busy:
  - 503 with `Retry-After: 1`;
  - `countsAgainstRecoverySource` returns false;
  - no user load and no code check.

  In `recovery/recover.go`, a `PasswordCheck` returning `ErrVerificationBusy` is neither counted nor marked. Rows:
  - an unknown user, a known user with invalid codes, and a known user with valid codes, all busy → identical responses;
  - codes plus a second factor only → no slot taken;
  - the consumer check returns busy → neither counted nor marked.

  Red: without acquisition, the completion waits until its deadline, and is never answered 503. Verified by `go test -run 'Busy' -count=1 ./recovery/... ./httpsec/`.

## 4. Documentation (D4)

- [x] 4.1 Update:
  - the `NewArgon2idEncoder` sizing paragraph;
  - the `Encoder`/`Upgrader` godoc on the parameter-migration window (F5);
  - `WithPasswordVerificationLimit`: its default, memory sizing, the per-authenticator budget, and that `GOMAXPROCS` is read once;
  - `VerificationSlots`: wrappers forward it;
  - the `httpsec` package doc's status table;
  - the `CHANGELOG.md` **Security** and *Changed* entries.

  Check that `go doc ./authenticate/password NewArgon2idEncoder` no longer says the rate limit bounds the total.

## 5. Integration

- [x] 5.1 Run the scoped verification and read its output.
- [x] 5.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run a whole-branch review (Opus) against the four delta specs, then archive.
