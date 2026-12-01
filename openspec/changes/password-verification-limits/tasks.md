# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step: add a no-op stub first.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Concurrency tests use a gate-blocking test encoder and atomics, not wall-clock assertions.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./authenticate/... ./httpsec/... ./recovery/... ./oidcprovider/... ./policy/... ./internal/... ./store/sqlstore/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd authenticate/passkey/webauthn && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./authenticate/... ./httpsec/... ./recovery/...` and `gofmt -l`

## 1. Verification slots in the authenticator (D1)

- [ ] 1.1 Add `WithPasswordVerificationLimit(slots int, maxWait time.Duration)` and its validation, as a table:
  - `0` slots and `-1` slots → `ErrConfig`, naming slots;
  - a negative wait → `ErrConfig`, naming the wait;
  - `1, 0` → accepted;
  - no option → `GOMAXPROCS` slots and 2 s, read through an `export_test.go` accessor.

  Verified by `go test -run TestNewUsernamePasswordAuthenticator_VerificationLimit -count=1 ./authenticate/`.
- [ ] 1.2 Add `TestUsernamePassword_BoundsConcurrentVerifications`, with 2 slots, wait 0, a gate encoder, and 10 concurrent attempts. It asserts:
  - peak in-flight `Match` ≤ 2;
  - 8 refused with `ErrVerificationBusy`;
  - the user loader called exactly 2 times.

  Further rows:
  - unknown usernames (the decoy);
  - wait 0 with a free slot proceeds.

  Red: on today's code the peak is 10. Verified by `go test -run TestUsernamePassword_BoundsConcurrentVerifications -race -count=1 ./authenticate/`.
- [ ] 1.3 Add `VerificationSlots` and `AcquireVerification` on the authenticator and on `FirstOf` (D1). Table rows:
  - taken ahead, then `Authenticate` with 1 slot → no second wait;
  - the decoy without a held slot, with every slot held → waits and verifies once;
  - another authenticator's mark → takes its own slot;
  - an already-cancelled context → busy and the cause, no slot taken;
  - cancelled while waiting → busy and the cause, slot count unchanged;
  - a `Match` that panics → releases (recover in the test; a second attempt succeeds);
  - release called twice → no extra token;
  - no goroutine or timer left (`goleak` in the test);
  - `FirstOf` over a delegate without the port → not a `VerificationSlots`.

  Verified by `go test -run 'Verification|FirstOf' -race -count=1 ./authenticate/`.

## 2. Chain password flows (D2)

- [ ] 2.1 Add `ErrVerificationBusy` → 503 in the status table and to `TestStatusForErrorCoversEverySentinel`. In form login (`attemptPassword`), Basic and re-proof, acquire after the source check and release after `runRehash`. Tests with the real authenticator (1 slot, wait 0, a gate encoder holding the slot) and mocks:
  - busy → 503 with `Retry-After: 1`;
  - the user loader, `RecordFailure`, the attempt store and the event sink are called `Times(0)`;
  - one sampled refusal log under `verification_busy`.

  Red: today the attempt is judged (401) and charged. Verified by `go test -run 'Busy|TestStatusForErrorCoversEverySentinel' -count=1 ./httpsec/`.
- [ ] 2.2 Add rows:
  - with every slot held, a concealed locked account and an unlocked one → byte-identical 503 responses;
  - a resolver failure path while busy → the same 503, with no resolver call;
  - a throttled source while every slot is held → refused as throttled without waiting;
  - a consumer authenticator without the port → no slot is taken, and the behaviour is unchanged;
  - a busy error returned by a consumer's own authenticator → mapped to 503 and not recorded.

  Verified by `go test -run 'Busy' -count=1 ./httpsec/`.
- [ ] 2.3 Add a problem-details rendering test: a busy refusal through `prblmsec` on net/http, gin and fiber keeps `Retry-After: 1` and status 503. Verified by `(cd httpsec/prblmsec && go test -run Busy -count=1 ./...)` and the gin and fiber nested runs.

## 3. Recovery (D3)

- [ ] 3.1 `recovery.Recoverer.Recover` acquires before checking codes. On busy:
  - codes are not checked and none is spent;
  - not counted and not marked;
  - `countsAgainstRecoverySource` returns false;
  - the endpoint answers 503 with `Retry-After: 1`.

  Rows: valid codes and invalid codes, both busy → identical responses. Red: today there is no slot, and the attempt proceeds. Verified by `go test -run 'Busy' -count=1 ./recovery/... ./httpsec/`.

## 4. Documentation (D4)

- [ ] 4.1 Update:
  - the `NewArgon2idEncoder` sizing paragraph;
  - the `Encoder`/`Upgrader` godoc on the parameter-migration window (F5);
  - `WithPasswordVerificationLimit`, naming its default, memory sizing, and the per-authenticator budget;
  - `VerificationSlots`;
  - the `httpsec` package doc's status table;
  - the `CHANGELOG.md` **Security** and *Changed* entries.

  Check that `go doc ./authenticate/password NewArgon2idEncoder` no longer says the rate limit bounds the total.

## 5. Integration

- [ ] 5.1 Run the scoped verification and read its output.
- [ ] 5.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run a whole-branch review (Opus) against the three delta specs, then archive.
