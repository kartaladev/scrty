# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Concurrency tests use a gate-blocking test encoder, not wall-clock assertions.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./authenticate/... ./httpsec/... ./recovery/... ./oidcprovider/... ./policy/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 . ./httpsecconformance/... ./crossbackend/...)`
- `go vet ./authenticate/... ./httpsec/...` and `gofmt -l`

## 1. Verification slots in the authenticator (D1)

- [ ] 1.1 Add `WithPasswordVerificationLimit(slots int, maxWait time.Duration)` and its validation, as a table:
  - `0` slots and `-1` slots → `ErrConfig`, naming slots;
  - a negative wait → `ErrConfig`, naming the wait;
  - `1, 0` → accepted;
  - no option → `GOMAXPROCS` slots and 2 s, read through an export_test accessor.

  Verified by `go test -run TestNewUsernamePasswordAuthenticator_VerificationLimit ./authenticate/`.
- [ ] 1.2 Add `TestUsernamePassword_BoundsConcurrentVerifications`, with 2 slots, wait 0, a gate encoder, 10 concurrent attempts, and the gate released after all are refused or in flight. It asserts:
  - peak in-flight `Match` ≤ 2;
  - 8 attempts refused with `ErrVerificationBusy`;
  - the user loader called exactly 2 times.

  A second row uses unknown usernames (the decoy). Red: on today's code the peak is 10. Verified by `go test -run TestUsernamePassword_BoundsConcurrentVerifications -race -count=1 ./authenticate/`.
- [ ] 1.3 Add edge rows:
  - a waiting attempt gets the slot once the first releases;
  - context cancelled while waiting gives `errors.Is` both busy and `context.Canceled`, with the slot count unchanged;
  - a `Match` that panics releases its slot (recover in the test, then a second attempt succeeds);
  - `VerifyDecoy` takes a slot.

  Verified by the same command.

## 2. Chain answer (D2)

- [ ] 2.1 Add `ErrVerificationBusy` → 503 with `Retry-After: 1` in the status table and `errors_test.go`. Add a form-login and a Basic test: with a busy authenticator stub, the response is 503, and the source guard mock's `RecordFailure` and the attempt store are called `Times(0)`. Red: today the error falls to the default mapping and is recorded. Verified by `go test -run 'Busy|TestStatusForError' -count=1 ./httpsec/`.
- [ ] 2.2 Add rows to the same tests:
  - known and unknown usernames refused as busy give byte-identical responses;
  - a throttled source is refused as throttled while every slot is held, with no wait;
  - re-proof and the recovery password proof answer 503 when busy.

  Verified by `go test -run 'Busy' -count=1 ./httpsec/ ./recovery/...`.

## 3. Documentation (D3)

- [ ] 3.1 Update:
  - the `NewArgon2idEncoder` sizing paragraph;
  - the `Encoder`/`Upgrader` godoc on the parameter-migration window (F5);
  - `WithPasswordVerificationLimit`, naming its default and the per-authenticator budget;
  - the `httpsec` package doc's status table;
  - the `CHANGELOG.md` **Security** and *Changed* entries.

  Verified by review against D3.

## 4. Integration

- [ ] 4.1 Run the scoped verification and read its output.
- [ ] 4.2 Final gate: run `make check` and `make spec-check`, and read their output after the last code edit.

## Workflow follow-up

- Run a whole-branch review (Opus) against both delta specs, then archive.
