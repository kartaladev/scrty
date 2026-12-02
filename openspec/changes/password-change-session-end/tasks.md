# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Test doubles follow `use-mockgen`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./session/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./httpsec/...` and `gofmt -l .`

## 1. Ending other sessions on a change (D1)

- [ ] 1.1 Add `TestPasswordChange_EndsOtherSessionsByDefault`, a table:
  - two sessions of `ada` and one of `bob`; `ada` changes her password from the first;
  - assert the second session of `ada` loads as ended, `ada`'s current session (or its successor) works, and `bob`'s session works;
  - with `WithoutPasswordChangeSessionRevocation()`, `ada`'s second session works.

  Red: the default case fails on "second session still live". Verified by the focused run.
- [ ] 1.2 Add `TestPasswordChange_SessionRevocationOptionWiring`: the opt-out without `WithPasswordChangeEndpoint` → `ErrConfig`; with it → builds. Red against a stub option that sets nothing. Verified by the focused run.
- [ ] 1.3 Add `TestPasswordChange_EndFailureChangesNothing`, a table using a mockgen store double:
  - `DeleteByUserExcept` fails → the answer is a dependency failure, `ChangePasswordFunc` is not called, and grants are not revoked;
  - the context is cancelled during the end → the answer matches the context's error, and the function is not called.

  Red: the function is called today. Verified by the focused run.
- [ ] 1.4 Add `TestPasswordChange_EndComposesWithRotation`:
  - cookie delivery with rotation → `Set-Cookie` names the successor, the successor works, and other sessions are ended;
  - `WithoutSessionRotation(RotateOnPasswordChange)` → the arriving session works, and other sessions are ended.

  Red as 1.1. Verified by the focused run.
- [ ] 1.5 Implement D1 in `resolve` and add the option. Update existing tests that assumed another session survives a change. Verified by the scoped run.

## 2. Documentation (D2)

- [ ] 2.1 Update the godoc for `EnablePasswordChangeGate`, `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and `WithoutPasswordChangeSessionRevocation` (the opt-out, plus the consumer-owned "keep" pattern), `httpsec/doc.go`, the README and the CHANGELOG (**Security**, **Breaking**). Verified by review against D2.

## 3. Gate

- [ ] 3.1 Run the scoped verification above, and read its output in the main session.
