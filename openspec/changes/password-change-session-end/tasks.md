# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Test doubles follow `use-mockgen`.

**Scoped verification** (`test-scope.md`; `httpsec`, `session` and their transitive dependents):

- root: `go test -race -count=1 ./httpsec/... ./session/... ./authenticate/... ./oidcprovider/... ./policy/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages, and `gofmt -l .`

## 1. Ending other sessions after a change (D1)

- [ ] 1.1 Add `TestPasswordChange_EndsOtherSessionsByDefault`, a table:
  - two sessions of `ada` and one of `bob`; `ada` changes her password from the first;
  - assert `ada`'s second session no longer loads, `ada`'s arriving session works, and `bob`'s session works;
  - assert one `SignInEnded` security event;
  - with `WithoutPasswordChangeSessionRevocation()`, `ada`'s second session works.

  Red: the default case fails on "second session still live". Verified by the focused run.
- [ ] 1.2 Add `TestPasswordChange_SessionRevocationOptionWiring`: the opt-out without `WithPasswordChangeEndpoint` → `ErrConfig`; with it → builds. Red against a stub option that sets nothing. Verified by the focused run.
- [ ] 1.3 Add `TestPasswordChange_EndFollowsTheChange`, a table using a mockgen store double:
  - the consumer's function refuses → `DeleteByUserExcept` is not called and the other session works (red step: force the end before the function, see it fail, revert);
  - `DeleteByUserExcept` fails after a successful function → the change's success answer, the new password authenticates, and a security event reports the sessions were not ended;
  - the caller's context is cancelled after the function returns → the end still runs to completion.

  Red: today no end runs, so the failure-event row fails on its missing event. Verified by the focused run.
- [ ] 1.4 Add `TestPasswordChange_EndKeepsTheArrivingSession`:
  - cookie delivery with rotation → `Set-Cookie` names the successor, the successor works, the arriving session still loads inside its grace window, and other sessions are ended;
  - `WithoutSessionRotation(RotateOnPasswordChange)` → the arriving session works, and other sessions are ended;
  - bearer delivery → the arriving session works, and other sessions are ended.

  Red: with `current` set to the successor, the arriving session fails to load. Verified by the focused run.
- [ ] 1.5 Add `TestPasswordChange_EndsSignInsMadeDuringTheChange`: a blocking `ChangePasswordFunc`; while it blocks, a sign-in with the old password completes; after the change, that session no longer loads. Red as 1.1. Verified by the focused run.
- [ ] 1.6 Add `TestPasswordChange_EndsGrantsOfEndedSignIns` with the provider wired: a grant without `offline_access` from `ada`'s second sign-in is refused after her change; her `offline_access` grant and her own sign-in's grant keep working. Red as 1.1. Verified by the focused run.
- [ ] 1.7 Implement D1 in `resolve` and add the option. Update existing tests that assumed another session survives a change. Verified by the scoped run.

## 2. Documentation (D2)

- [ ] 2.1 Update the godoc for `EnablePasswordChangeGate` (the order of steps), `WithPasswordChangeEndpoint`, `ChangePasswordFunc` and `WithoutPasswordChangeSessionRevocation` (the opt-out, plus the consumer-owned "keep" pattern), `httpsec/doc.go`, the README and the CHANGELOG (`### Security`, `### BREAKING`, naming the grants effect). Verified by review against D2.

## 3. Gate

- [ ] 3.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [ ] 3.2 Run the whole-branch review against this change's spec, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
