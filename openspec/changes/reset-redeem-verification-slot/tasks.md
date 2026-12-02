# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Test doubles follow `use-mockgen`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/... ./authenticate/passwordreset/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./httpsec/...` and `gofmt -l .`

## 1. A slot around redemption (D1)

- [ ] 1.1 Add `TestPasswordResetRedeem_HoldsVerificationSlot`, using a chain with form login whose authenticator is a mockgen `VerificationSlots` double:
  - a valid redemption → `AcquireVerification` is called once before `Redeem`, and the release is called;
  - a malformed body → no acquisition.

  Red: no acquisition happens. Verified by the focused run.
- [ ] 1.2 Add `TestPasswordResetRedeem_BusyLeavesTokenUnspent`, a table:
  - the acquisition returns `ErrVerificationBusy` → 503 with `Retry-After`, the token then redeems successfully, the redeem limiter is uncharged, and no refused-redemption event is emitted;
  - the acquisition returns a foreign error → the same busy answer.

  Red: today the redemption runs and spends the token. Verified by the focused run.
- [ ] 1.3 Add `TestPasswordResetRedeem_NoFormLoginTakesNoSlot`: a chain with password reset and no form login redeems as before. It passes before and after. Show it can fail by temporarily wiring a refusing slot, then revert. Verified by the focused run.
- [ ] 1.4 Implement D1: wire the form-login authenticator into the interceptor, and acquire before `Redeem`. Verified by the scoped run.

## 2. Documentation (D2)

- [ ] 2.1 Update the `EnablePasswordReset` godoc, `authenticate/passwordreset/doc.go` and the CHANGELOG (**Security**). Verified by review against D2.

## 3. Gate

- [ ] 3.1 Run the scoped verification above, and read its output in the main session.
