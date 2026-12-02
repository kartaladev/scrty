# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`. Test doubles follow `use-mockgen` (the `authenticate.VerificationSlots` double).

**Scoped verification** (`test-scope.md`; `passwordreset`, `httpsec` and their transitive dependents):

- root: `go test -race -count=1 ./authenticate/... ./httpsec/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages, and `gofmt -l .`

## 1. `Redeem` holds slots (D1)

- [x] 1.1 Add `RedeemOption`, `WithVerificationSlots` and the variadic parameter to `Redeem` as stubs that change nothing, with their godoc. Verified by `go doc ./authenticate/passwordreset WithVerificationSlots` and by 1.2 compiling.
- [x] 1.2 Add `TestRedeem_TakesSlotForALiveToken`, a table with the slots double:
  - a valid token, slot granted → succeeds; acquire called once, release called once;
  - an unknown token → invalid reset; acquire never called;
  - an empty token → invalid reset; acquire never called;
  - a valid token, slot busy → error matching `authenticate.ErrVerificationBusy`; the same token then redeems with a free slot;
  - a valid token, the caller's context cancelled while waiting → error matching the context's error and `ErrVerificationBusy`; the token is unspent;
  - the port returns a foreign error → matches `ErrVerificationBusy`, and the port's text is absent;
  - no option, or a nil slots value → succeeds, no acquisition.

  Red: the stubs take no slot, so the acquire assertions and the busy rows fail. Verified by the focused run.
- [x] 1.3 Add `TestRedeem_ReleasesSlotBeforeEndingSignIns`, a table:
  - a session store whose end blocks until released → the slot is released before the end starts (the double records the order);
  - a notice sender that blocks → the slot is already released;
  - `admit` refuses (policy, deactivated user, consumer check) → released, and the token is usable;
  - `change` fails after the consume → released, and the `SpentError` is unchanged;
  - a consumer check that panics → released by the deferred call;
  - a release that is not idempotent → called once.

  Red: no release happens today. Verified by the focused run.
- [x] 1.4 Implement D1 in `redeem.go`: acquire after `route`, run `tokens.Redeem` and `change` under the held context, release after `change` returns and on every earlier exit. Verified by the `passwordreset` scope with `-race`.

## 2. The chain passes form login's slots (D2)

- [x] 2.1 Add `TestPasswordReset_RedeemHoldsFormLoginSlot`, a table over the endpoint with the slots double as the form-login authenticator:
  - a slot free → the change succeeds; one acquire and one release;
  - every slot busy, valid token → 503 with `Retry-After: 1`, the token unspent, no limiter charge, no refused-redemption event;
  - every slot busy, empty body, missing token or an unparseable body → the invalid-reset answer, no acquisition;
  - a body over the limit → refused as today, no acquisition;
  - a chain without form login → no acquisition, behaviour unchanged.

  Red: the handler passes no option, so the acquisition and busy rows fail. Verified by the focused run.
- [x] 2.2 Implement D2: `slots` from `c.formLogin()` in `wirePasswordReset`, the option passed to `Redeem`, and `answerBusy` on a busy error before `chargesSource`. Verified by the `httpsec` scope with `-race`.

## 3. Documentation (D3)

- [ ] 3.1 Update the godoc for `Redeem`, `WithVerificationSlots` and `EnablePasswordReset` (with the encoder-sizing note), the `# Timing` section of `authenticate/passwordreset/doc.go`, and the CHANGELOG `### Security` entry, naming the `Redeem` signature change. Verified by review against D3.

## 4. Gate

- [ ] 4.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [ ] 4.2 Run the whole-branch review against this change's spec, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
