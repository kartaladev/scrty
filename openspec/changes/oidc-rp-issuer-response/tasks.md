# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./authenticate/oidc/... ./httpsec/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./httpsecconformance/... ./oidc/... ./...)`
- `go vet ./authenticate/oidc/... ./httpsec/...`; `gofmt -l .`

## 1. Core check (D1–D3)

- [ ] 1.1 Move `Callback` to `CallbackParams` and add `Provider.IssuerResponse`, as a signature-only step:
  - no behaviour change: the new fields are ignored;
  - every caller found by gopls is updated: `httpsec/oidc_login.go`, `test/httpsecconformance` and the `authenticate/oidc` tests;
  - an unknown `IssuerResponse` value is refused.

  Write `TestNewRegistry_RefusesUnknownIssuerResponse` first, red on "built without error". Verified by the scoped run being green.
- [ ] 1.2 Add `TestCallback_ChecksIssuerResponse`, a table against a discovery stub with and without the flag:
  - match → completes;
  - mismatch → authentication failure with `ErrFlowUnspent`, and the genuine callback then completes;
  - advertised and absent → refused, unspent;
  - not advertised and absent → completes;
  - present and empty → refused;
  - pinned with `Required` and absent → refused;
  - pinned with the default and absent → completes;
  - `Ignored` with mismatch → completes;
  - the WARN log names the reason and not the value.

  Red: the mismatch case completes today. Verified by the focused run.
- [ ] 1.3 Add `TestCallback_ErrorResponseChecksIssuer`: `error=access_denied` with the flow's state and a foreign `iss` → refused, and the flow and cookie stay. Red: the flow is ended today. Verified by the focused run.
- [ ] 1.4 Add `TestCallback_IssuerCheckMetadataFailureLeavesFlow`: a discovery fetch failure during the check → outage, `ErrFlowUnspent`. Verified by the focused run.
- [ ] 1.5 Implement D2 and D3, and parse the metadata flag in `remote.go`. Verified by the scoped run.

## 2. HTTP layer (D4)

- [ ] 2.1 Add `TestOIDCCallback_RefusesRepeatedIss`, and a case where `iss` is present only as a key: `?iss&code=…` is present-and-empty, so refused. Red: a repeat is accepted today. Verified by the focused run.
- [ ] 2.2 Add the conformance case `CallbackIssuerMismatch` in `test/httpsecconformance`, against the test provider kit sending a foreign `iss` → refused on net/http, gin and fiber. Verified by the focused run in `test`.

## 3. Documentation (D5)

- [ ] 3.1 Update the godoc for `Callback`, `CallbackParams` and `Provider.IssuerResponse`, the SSO callback section of `httpsec/doc.go`, and the CHANGELOG (**Security**, **Breaking**). Verified by review against D5.

## 4. Gate

- [ ] 4.1 Run the scoped verification above, and read its output in the main session.
