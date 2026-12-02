# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`; `authenticate/oidc`, `httpsec` and their transitive dependents):

- root: `go test -race -count=1 ./authenticate/... ./httpsec/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
  - `(cd store/gormstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages; `gofmt -l .`

## 1. Core check (D1–D3)

- [x] 1.1 Move `Callback`, `AbortFlowNext` and `AbortFlow` to `CallbackParams`, and add `Provider.IssuerResponse`, as a signature-only step:
  - no behaviour change: the new fields are ignored;
  - every caller found by gopls is updated: `httpsec/oidc_login.go:162, :356`, `httpsec/chain_test.go:1689, :1737, :1870`, `test/httpsecconformance/oidc_scenarios.go:161, :346`, `oidc_assurance_scenarios.go:79`, `test/oidc/brokered_signin_test.go:290`, and the 26 `authenticate/oidc` tests;
  - an unknown `IssuerResponse` value, and two providers sharing an issuer while pinning conflicting endpoints or key-set URIs, are refused by `NewRegistry`; two registrations at one server (same issuer, discovered or the same pinned metadata) are accepted.

  Write `TestNewRegistry_RefusesUnknownIssuerResponse` and `TestNewRegistry_SharedIssuer` (a table: conflicting pinned token endpoint, authorization endpoint or key-set URI refused; two discovered providers, and two with the same pinned metadata, accepted) first, red on "built without error" for the refused rows. Verified by the scoped run being green.
- [x] 1.2 Add `TestCallback_ChecksIssuer`, a table over discovered (flag true and false) and pinned providers and the three settings:
  - matching → completes;
  - mismatching, and a trailing-slash difference → `ErrIssuerMismatch` and `ErrFlowUnspent`, and the flow then completes with the right `iss`;
  - absent with the flag true, or `Required` → `ErrIssuerMissing`, unspent;
  - absent with the flag false or pinned `Auto` → completes;
  - matching `iss` from a non-advertising provider → completes;
  - `iss=` (`IssuerPresent` true, empty) → `ErrIssuerMismatch`;
  - `Issuer` set, `IssuerPresent` false → checked as present;
  - `Ignored` with a foreign `iss`, and with `iss=` → completes;
  - a parked-request flow refused on `iss` → `ErrFlowUnspent`, and no `Next`.

  Red: the new fields are ignored, so the refusal rows complete. Verified by the focused run.
- [x] 1.3 Add `TestAbortFlowNext_ChecksIssuer`, a table:
  - an error response with a foreign `iss` → `ErrIssuerMismatch`, the flow still completable;
  - an error response from an advertising provider without `iss` → `ErrIssuerMissing`, the flow still completable;
  - an error response with a matching `iss` → the flow ended, and a parked flow's `next` returned.

  Red: today the abort ends the flow for the first two rows. Verified by the focused run.
- [x] 1.4 Add `TestCallback_IssuerCheckDiscoveryOutage`: an `Auto` provider, its metadata expired by a fake clock past the TTL after `Authorize`, discovery unreachable, no `iss` → the discovery outage joined with `ErrFlowUnspent`, not an authentication failure. A present `iss` in the same state → compared with no fetch. Red: today the flow is spent and the failure comes at the exchange. Verified by the focused run.
- [x] 1.5 Implement D2 and D3, add `ErrIssuerMismatch` and `ErrIssuerMissing`, and parse the flag in `remote.go`. Verified by the `authenticate/oidc` scope with `-race`.

- [x] 1.6 Decode `authorization_response_iss_parameter_supported` apart from the rest of the discovery document, and read it only at D2 step 4. Replace the discovery-level rows of `TestDiscovery_RefusesMalformedDocument` for a mistyped flag with `TestCallback_MistypedIssuerFlag`, a table:
  - a mistyped flag (`"true"`, `1`, `[]`) for an `Ignored` provider, a `Required` provider with `iss`, and an `Auto` provider with a matching `iss` → completes, and `Authorize` succeeds;
  - the same for an `Auto` provider with no `iss` → `ErrDiscoveryFailed` with the "wrong type" text, joined with `ErrFlowUnspent`, the value not echoed, and the flow then completes with a matching `iss`;
  - `null` and a missing flag → read as false.

  Red: today the `Ignored` and `Required` rows fail at `Authorize` with the wrong-type discovery error. Verified by the `authenticate/oidc` scope with `-race`.

## 2. HTTP layer (D4)

- [x] 2.1 Add `TestOIDCCallback_PassesIssuer`, a table over the handler:
  - `iss` forwarded with its presence from the key set; `?iss` and `?iss=` both present;
  - `iss=https%3A%2F%2Fa.example` decoded once and matching;
  - a repeated `iss` refused, including for an `Ignored` provider;
  - an `ErrIssuerMismatch` or `ErrIssuerMissing` refusal logs the reason (`issuer-mismatch`, `issuer-missing`), never the value, and emits no refused-login event, including for a forged callback with a made-up cookie and state;
  - a parked request whose error response carries a foreign `iss` gets the plain refusal, no redirect, the cookie kept;
  - a parked request refused on `iss` gets the plain refusal, no redirect, the cookie kept.

  Red: `iss` is not forwarded or refused when repeated. Verified by the focused run.
- [x] 2.2 Let the test provider kit (`test/oidc/idp.go`) send `iss` and advertise the flag, by option. Add a conformance case over a real connection: a foreign `iss` is refused and the genuine callback then completes. Verified by the test-module scope.

## 3. Documentation (D5)

- [x] 3.1 Update the godoc listed in D5, the `httpsec/doc.go` SSO callback section, and the CHANGELOG (`### Security`, `### BREAKING` with the migration snippet). Verified by review against D5.

- [x] 3.2 Add to the CHANGELOG's `### BREAKING` that `AbortFlow` and `AbortFlowNext` can now return `ErrIssuerMismatch`, `ErrIssuerMissing` or `ErrDiscoveryFailed` joined with `ErrFlowUnspent`, and that a caller keeps the flow cookie and treats none of them as a store fault; and that a mistyped flag fails an `Auto` callback without `iss`. State in the `CallbackParams` godoc and the migration snippet that a direct caller refuses a repeated `iss` before calling. Verified by review against D5.

## 4. Gate

- [x] 4.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [x] 4.2 Run the whole-branch review against every requirement in this change's spec, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
