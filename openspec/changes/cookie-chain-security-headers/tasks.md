# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`): `httpsec` and its transitive dependents:

- root: `go test -race -count=1 ./httpsec/... ./authenticate/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages, and `gofmt -l .`

## 1. Construction rule (D1)

- [x] 1.1 Add `TestNew_CookieChainNeedsFramingProtection`, a table:
  - session cookie and CSRF, with neither option → `ErrConfig` whose text names `frame-ancestors`, the framing-only form and `WithoutSecurityHeaders`;
  - a consumer `CookieAuthenticator` with neither → the same;
  - with `EnableSecurityHeaders()` → builds;
  - with `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))` → builds, and a document response carries that policy;
  - with the layer and `WithoutHeader("Content-Security-Policy")` → `ErrConfig`;
  - with the layer and `WithCSPReportOnly()` → `ErrConfig`;
  - with the layer and a CSP without `frame-ancestors`, or with `frame-ancestors *` → `ErrConfig`;
  - with framing forbidden only in a route-matched profile → `ErrConfig`;
  - with `WithoutSecurityHeaders()` → builds; given before the cookie option → builds;
  - both the layer and the opt-out → `ErrConfig`, also on a bearer-only chain;
  - bearer-only with neither → builds; bearer-only with the opt-out → builds;
  - no CSRF decision and no framing protection → the CSRF error;
  - an OIDC-provider cookie chain with the opt-out and without `WithOIDCPagesCarryFrameAncestors` → the OIDC framing error.

  Red: write the cases against a stub `WithoutSecurityHeaders` that sets nothing and a check that returns nil, so the refusal cases fail on their assertion and not on compilation. Verified by the focused run.
- [x] 1.2 Implement `WithoutSecurityHeaders`, the `headersOptOut` field in `httpsec/options.go`, and `refuseCookiesWithoutFramingProtection` in `httpsec/headers.go`, called from `validate()` after `refuseCookiesWithoutCSRF`. Then update every chain that registers a cookie authenticator:
  - `httpsec` tests and examples: `base_path_answering_internal_test.go`, `csrf_token_test.go`, `example_resource_server_two_chains_test.go`, `example_session_cookie_test.go`, `export_test.go`, `helpers_test.go`, `oidc_cookie_test.go`, `session_cookie_*_test.go`, `session_delivery_port_test.go`, `signals_endpoint_test.go`, and any other test the scoped run names;
  - `httpsec/fibersec/session_cookie_encryptcookie_test.go` and `session_cookie_wire_test.go`;
  - `test/httpsecconformance/session_cookie_scenarios.go`.

  Use `EnableSecurityHeaders()` where the test reads headers or doesn't care, and `WithoutSecurityHeaders()` where a header would change an assertion. Verified by the full scoped run being green.

## 2. Documentation (D2)

- [x] 2.1 Update the godoc for `EnableSessionCookie`, `CookieAuthenticator`, `EnableSecurityHeaders` (with the framing-only form) and `WithoutSecurityHeaders` (with the OIDC waiver), the browser-session section of `httpsec/doc.go`, the README cookie example and a "Security headers" paragraph beside the CSRF one, and the CHANGELOG (`### Security`, `### BREAKING`). Verified by review against D2, and by `go test ./httpsec/ -run Example`.

## 3. Gate

- [ ] 3.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [ ] 3.2 Run the whole-branch review against this change's spec, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
