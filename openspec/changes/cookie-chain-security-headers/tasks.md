# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`): `httpsec` is imported by every adapter and by the test module, so:

- root: `go test -race -count=1 ./httpsec/...`
- nested:
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet ./httpsec/...` and `gofmt -l .`

## 1. Construction rule (D1)

- [ ] 1.1 Add `TestNew_CookieChainNeedsHeadersDecision`, a table:
  - session cookie and CSRF, with neither headers option → `ErrConfig` whose text names `EnableSecurityHeaders` and `WithoutSecurityHeaders`;
  - a consumer `CookieAuthenticator` with neither → the same;
  - with `EnableSecurityHeaders()` → builds;
  - with `WithoutSecurityHeaders()` → builds;
  - with `WithoutSecurityHeaders()` given before the cookie option → builds;
  - both given → `ErrConfig`;
  - bearer-only with neither → builds.

  Red: write the cases against a stub `WithoutSecurityHeaders` that sets nothing, so the refusal cases fail on their assertion and not on compilation. Verified by the focused run.
- [ ] 1.2 Implement `WithoutSecurityHeaders` and `refuseCookiesWithoutHeaders`. Then update every chain in the tree that registers a cookie authenticator: tests, examples, `httpsectest`, the `test/` kits and the conformance suites. Use `EnableSecurityHeaders()` where the test reads headers or doesn't care, and `WithoutSecurityHeaders()` where a header would change an assertion. Verified by the full scoped run being green.

## 2. Documentation (D2)

- [ ] 2.1 Update the godoc for `EnableSessionCookie`, `CookieAuthenticator`, `EnableSecurityHeaders` and `WithoutSecurityHeaders`, the browser-session section of `httpsec/doc.go`, the README cookie example, and the CHANGELOG (**Security**, **Breaking**). Verified by review against D2, and by `go test ./httpsec/ -run Example` if an example changed.

## 3. Gate

- [ ] 3.1 Run the scoped verification above, and read its output in the main session.
