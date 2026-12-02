# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step. A row that already passes on `main` gets its red step by temporarily inverting the code (for example forcing `strings.ToLower`, or forcing the fold off), watching it fail, and reverting.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`; `httpsec` and its transitive dependents):

- root: `go test -race -count=1 ./httpsec/... ./authenticate/... ./store/sqlstore/... ./internal/...`
- nested:
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd store/pgxstore && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./...)`
- `go vet` over the same packages; `gofmt -l .`

## 1. Matchers follow a declared fold (D1)

- [x] 1.1 Add `RouteFolding` to `httpsec` with its godoc (default: not implemented means exact comparison; how a consumer predicate reads it; a consumer wrapper must forward it). Verified by `go doc ./httpsec RouteFolding` and by 1.2 compiling against it.
- [x] 1.2 Add `TestPathMatchers_FollowDeclaredCaseFold`, a table over the exact, prefix and pattern matchers, using a test `Request` that declares case folding:
  - `/ADMIN/users` against the prefix `/admin` → match;
  - `/admin` against the exact argument `/Admin` → match;
  - the pattern `/api/*/orders` against `/API/v1/ORDERS` → match;
  - the pattern `/API/**` against `/api/x/Y` → match;
  - `/%41DMIN` (decoded `/ADMIN`) against `/admin` → match;
  - `Not(RequestWithPathPrefix("/admin"))` against `/ADMIN` → no match;
  - `/Key` with U+212A against `/key` → no match (passes on `main`: red by forcing `strings.ToLower`);
  - `/Ä` against `/ä` → no match (red as the previous row).

  Red: the case rows fail on the case-sensitive comparison. Verified by the focused run, then the root scope.
- [x] 1.3 Add `TestPathMatchers_FollowDeclaredTrailingSlashFold`:
  - `/admin/users/` against the exact `/admin/users` → match;
  - `/admin/users//` against the exact `/admin/users` → match (unit only; the chain refuses `//` first);
  - `/admin/` against the pattern `/admin` → match;
  - `/` against `/` → match (passes on `main`: red by forcing the trim to return `""`);
  - with no fold declared, `/admin/` against `/admin` → no match (red by forcing the fold on).
- [x] 1.4 Add `TestPathMatchers_ExactWithoutDeclaration`: the existing case and slash scenarios still hold for a `Request` that does not implement `RouteFolding`. It passes before and after; its red step forces folding on. Verified by the focused run.
- [x] 1.5 Add `BenchmarkPathMatchers_Folded` for the exact, prefix and pattern matchers, on a path holding capitals, beside the existing matcher benchmark. Compare with `benchstat`, and record the figures in the dispatch report. Verified when the folded paths allocate nothing per call.
- [x] 1.6 Add `TestChain_KeepsRouteFoldingAcrossClientResolution`: a chain with `WithHTTPSDeployment`, and one with `EnableTrustedProxies`, over a test `Request` that declares case folding; a deny rule on the prefix `/admin` refuses `/ADMIN/users`. Red: `resolvedRequest` hides the declaration, so the request passes. Then add `FoldsRoutes` to `resolvedRequest`, forwarding to the wrapped request. Verified by the focused run, then the root scope.

## 2. fibersec declares fiber's routing (D2)

- [x] 2.1 Add `TestRequest_FoldsRoutesFollowsServingApp`, a fibersec table:
  - the four combinations of `CaseSensitive` and `StrictRouting`, and `UnescapePath` (added after review), asserting `FoldsRoutes()`;
  - one `Middleware` handler registered on two apps with different settings: each request reports its own app's fold;
  - a sub-app with `CaseSensitive: true` mounted under a default parent: a request to the sub-app reports the parent's fold;
  - concurrent requests on two apps under `-race`.

  Red: fibersec's request does not implement the interface, so the type assertion fails the test. Verified by the focused run in `httpsec/fibersec`.
- [x] 2.2 Implement: `FoldsRoutes` answers from `r.c.App().Config()`, read once per request when fibersec builds the request (design D2). Nothing is cached across requests, and no option is added. Run the fibersec scope with `-race`.

## 3. Conformance over fiber's real router (spec "The fiber adapter declares fiber's routing fold")

- [x] 3.1 Let a conformance scenario set fiber's `CaseSensitive` and `StrictRouting` (a `ChainSpec` field, read by `test/httpsec_fiber_test.go`). Add the case `DenyRuleCoversRoutedVariants` to `test/httpsecconformance`, over a real connection, with permit-authenticated plus deny without role `admin`:
  - fiber defaults, deny on the prefix `/admin`: `/ADMIN/users` → refused, handler not run;
  - fiber defaults, deny exactly `/admin/users`: `/admin/users/` → refused, handler not run;
  - fiber defaults with `WithHTTPSDeployment`: `/ADMIN/users` → refused, handler not run;
  - fiber defaults, a header profile on the prefix `/api`: `/API/x` carries that profile's headers;
  - a sub-app with `CaseSensitive: true` mounted under a default parent: `/V1/ADMIN/users` → refused;
  - fiber with `CaseSensitive` and `StrictRouting` true: `/ADMIN/users` → 404 from fiber, handler not run;
  - net/http and gin: `/ADMIN/users` → no `/admin/users` handler runs.

  Red: fiber with defaults reaches the handler. Verified by the focused run in `test`, then the test-module scope.

## 4. Documentation (D3, D4)

- [x] 4.1 Add the "Routing and path matching" section to `httpsec/fibersec/doc.go`: what is folded and why, how to get exact matching, that predicates see `Path()` unfolded, that a consumer `Request` wrapper must forward `FoldsRoutes`, and the permit-direction limit of D4. Verified by `go doc ./httpsec/fibersec` reading as stated.
- [x] 4.2 Update the `RequestWithPath`, `RequestWithPathPrefix` and `RequestWithPathPattern` godoc to name the fiber fold, the D4 limit, and fiber beside ServeMux for `%2F`. Rewrite every text D3 lists as becoming false. Update the README fiber section. Add CHANGELOG `### Security` (F8-residual) and `### BREAKING` entries naming rules, header profiles, bearer confinement and the D4 permit limit. Verified by review against D3 and D4.

## 5. Gate

- [ ] 5.1 Run the scoped verification above after the last code change, and read its output in the main session.
- [ ] 5.2 Run the whole-branch review against every requirement in this change's specs, then the full gate: `make check` and `make spec-check`. Read the output in the main session.
