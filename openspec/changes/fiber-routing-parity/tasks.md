# Tasks

Every task is test-first:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm it fails on its assertion, for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run.

Table tests follow `table-test`.

**Scoped verification** (`test-scope.md`):

- root: `go test -race -count=1 ./httpsec/...`
- nested:
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- test module: `(cd test && go test -race -count=1 ./httpsecconformance/... ./...)`
- `go vet ./httpsec/...`, and the same in fibersec; `gofmt -l .`

## 1. Matchers follow a declared fold (D1)

- [ ] 1.1 Add `RouteFolding` to `httpsec` with its godoc (default: not implemented means exact comparison; how a consumer predicate reads it). Verified by `go doc ./httpsec RouteFolding` and by 1.2 compiling against it.
- [ ] 1.2 Add `TestPathMatchers_FollowDeclaredCaseFold`, a table over the exact, prefix and pattern matchers, using a test `Request` that declares case folding:
  - `/ADMIN/users` against the prefix `/admin` → match;
  - `/admin` against the exact argument `/Admin` → match;
  - `/Key` with U+212A against `/key` → no match;
  - `/Ä` against `/ä` → no match;
  - the pattern `/api/*/orders` against `/API/v1/ORDERS` → match.

  Red: all of them fail on the case-sensitive comparison. Verified by the focused run, then the root scope.
- [ ] 1.3 Add `TestPathMatchers_FollowDeclaredTrailingSlashFold`:
  - `/admin/users//` against the exact `/admin/users` → match;
  - `/` against `/` → match;
  - `/admin/` against the pattern `/admin` → match;
  - with no fold declared, `/admin/` against `/admin` → no match.

  Red as in 1.2.
- [ ] 1.4 Add `TestPathMatchers_ExactWithoutDeclaration`: the existing case and slash scenarios still hold for a `Request` that does not implement `RouteFolding`. It must pass before and after. To show it can fail, temporarily force folding on and watch it fail, then revert. Verified by the focused run.
- [ ] 1.5 Add `BenchmarkRequestWithPathPrefix_Folded` beside the existing matcher benchmark (if there is none, add both). Compare with `benchstat`, and record the figures in the dispatch report. Verified when the folded path allocates nothing per call.

## 2. fibersec declares fiber's routing (D2)

- [ ] 2.1 Add `TestRequest_FoldsRoutesFollowsAppConfig`, a fibersec table over the four combinations of `CaseSensitive` and `StrictRouting`, asserting `FoldsRoutes()`. Red: fibersec's request does not implement the interface, so the type assertion fails the test. Verified by the focused run in `httpsec/fibersec`.
- [ ] 2.2 Implement: read the two settings once when the middleware is built, or on the first request under `sync.Once` if the constructor has no app, and return them from the request value. Run the fibersec scope with `-race`.

## 3. Conformance over fiber's real router (spec "The fiber adapter declares fiber's routing fold")

- [ ] 3.1 Add the case `DenyRuleCoversRoutedVariants` to `test/httpsecconformance`, over a real connection, with permit-authenticated plus deny `/admin/**` without role `admin`:
  - fiber with default settings: `/ADMIN/users` and `/admin/users/` → refused, handler not run;
  - fiber with `CaseSensitive` and `StrictRouting` true: `/ADMIN/users` → 404 from fiber, handler not run;
  - net/http and gin: `/ADMIN/users` → no `/admin/users` handler runs.

  Red: fiber with defaults reaches the handler. Verified by the focused run in `test`, then the test-module scope.

## 4. Documentation (D3)

- [ ] 4.1 Add the "Routing and path matching" section to `httpsec/fibersec/doc.go`. It names what is folded and why, how to get exact matching, that predicates see `Path()` unfolded, and that a mounted sub-app with different settings is not followed. Verified by `go doc ./httpsec/fibersec` reading as stated.
- [ ] 4.2 Update the `RequestWithPath`, `RequestWithPathPrefix` and `RequestWithPathPattern` godoc to name the fiber fold, and fiber beside ServeMux for `%2F`. Update the README fiber section, and add CHANGELOG **Security** (F8-residual) and **Breaking** entries. Verified by review against D3.

## 5. Gate

- [ ] 5.1 Run the scoped verification above, and read its output in the main session.
