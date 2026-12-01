# Tasks

Every task is test-first. For each one:

1. Write the failing test. For a function that does not exist yet, first add a stub that compiles
   and gives the wrong answer (returns `nil`, `false`, or a matcher that never matches).
2. Run the test with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails on the assertion, for the intended reason. A compile error is not a red
   step.
4. Implement.
5. Re-run the test.

Table tests follow the `table-test` skill. Each task states how completion is verified.

**Scoped verification** follows `test-scope.md`. The packages that import `httpsec` are:

- in the root module: `authenticate/oidc`, `authenticate/passkey`, `httpsec/...`, `oidcprovider`,
  `policy`, `store/sqlstore`;
- `httpsec/ginsec`, `httpsec/fibersec` and `httpsec/prblmsec`;
- in `test`: `.`, `cmd/conformanceop`, `httpsecconformance` and `oidc`.

Groups 1–3 add API only, so their scoped run is the root dependents:

- `go test -race -count=1 ./httpsec/... ./authenticate/oidc/... ./authenticate/passkey/... ./oidcprovider/... ./policy/... ./store/sqlstore/...`
- `go vet ./httpsec/...`
- `test -z "$(gofmt -l httpsec)"`

Group 4 removes API, so its scoped run also covers the nested modules:

- `(cd httpsec/ginsec && go test -race -count=1 ./...)`
- `(cd httpsec/fibersec && go test -race -count=1 ./...)`
- `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
- `(cd test && go test -race -count=1 . ./cmd/conformanceop/... ./httpsecconformance/... ./oidc/...)`

The full suite runs once, in group 6.

## 1. The matcher type and the match-everything matcher

- [x] 1.1 Add `RequestMatcher` and `AnyRequest` in `httpsec/request_matcher.go`, with godoc covering:
  - D1: assignable to `authorize.Rule[Request].Match`;
  - D3: the panic contract;
  - D11: a predicate that reads the body buffers it.

  Test in `httpsec/request_matcher_test.go`, through `EnableAuthorization`:
  - a rule "consumer predicate on a query parameter → `DenyAll`" refuses exactly the requests with
    that parameter;
  - a rule set ending in `{Match: AnyRequest(), Require: PermitAll()}` permits `/home`.

  Spec scenarios: "Consumer predicate as a matcher" and "Trailing permit rule". Verified by the
  focused run, then the group's scoped run.

## 2. Composition

- [x] 2.1 `And`, `Or` and `Not` (D2), as a table test over constant matchers:
  - the truth table of each combinator;
  - a call-recording consumer predicate proves that `And` skips the right operand after a false
    left operand, and `Or` skips it after a true one.

  Spec scenarios: "And", "Or short-circuits" and "Not". Before the method and path built-ins land,
  the "And" and "Not" scenarios use consumer predicates; task 3.3 re-asserts them with built-ins.
  Verified by the focused run.
- [x] 2.2 Nil operand and nil receiver panic at build (D3). Table cases:
  - `m.And(nil)`;
  - `m.Or(nil)`;
  - `nilM.And(m)`, `nilM.Or(m)` and `nilM.Not()`.

  Each asserts that the call panics, that the recovered value is an `error` with
  `errors.Is(v, httpsec.ErrConfig)`, and that its message names the call. Spec scenarios: "Nil
  operand" and "Nil receiver". Verified by the focused run, then the group's scoped run.

## 3. Built-in matchers

- [x] 3.1 `RequestWithMethod` (D4):
  - `POST`/`PUT` match exactly, and `post` and `DELETE` do not;
  - `GET` matches `HEAD`, and `HEAD` alone does not match `GET`;
  - a consumer `GET`-only predicate does not match `HEAD` (the override scenario);
  - mutating the caller's slice after building does not change the matcher;
  - no names, `""` and `"GE T"` each panic with `ErrConfig`.

  Spec scenarios: "Exact name", "GET covers HEAD", "HEAD does not cover GET", "Consumer override for
  GET alone", "Invalid name" and "Refused argument". Verified by the focused run.
- [x] 3.2 The shared path-argument check, and `RequestWithPath` (D5):
  - `/api/ord%65rs` matches `/api/orders`;
  - `/ADMIN` does not match `/admin`;
  - `/orders` matches, and `/orders/` and `/orders/1` do not;
  - `""`, `api/orders` and `/api/../admin` each panic with `ErrConfig`.

  Spec scenarios: "Percent-encoding is decoded", "Letter case", "Relative argument", "Dot segment
  argument" and "Exact". Verified by the focused run.
- [x] 3.3 `RequestWithPathPrefix` (D6):
  - `/api/` selects `/api` and `/api/orders`, and does not select `/apix`;
  - `/api` and `/api/` agree over a shared table of paths;
  - `/` matches everything;
  - through `EnableAuthorization`, a `/admin/` → `DenyAll` rule refuses `/admin/users` with the
    access-denied error;
  - re-assert 2.1's "And" (method `POST` with path `/orders`) and "Not" (`/public/` prefix) with the
    built-ins.

  Spec scenarios: "Whole segments", "Trailing slash on the prefix", "Root" and "Built-in matcher in
  an authorization rule". Verified by the focused run.
- [x] 3.4 `RequestWithPathPattern` (D7):
  - `/users/*/orders` matches `/users/42/orders`, and not `/users/42/7/orders` or `/users//orders`;
  - `/api/**` matches `/api`, `/api/a` and `/api/a/b/`;
  - `**` in the middle (`/a/**/z`) matches zero, one and many segments;
  - `/files/*.pdf`, `/a/***` and `/a//b` panic with `ErrConfig`;
  - a pattern of ten `**` against a 4,096-segment path answers within the test's deadline;
  - `testing.AllocsPerRun` over a clean path is 0.

  Spec scenarios: "Single segment", "Any depth" and "Partial-segment wildcard refused". Verified by
  the focused run.
- [x] 3.5 `RequestWithHost` (D8):
  - `Example.COM` matches `example.com:8443` and not `api.example.com`;
  - `example.com:8443` requires the port;
  - a trailing dot is ignored on both sides;
  - bracketed IPv6 with and without a port;
  - `""`, `https://example.com/` and `user@example.com` panic with `ErrConfig`.

  The godoc carries the client-controlled-`Host` caveat. Spec scenarios: "Case and port", "Port
  required" and "Not a host". Verified by the focused run.
- [x] 3.6 `RequestWithHeader` (D9):
  - two lines `red` and `blue` match `blue`;
  - `Blue` does not match `blue`;
  - a name sent in a different case matches;
  - a comma-list line is not split;
  - an empty value matches a header sent empty;
  - the name `X Tenant` and a value holding CR or LF panic with `ErrConfig`.

  Spec scenarios: "Any line", "Value is exact" and "Invalid name". Verified by the focused run.
- [x] 3.7 `SecureRequest` (D10), built through a chain:
  - a plain HTTP request from a peer that is not trusted does not match;
  - with `EnableTrustedProxies` trusting the forwarded scheme, a trusted proxy's `https` forward
    matches;
  - with `WithHTTPSDeployment`, it matches.

  Spec scenarios: "Plain HTTP" and "Trusted proxy forwards HTTPS". Verified by the focused run.
- [x] 3.8 Concurrency and body (D11):
  - one composition of every built-in judges a table of requests from many goroutines under
    `-race`, and each answer equals the sequential answer;
  - over a request whose `Body` fails the test if read (a `NewHTTPRequest` over a reader that
    records reads), every built-in answers and the body is untouched.

  Spec scenarios: "Concurrent matching" and "Body untouched". Verified by the focused run with
  `-race`, then the group's scoped run.

## 4. Header profiles take a RequestMatcher; RouteMatcher and PathPrefix removed (BREAKING)

- [x] 4.1 In `httpsec/headers.go`:
  - change `WithHeaderProfile` and `routedProfile` to `RequestMatcher`;
  - delete `RouteMatcher` and `PathPrefix`;
  - migrate `headers_test.go` and `headers_edit_test.go` to `RequestWithPathPrefix`.

  The signature change is a mechanical rename, and the existing header-profile tests cover it, so
  `golang-tdd.md` exempts it from a red step. The new behaviour test is a `headers_test.go` case
  that assigns the API profile to
  `RequestWithPathPrefix("/api/").And(RequestWithMethod("GET"))`, and asserts that
  `GET /api/orders` gets the API profile and `POST /api/orders` the document set. Its red step comes
  from temporarily inverting `profileFor`'s match (`!rp.matches(r)`): confirm the case fails on the
  profile assertion, then restore the match.

  The old `PathPrefix("api")` normalisation case becomes a panic assertion on
  `RequestWithPathPrefix("api")`. The existing nil-matcher construction test is kept. Spec
  scenarios: security-headers "API route", "First match wins", "Composed matcher" and "No matcher".
  Verified by the focused run, then
  `rg -n --glob '!.claude/.legacy' --glob '!openspec/**' '\bRouteMatcher\b|httpsec\.PathPrefix\(|\bPathPrefix\(' -- '*.go'`
  returning only `WithPathPrefix` and `checkPathPrefix` hits.
- [x] 4.2 Migrate the other callers to `RequestWithPathPrefix`:
  - `test/httpsecconformance/headers_scenarios.go`;
  - `httpsec/ginsec/pathdiff_test.go`;
  - `httpsec/fibersec/pathdiff_test.go`.

  Each migrated test must still pass with unchanged assertions, which is the evidence that
  `RequestWithPathPrefix` keeps `PathPrefix`'s behaviour. Verified by group 4's nested-module
  scoped runs.
- [x] 4.3 Pin the accepted path divergences (design Failure modes) in both `pathdiff_test.go`
  suites. Add these rule targets:
  - `/files/a%2Fb` against a `/files/*` deny rule followed by a permit-all;
  - the same target against a `/files/**` deny rule;
  - `HEAD /admin/users` against a `RequestWithMethod("GET").And(RequestWithPathPrefix("/admin"))`
    deny rule.

  Write the expected outcome from the design table, run it, and confirm it is the outcome
  observed. If a framework disagrees with the design, stop and report: it is a design question,
  not a test to bend. Verified by the ginsec and fibersec scoped runs.
- [x] 4.4 Documentation:
  - the `EnableAuthorization` godoc names the built-in matchers and the D5 caveats;
  - a `doc.go` example uses them in a rule set;
  - `README.md`: the two `PathPrefix` examples become `RequestWithPathPrefix`, and a short "Request
    matchers" section lists the built-ins, the panic contract and the `GET`/`HEAD` rule;
  - `CHANGELOG.md` `[Unreleased]`: an *Added* entry for the matchers, and a *Changed* entry stating
    the removal of `RouteMatcher` and `PathPrefix` and the one-line migration.

  Verified by `go vet ./httpsec/...`, by `go test -run Example -count=1 ./httpsec/` when an
  `Example` test is added, and by the 4.1 `rg` returning no stale reference in `README.md`.

## 5. Empty path segments refused (D13)

- [x] 5.1 Red first. Add rows to `TestChain_RefusesDotSegments` (`httpsec/path_canonical_test.go`):
  - `//admin/users`, `/%2Fadmin/users`, `/admin//users`, `/a//`, `/%2F` and `/proxy/https%3A%2F%2Fexample.com` → 400;
  - change the `repeated_slashes` row to 400;
  - `/admin/users/`, `/`, and `/search?next=//example.com` → not refused;
  - the 400 carries the security headers.

  Run `go test -run TestChain_RefusesDotSegments -count=1 ./httpsec/`. Expected: FAIL on the `//` rows. Then refuse empty segments in `httpsec/path_canonical.go`, and re-run.
- [x] 5.2 Adapter proof, red first.
  - In `TestGin_NonCanonicalTargetsNeverReachTheHandler` (`httpsec/ginsec`), add a gin engine with `RemoveExtraSlash` and a rule denying the prefix `/admin`. `GET //admin/users` and `GET /%2Fadmin/users` must give 400 with the handler not run. Before 5.1's code these give 200, so write and run this row first, or keep the `repro/` test from the proposal and run it.
  - Add the fiber row for `//admin/users` in `httpsec/fibersec/integration_test.go`, and change its `two_trailing_slashes` row.
  - Update the tests listed in D13 Consequences.

  Verified by:
  - `(cd httpsec/ginsec && go test -run TestGin_NonCanonicalTargetsNeverReachTheHandler -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -run 'TestFiber_RecoveryCooldown|PathDiff' -count=1 ./...)`
  - `go test -count=1 -run 'Routing|CSRF_Exemptions|RecoveryCooldown|MFAVerify|BasePath|ProviderOnCookieChain' ./httpsec/`
- [x] 5.3 Documentation:
  - the `Request.Path` godoc in `httpsec/exchange.go` names what the chain refuses before any rule;
  - update the stale comments at `chain.go:747`, `path_canonical.go:20` and `resource_server_route.go:230`;
  - `CHANGELOG.md`: a **Security** entry, and a *Changed* entry for paths with `//`, an encoded URL in a segment, and `ServeMux`'s former 307.

  Verified by review against D13.
- [x] 5.4 Scoped run (`test-scope.md`):
  - root: `go test -race -count=1 ./...` in the root module;
  - `(cd httpsec/ginsec && go test -race -count=1 ./...)`
  - `(cd httpsec/fibersec && go test -race -count=1 ./...)`
  - `(cd httpsec/prblmsec && go test -race -count=1 ./...)`
  - `(cd test && go test -race -count=1 . ./cmd/conformanceop/... ./httpsecconformance/... ./oidc/...)`

  Read the output.

## 6. Final gate

- [ ] 6.1 Run `make check` and `make spec-check` once after the last code edit, and read their
  output in the main session. Then run the whole-branch review against every requirement in
  `specs/http-request-matching` and `specs/security-headers`. Verified by both targets passing, and
  by a review with no open findings. A finding fixed afterwards re-runs this task.

## Workflow follow-up

- Archive with `/opsx:archive` after 6.1. The `http-security-chain` delta (dot-segment and cool-down requirements MODIFIED, empty-segment requirement ADDED) syncs with it. That syncs `http-request-matching` as a new main spec and
  applies the `security-headers` delta.
