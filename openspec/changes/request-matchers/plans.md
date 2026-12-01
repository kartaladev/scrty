# Request Matchers Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking. Task numbers are `tasks.md`'s numbers.

**Goal:** add `httpsec.RequestMatcher`, a composable request predicate, with `And`, `Or`, `Not`
and eight built-in matchers. Remove `RouteMatcher` and `PathPrefix`.

**Architecture:**

- `RequestMatcher` is a named `func(Request) bool` in one new file,
  `httpsec/request_matcher.go`. It is assignable to `authorize.Rule[Request].Match`, and it is the
  parameter type of `WithHeaderProfile`.
- Every constructor and combinator validates its arguments when it is called, and panics with a
  `newConfigError` value (which matches `ErrConfig`) on a mistake.
- Matching is pure, reads only the method, path, host, scheme and headers, and allocates nothing.

**Tech Stack:** Go 1.27, `net/http`, `testify` (require/assert), the `table-test` skill's form,
`go.uber.org/mock` where an authorizer mock is needed (existing `NewMockAuthorizer` in the test
package).

**Spec:**

- `openspec/changes/request-matchers/specs/http-request-matching/spec.md`
- `openspec/changes/request-matchers/specs/security-headers/spec.md`
- `openspec/changes/request-matchers/specs/http-security-chain/spec.md`
- `openspec/changes/request-matchers/design.md`: decisions D1–D13, and the Failure modes table.

## Global Constraints

- **Test-first** (`golang-tdd.md`). The red step must fail on an assertion. A compile error does
  not count, so stub new functions first (`return nil`, or a matcher returning `false`).
- **Table tests** use the `table-test` skill: an `assert` closure, `t.Context()`, and no
  `want`/`wantErr` fields.
- **Panic values** are `newConfigError(format, args...)` (`httpsec/options.go:32`). Tests assert
  `errors.Is(recovered.(error), httpsec.ErrConfig)` and that the message contains the function
  name.
- **The path matchers read `Request.Path()`, decoded and case-sensitive. Never `EscapedPath`** (D5).
- **No built-in reads** `Body`, `FormValue`, `Cookie`, `Query`, `QueryValues` or `RawQuery` (D11).
- **The predecessor snapshot** (`.claude/.legacy`) is never copied or cited.
- **Each group ends with the scoped run** listed in `tasks.md`. `make check` runs only in 6.1.

## Review Focus

1. **Building a matcher in a package-level `var`.** A panic there fires at program init, before
   `main`. Expected: the panic message still names the function and the argument. Test in 3.1: the
   recovered message for `RequestWithMethod()` contains `RequestWithMethod`.
2. **A trailing slash on the request path against the prefix matcher** (`/api/` request, `/api`
   prefix). Expected: it matches. Test in 3.3: add the path `/api/` to the shared table.
3. **A host carrying a port and a trailing dot** (`Example.com.:443` against `example.com`).
   Expected: it matches. Test in 3.5.
4. **Rewriting `PathPrefix("/x")` as `RequestWithPath("/x")` by mistake.** Expected: the exact
   matcher does not match `/x/y`. That is the documented behaviour; test in 3.2 (`/orders/1`
   does not match).
5. **A header the request does not carry, against `RequestWithHeader(name, "")`.** Expected: it does
   not match, because absent is not empty. Test in 3.6.

---

### Task 1.1: The `RequestMatcher` type and `AnyRequest`

**Files:**
- Create: `httpsec/request_matcher.go`
- Test: `httpsec/request_matcher_test.go` (package `httpsec_test`)

**Interfaces:**
- Produces:
  - `type RequestMatcher func(r Request) bool`
  - `func AnyRequest() RequestMatcher`

- [ ] **Step 1: Write the failing test**

  Write `TestRequestMatcher_InAuthorizationRules`, a table with two cases. Both build a chain with
  `EnableAuthorization` (the existing test helpers `newChain`/`NewMockAuthorizer`) and serve it
  through `httptest`:
  - `"consumer predicate"`. Rule `{Match: httpsec.RequestMatcher(func(r httpsec.Request) bool { return r.Query("debug") != "" }), Require: authorize.DenyAll()}`, then `{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()}`. `/x?debug=1` is refused with access denied, and `/x` is permitted.
  - `"trailing permit"`. Rule `{Match: <prefix stub: func(r) bool { return strings.HasPrefix(r.Path(), "/admin/") }>, Require: authorize.DenyAll()}`, then `{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()}`. `/home` is permitted.
- [ ] **Step 2: Stub and run the test**

  Add the type, and an `AnyRequest` that returns `func(Request) bool { return false }`.

  Run `go test -run 'TestRequestMatcher_InAuthorizationRules' -count=1 ./httpsec/`. Expected:
  FAIL, because `/home` is refused (no rule matched).
- [ ] **Step 3: Implement**

  `AnyRequest` returns true. Write the godoc for `RequestMatcher`:
  - it is assignable to `authorize.Rule[Request].Match`;
  - every constructor panics with an `ErrConfig` error on a wiring mistake;
  - a predicate that reads the body buffers it.
- [ ] **Step 4: Verify**

  Re-run the focused test: PASS. Then run the group scoped run from `tasks.md`.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestMatcher and AnyRequest`

### Task 2.1: `And`, `Or` and `Not`

**Files:** Modify `httpsec/request_matcher.go`, and `httpsec/request_matcher_test.go`.

**Interfaces:**
- Produces, all with a value receiver:
  - `func (m RequestMatcher) And(other RequestMatcher) RequestMatcher`
  - `func (m RequestMatcher) Or(other RequestMatcher) RequestMatcher`
  - `func (m RequestMatcher) Not() RequestMatcher`

- [ ] **Step 1: Write the failing test**

  `TestRequestMatcher_Compose` is a table over `yes := RequestMatcher(func(Request) bool { return true })`, `no` and a recorder that counts calls. Cases:
  - the truth table of `And` and `Or` (4 rows each);
  - `Not` on `yes` and on `no`;
  - `no.And(recorder)` and `yes.Or(recorder)` leave `calls == 0`;
  - the spec's "And" with consumer method and path predicates, `POST /orders` against `GET /orders`;
  - the spec's "Not" with a `/public/` predicate.
- [ ] **Step 2: Stub and run**

  Each method returns `m`. Run `go test -run 'TestRequestMatcher_Compose' -count=1 ./httpsec/`.
  Expected: FAIL on the truth-table rows.
- [ ] **Step 3: Implement**

  Use `&&`, `||` and `!` in closures over captured operands.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): compose request matchers with And, Or and Not`

### Task 2.2: Nil operands panic at build

**Files:** Modify `httpsec/request_matcher.go`, and `httpsec/request_matcher_test.go`.

- [ ] **Step 1: Write the failing test**

  `TestRequestMatcher_ComposeRefusesNil` is a table of `build func()` values:
  - `yes.And(nil)` and `yes.Or(nil)`;
  - `nilM.And(yes)`, `nilM.Or(yes)` and `nilM.Not()`, where `var nilM httpsec.RequestMatcher`.

  The `assert` recovers the value and requires all of these:
  - it is an `error`;
  - `errors.Is(err, httpsec.ErrConfig)`;
  - the message contains `"RequestMatcher.And"`, `.Or` or `.Not` respectively.

  Add a shared test helper, `requireConfigPanic(t, build func(), wantInMsg string)`, which tasks 3.x
  reuse.
- [ ] **Step 2: Run**

  Expected: FAIL. With the current code, building succeeds and no panic is recovered.
- [ ] **Step 3: Implement**

  At the top of each method, check `m == nil` or `other == nil` and
  `panic(newConfigError("RequestMatcher.And was given a nil matcher …"))`, with the wording
  adapted per method.
- [ ] **Step 4: Verify**

  The focused run passes, then the group scoped run.
- [ ] **Step 5: Commit**

  `feat(httpsec): refuse nil request matchers when composing`

### Task 3.1: `RequestWithMethod`

**Interfaces:** Produces `func RequestWithMethod(methods ...string) RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestRequestWithMethod` has two parts:
  - **Match rows** build requests with `httpsec.NewHTTPRequest(httptest.NewRequest(m, "/", nil))`:
    - `("POST","PUT")` matches `POST` and `PUT`, and not `post` or `DELETE`;
    - `("GET")` matches `HEAD`;
    - `("HEAD")` does not match `GET`;
    - a consumer `GET`-only predicate does not match `HEAD`;
    - after `names := []string{"POST"}; m := RequestWithMethod(names...); names[0] = "GET"`, `m`
      still matches only `POST`.
  - **Panic rows**, through `requireConfigPanic` with `"RequestWithMethod"`: no names, `""`, and
    `"GE T"`.
- [ ] **Step 2: Stub and run**

  The stub returns a never-matching matcher. Run
  `go test -run 'TestRequestWithMethod' -count=1 ./httpsec/`. Expected: FAIL on the match rows.
- [ ] **Step 3: Implement**

  - Copy the names with `slices.Clone`.
  - Validate each name as an RFC 9110 token. Reuse `isHeaderToken` (`headers.go:486`); it is the
    same token grammar.
  - Compute `coversHead := slices.Contains(names, "GET")` once.
  - Match with `slices.Contains(names, r.Method()) || (coversHead && r.Method() == "HEAD")`.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithMethod`

### Task 3.2: The path-argument check and `RequestWithPath`

**Interfaces:**
- Produces `func RequestWithPath(path string) RequestMatcher`.
- Produces the unexported `checkPathArg(fn, arg string)`. It panics on `""`, a missing leading
  `/`, or a `.`/`..` segment. Reuse `hasDotSegment` (`path_canonical.go`). Tasks 3.3 and 3.4 use it.

- [ ] **Step 1: Write the test**

  `TestRequestWithPath`:
  - `/api/orders` matches a request for `/api/ord%65rs`;
  - `/admin` does not match `/ADMIN`;
  - `/orders` matches `/orders`, and not `/orders/` or `/orders/1`;
  - `""`, `api/orders` and `/api/../admin` panic with `"RequestWithPath"`.
- [ ] **Step 2: Stub and run**

  Expected: FAIL.
- [ ] **Step 3: Implement**

  `checkPathArg`, then `r.Path() == path`.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithPath`

### Task 3.3: `RequestWithPathPrefix`

**Interfaces:** Produces `func RequestWithPathPrefix(prefix string) RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestRequestWithPathPrefix`:
  - `/api/` matches `/api`, `/api/` and `/api/orders`, and not `/apix`;
  - `/api` and `/api/` give identical answers over that same path list;
  - `/` matches `/` and `/anything/deep`;
  - `api` panics with `"RequestWithPathPrefix"`.

  Also write `TestRequestMatcher_BuiltinsInRules`:
  - through `EnableAuthorization`, `{RequestWithPathPrefix("/admin/"), DenyAll}` then
    `{AnyRequest(), PermitAll}` refuses `/admin/users` with access denied;
  - `RequestWithMethod("POST").And(RequestWithPath("/orders"))` and
    `RequestWithPathPrefix("/public/").Not()` re-assert the 2.1 scenarios.
- [ ] **Step 2: Stub and run**

  Expected: FAIL.
- [ ] **Step 3: Implement**

  Run `checkPathArg`, then `base := strings.TrimRight(prefix, "/")`, then match with
  `base == "" || p == base || strings.HasPrefix(p, base+"/")`. Precompute `base+"/"` once, so
  matching does not allocate.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithPathPrefix`

### Task 3.4: `RequestWithPathPattern`

**Interfaces:** Produces `func RequestWithPathPattern(pattern string) RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestRequestWithPathPattern`:
  - **Match rows:**
    - `/users/*/orders` matches `/users/42/orders`, and not `/users/42/7/orders` or `/users//orders`;
    - `/api/**` matches `/api`, `/api/a` and `/api/a/b/`;
    - `/a/**/z` matches `/a/z`, `/a/b/z` and `/a/b/c/z`, and not `/a/b`;
    - `/api/` matches only `/api/`.
  - **Panic rows**, with `"RequestWithPathPattern"`: `/files/*.pdf`, `/a/***`, `/a//b`, and
    `/a/../b`.
  - **`TestRequestWithPathPattern_Bounded`:** a pattern of ten `/**` segments followed by `/x`,
    against `"/" + strings.Repeat("a/", 4096)`, returns false within `t.Context()`'s deadline.
  - **`TestRequestWithPathPattern_NoAlloc`:** `testing.AllocsPerRun(100, …)` on `/users/42/orders`
    is 0.
- [ ] **Step 2: Stub and run**

  Expected: FAIL.
- [ ] **Step 3: Implement**

  - **Build.** Run `checkPathArg`, then split the pattern after its leading `/` into `[]segment`
    (`literal string`, `kind: lit|one|any`). Collapse consecutive `any`. Refuse a `*` inside a
    literal, `***`, and an empty interior segment.
  - **Match.** Walk the path segment by segment with `strings.Cut` (no slice), using the classic
    single-backtrack wildcard loop:

    ```text
    pi, si := 0, pathStart; starPi, starSi := -1, -1
    loop while path segments remain at si:
      if pi < len(pat) && pat[pi] is lit/one and matches seg(si): pi++, si=next(si)
      else if pi < len(pat) && pat[pi].any: starPi, starSi = pi, si; pi++
      else if starPi >= 0: pi = starPi+1; starSi = next(starSi); si = starSi
      else: return false
    skip trailing any segments in pat; return pi == len(pat)
    ```

  - **Segment rules.** `one` requires a non-empty segment. A `/api/**` pattern must also match
    `/api`, so `any` matches zero segments when it is the trailing element.
- [ ] **Step 4: Verify**

  The three focused tests pass, including with `-race`.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithPathPattern`

### Task 3.5: `RequestWithHost`

**Interfaces:** Produces `func RequestWithHost(host string) RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestRequestWithHost` builds requests by setting `req.Host`:
  - `Example.COM` matches `example.com:8443` and `Example.com.:443`, and not `api.example.com`;
  - `example.com:8443` matches `example.com:8443`, and not `example.com` or `example.com:443`;
  - `[::1]` matches `[::1]:8080`, and `[::1]:8080` matches only that exact host and port;
  - `""`, `https://example.com/`, `user@example.com` and `exa mple.com` panic with
    `"RequestWithHost"`.
- [ ] **Step 2: Stub and run**

  Expected: FAIL.
- [ ] **Step 3: Implement**

  - **Build.** Parse with `net.SplitHostPort` when there is a port, then lowercase the host and
    trim one trailing `.`.
  - **Match.** Split `r.Host()` the same way, with no allocation, compare with `strings.EqualFold`,
    and compare the port only when the argument had one.
  - **Godoc.** It carries the D8 client-controlled caveat.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithHost`

### Task 3.6: `RequestWithHeader`

**Interfaces:** Produces `func RequestWithHeader(name, value string) RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestRequestWithHeader`:
  - `X-Tenant: blue` matches when the request has `x-tenant` lines `red` and `blue`, and does not
    match `Blue`;
  - the line `a, b` does not match `a`;
  - `RequestWithHeader("X-Empty", "")` matches a request carrying `X-Empty:` empty, and not one
    without it;
  - `X Tenant`, and a value holding `"\r\n"`, panic with `"RequestWithHeader"`.
- [ ] **Step 2: Stub and run**

  Expected: FAIL.
- [ ] **Step 3: Implement**

  Validate with `isHeaderToken` and `hasControl` (`headers.go:481`), then match with
  `slices.Contains(r.HeaderValues(name), value)`.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add RequestWithHeader`

### Task 3.7: `SecureRequest`

**Interfaces:** Produces `func SecureRequest() RequestMatcher`.

- [ ] **Step 1: Write the test**

  `TestSecureRequest` runs through a chain with an authorization rule
  `{SecureRequest().Not(), DenyAll}` and `{AnyRequest(), PermitAll}`:
  - a plain `httptest` request is refused;
  - with `EnableTrustedProxies`, trusting `127.0.0.0/8` and the forwarded scheme, a request with
    `X-Forwarded-Proto: https` from the loopback peer is permitted;
  - with `WithHTTPSDeployment`, a plain request is permitted.

  Copy the trusted-proxy wiring from the existing trusted-proxy tests.
- [ ] **Step 2: Stub and run**

  The stub returns false. Expected: FAIL on the permitted rows.
- [ ] **Step 3: Implement**

  `return func(r Request) bool { return r.Secure() }`.
- [ ] **Step 4: Verify**

  The focused run passes.
- [ ] **Step 5: Commit**

  `feat(httpsec): add SecureRequest`

### Task 3.8: Concurrency and no body read

- [ ] **Step 1: Write the test**

  `TestRequestMatcher_Concurrent`:
  - build one composition: method, path, prefix, pattern, host, header and secure, each joined
    with `Or` and `And`;
  - compute the sequential answers for 16 requests;
  - run 64 goroutines × 16 requests (`errgroup`), and assert every answer equals the sequential
    one.

  `TestRequestMatcher_ReadsNoBody` uses a request whose `Body` is an `io.Reader` that calls
  `t.Error` on `Read`. Every built-in judges it, and no error is recorded.
- [ ] **Step 2: Run**

  Run `go test -race -run 'TestRequestMatcher_(Concurrent|ReadsNoBody)' -count=1 ./httpsec/`.
  Expected: PASS at once, because the built-ins are already pure.

  Show the red step by temporarily making `RequestWithHeader` call `r.Body(1)`, and confirming
  that `ReadsNoBody` fails. Then revert that line by editing it back.
- [ ] **Step 3: Verify**

  The group scoped run passes.
- [ ] **Step 4: Commit**

  `test(httpsec): pin request matcher concurrency and body isolation`

### Task 4.1: `WithHeaderProfile` takes `RequestMatcher`; remove `RouteMatcher` and `PathPrefix`

**Files:**
- Modify: `httpsec/headers.go:492-578`, `httpsec/headers_test.go`, `httpsec/headers_edit_test.go`.

**Interfaces:**
- Consumes: `RequestWithPathPrefix` (3.3) and `RequestWithMethod` (3.1).
- Produces: `func WithHeaderProfile(profile HeaderProfile, matcher RequestMatcher) HeaderOption`.

- [ ] **Step 1: Change the signature and migrate the tests**

  - Change the `WithHeaderProfile` parameter and `routedProfile.matches` to `RequestMatcher`.
  - Delete `RouteMatcher` and `PathPrefix`, and move their godoc caveats to `RequestWithPathPrefix`.
  - Replace every `httpsec.PathPrefix(` call in the two test files with
    `httpsec.RequestWithPathPrefix(`.
  - Turn the `PathPrefix("api")` case at `headers_test.go:554` into a
    `requireConfigPanic(t, func(){ httpsec.RequestWithPathPrefix("api") }, "RequestWithPathPrefix")`
    case.

  Run `go test -run 'TestSecurityHeaders' -count=1 ./httpsec/`. Expected: PASS, because this is a
  mechanical change covered by the existing tests.
- [ ] **Step 2: Write the new behaviour test**

  Add the case `"composed matcher"` to `TestSecurityHeaders_Profiles`. It uses
  `WithHeaderProfile(APIHeaders(), RequestWithPathPrefix("/api/").And(RequestWithMethod("GET")))`.
  `GET /api/orders` carries `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`,
  and `POST /api/orders` carries the document policy with a nonce.
- [ ] **Step 3: Show the red step**

  Temporarily change `profileFor` to `if !rp.matches(r)`. Run the focused test. Expected: FAIL on
  the `"composed matcher"` profile assertion. Restore the line by editing it back.
- [ ] **Step 4: Verify**

  The focused test passes. Then:

  ```sh
  rg -n --glob '!.claude/.legacy' --glob '!openspec/**' '\bRouteMatcher\b|\bPathPrefix\(' -- '*.go'
  ```

  It prints only `WithPathPrefix`/`checkPathPrefix` hits and the nested-module callers task 4.2
  migrates.
- [ ] **Step 5: Commit**, together with 4.2, so the workspace compiles:

  `refactor(httpsec)!: WithHeaderProfile takes RequestMatcher; remove RouteMatcher and PathPrefix`

### Task 4.2: Migrate the nested-module callers

**Files:** `test/httpsecconformance/headers_scenarios.go:163,277`,
`httpsec/ginsec/pathdiff_test.go:103-104` and `httpsec/fibersec/pathdiff_test.go:82-83`.

- [ ] **Step 1: Migrate**

  Replace `httpsec.PathPrefix(` with `httpsec.RequestWithPathPrefix(`. The arguments already start
  with `/`.
- [ ] **Step 2: Verify**

  Run group 4's nested-module scoped runs. Expected: PASS with unchanged assertions.
- [ ] **Step 3: Commit**

  Same commit as 4.1.

### Task 4.3: Pin the accepted path divergences

**Files:** `httpsec/ginsec/pathdiff_test.go` and `httpsec/fibersec/pathdiff_test.go`.

- [ ] **Step 1: Write the test**

  Add `TestPathDiff_RequestMatchers` to each suite, reusing that file's raw-connection request
  helper and its framework list. Each row names its rules, its target and its expected outcome,
  from the design's Failure modes table:

  | Rules | Target | Expected |
  |---|---|---|
  | `{RequestWithPathPattern("/files/*"), DenyAll}`, `{AnyRequest(), PermitAll}` | `GET /files/a%2Fb` | not refused by the rule: the decoded path has two segments |
  | `{RequestWithPathPattern("/files/**"), DenyAll}`, `{AnyRequest(), PermitAll}` | `GET /files/a%2Fb` | refused |
  | `{RequestWithMethod("GET").And(RequestWithPathPrefix("/admin")), DenyAll}`, `{AnyRequest(), PermitAll}` | `HEAD /admin/users` | refused |

  The handlers are a `GET /files/{name}` route and a `GET /admin/users` route. A row that reaches
  the handler records it, as the existing suite does.
- [ ] **Step 2: Run, and compare with the design**

  Run `go test -race -run 'TestPathDiff_RequestMatchers' -count=1 ./...` in each module. Expected:
  every row as in the table.

  These rows pin the design rather than drive new code, so the red step is shown by temporarily
  swapping the `**` and `*` rows' expectations and watching both fail. **If any framework disagrees
  with the design table, stop and report it.** It is a design question.
- [ ] **Step 3: Commit**

  `test(httpsec): pin request-matcher path divergences across adapters`

### Task 4.4: Documentation

**Files:**
- `httpsec/authorization.go` (the `EnableAuthorization` godoc);
- `httpsec/doc.go`, or a new `ExampleRequestMatcher` in `httpsec/example_request_matcher_test.go`;
- `README.md:3170,3249` and a new "Request matchers" section;
- `CHANGELOG.md` `[Unreleased]`.

- [ ] **Step 1: Write the example test**

  `ExampleRequestMatcher` builds `authorize.NewRules` with:

  ```go
  RequestWithMethod("GET").And(RequestWithPathPattern("/reports/**"))
  RequestWithPathPrefix("/admin/")
  AnyRequest()
  ```

  and an `// Output:` line printing whether `GET /reports/q1` matched the first rule. Run
  `go test -run Example -count=1 ./httpsec/`: it fails against a wrong `Output` first, then
  passes.
- [ ] **Step 2: Write the prose**

  - **Godoc.** `EnableAuthorization` lists the built-ins, and states the D5 caveats (case, trailing
    slash, `%2F`) and the `GET`/`HEAD` rule.
  - **README.** Replace the two `PathPrefix` examples, and add the section: the built-ins, the panic
    contract and the `GET`/`HEAD` rule.
  - **CHANGELOG `### Added`.** The `RequestMatcher` type, its combinators and its eight built-ins.
  - **CHANGELOG `### Changed`.** "**BREAKING:** `httpsec.RouteMatcher` and `httpsec.PathPrefix`
    are removed. Use `httpsec.RequestMatcher` and `httpsec.RequestWithPathPrefix`, whose prefix must
    start with `/`. `WithHeaderProfile` now takes a `RequestMatcher`; function literals are
    unaffected."
- [ ] **Step 3: Verify**

  `go vet ./httpsec/...` is clean, and `rg -n 'PathPrefix\(' README.md` prints no
  `httpsec.PathPrefix`.
- [ ] **Step 4: Commit**

  `docs(httpsec): document request matchers and the RouteMatcher removal`

### Tasks 5.1–5.4: Empty path segments (D13)

**Files:**
- `httpsec/path_canonical.go` and `path_canonical_test.go`;
- `httpsec/exchange.go` (godoc) and `chain.go`, `resource_server_route.go` (comments);
- the httpsec tests named in D13 Consequences: `resource_server_routing_test.go`, the CSRF exemption, recovery cool-down, MFA verify, base path and provider-on-cookie-chain tests;
- `httpsec/ginsec` (`TestGin_NonCanonicalTargetsNeverReachTheHandler`'s file);
- `httpsec/fibersec/integration_test.go`;
- `CHANGELOG.md`.

**Model:** Opus. This is refusal logic on every request, and a mistake here could pass the tests and still be wrong.

- [ ] **Step 1:** Write the 5.1 rows and the gin `RemoveExtraSlash` rows (5.2). Run `go test -run TestChain_RefusesDotSegments -count=1 ./httpsec/` and the gin command. Expected: FAIL, with the `//` rows served and the gin rows giving 200 with the handler reached.
- [ ] **Step 2:** In `path_canonical.go`, refuse when the raw path, or the once-decoded path, contains `//`. Reuse the decode the dot-segment check already does, and allocate nothing extra on the common path.
- [ ] **Step 3:** Re-run both. Expected: PASS.
- [ ] **Step 4:** Update the existing tests listed in D13 Consequences and the fiber row. Run the 5.2 commands. Expected: PASS.
- [ ] **Step 5:** Write the 5.3 docs, comments and changelog.
- [ ] **Step 6:** The main session runs 5.4 and reads the output.

### Task 6.1: Final gate

- [ ] **Step 1:** Run `make check` and `make spec-check` once, after the last code edit. The main
  session reads the output, and both must pass.
- [ ] **Step 2:** Run the whole-branch review (Opus, because it covers security-relevant matching
  logic) against every requirement in `specs/http-request-matching` and `specs/security-headers`,
  and against the Failure modes table. A finding is fixed by a fresh dispatch, then step 1 runs
  again.
- [ ] **Step 3:** Tick the tasks in `tasks.md` (main session only).
