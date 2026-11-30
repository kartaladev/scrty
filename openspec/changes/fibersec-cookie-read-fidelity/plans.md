# fibersec Cookie Read Fidelity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking. Tick boxes in `tasks.md` only from the main session.

**Goal:** A cookie read through the fiber adapter changes nothing in the request, and answers what
the net/http adapter answers.

**Architecture:**
- `fibersec`'s `request.Cookie` copies the request header into a pooled scratch header and reads the
  cookie there with fasthttp, so fasthttp's in-place cookie parse never touches the request.
- The copy holds any middleware rewrite, such as `encryptcookie`.
- A value that net/http's cookie-value rules refuse reads as absent. An empty cookie reads as
  present.
- Parity is pinned by a cross-adapter table in fibersec and by the shared conformance suite.

**Tech Stack:** Go 1.27, `net/http` (cookie-value rules), fiber v3.7.0, fasthttp v1.79.0
(`RequestHeader.CopyTo`, `RequestHeader.Cookie`), `sync.Pool`.

**Spec:** `openspec/changes/fibersec-cookie-read-fidelity/specs/framework-adapters/spec.md`, with
`design.md` (D1–D3 and failure modes) and `tasks.md` in the same directory. Every task below names
the `tasks.md` items it implements, and nothing here goes beyond them.

## Global Constraints

- **Scope:** the production change is in `httpsec/fibersec` only. The net/http and gin adapters,
  the browser session cookie's raw-line read, and `HeaderValues` behaviour stay unchanged.
- **Request unchanged:** a cookie read never calls `c.Cookies`, `Request().Header.Cookie` or any
  fasthttp call that runs `collectCookies` on the request's own header. Reads run only on the
  scratch copy.
- **Pooled scratch header:** reset before it returns to the pool. Never shared between concurrent
  calls. Names and values are copied out as strings before release.
- **Test style:**
  - table tests follow the `table-test` skill;
  - test-first per `golang-tdd.md`, so a compile error is not a red step;
  - a defect claim needs a failing test per `defect-claims.md`.
- **No git commands that discard work.** Agents do not commit; the main session does, after
  verification and review.
- **Defensive coding** (`defensive-coding.md`) binds every dispatch. Each failure mode in
  `design.md` ends either handled and tested, or accepted as stated.

## Review Focus

These are inputs the spec implies but no `tasks.md` item names. Each is pinned by a row in the task
that owns it.

1. **Concurrent reads:** many concurrent requests each read cookies while the scratch pool is
   shared. Every read answers its own request, with no data race. Owner: Task B (2.2), run under
   `-race`.
2. **Cookie name case:** reading `A` from `a=1` reads absent, because cookie names are
   case-sensitive. Both adapters must agree. Owner: Task B (2.1 row).
3. **A lower-case header name line** (`cookie: a=1`, built through `app.Test` raw request bytes if
   the harness canonicalises): the cookie is still read. Both adapters must agree. Owner: Task B
   (2.1 row). Where the harness cannot send it, note that and pin it with a request built from raw
   bytes.
4. **An empty `Cookie:` line:** absent, with no panic. Owner: Task B (2.1 row).
5. **A middleware that adds a cookie rather than rewriting one**
   (`c.Request().Header.SetCookie("n", "v")` ahead of the chain): the chain reads the added value,
   as it does today. Owner: Task B (2.3).

---

## File Structure

| File | Responsibility | Lane |
|---|---|---|
| `httpsec/fibersec/realm_cookie_test.go` or a new `cookie_read_test.go` | 1.1 reproduction, 2.1 fidelity table, 2.3 rewrite and no-raw-block tests, Review Focus rows | A, B |
| `httpsec/fibersec/exchange.go` | `request.Cookie`, the scratch-header pool shared with `DelHeaders`, the `HeaderValues` godoc | B |
| `httpsec/fibersec/doc.go` | package doc: limitation removed, read guarantee stated | B |
| `httpsec/fibersec/cookie_read_bench_test.go` | benchmark of the final read (2.2) | B |
| `httpsec/cookie_values_test.go` (root `httpsec`, external test package) | 1.2: library-issued cookie values lie in the cookie octet set | A2 |
| `test/httpsecconformance/cookie_scenarios.go` plus its registration in `scenarios.go` | 3.1 parity scenarios | C |
| `CHANGELOG.md` | 3.2 | C |

## Lanes, dispatch order and models

```
wave 1:  A  (1.1, Sonnet)   A2 (1.2, Sonnet)     # independent modules and files
wave 2:  B  (2.1–2.4, Opus)                      # after A: 1.1 is B's red step
wave 3:  C  (3.1–3.2, Sonnet)                    # after B: the scenarios need the fixed read
final:   4.1 main session; 4.2 whole-branch review (Opus)
```

**Model choice:**
- **Opus for B.** It is the production read path of every cookie-reading security stage (OIDC,
  magic link) on fiber. It carries the pool lifetime, the Review Focus concurrency case, and parity
  rules where a mistake can pass the tests and still be wrong. Its reviewer is Opus.
- **Sonnet for A, A2 and C.** The plan fixes their tests and shapes. Their reviewers are Sonnet.

**Scoped verification:**
- **A, B:** `(cd httpsec/fibersec && go test -race -count=1 ./... && go vet ./... && ../../.bin/golangci-lint run ./...)`
  and `test -z "$(gofmt -l httpsec/fibersec)"`.
- **A2:** `go test -race -count=1 ./httpsec/ && go vet ./httpsec/ && test -z "$(gofmt -l httpsec)"`.
- **B, C:** add `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`.

---

### Task A: Reproduce the rebuild (task 1.1)

**Files:** a test in `httpsec/fibersec`, external package.

- [ ] **Step 1:** Write `TestCookieRead_LeavesCookieHeaderAsSent`, a table test.
  - **Chain:** a fibersec chain with a consumer interceptor, registered through
    `httpsec.RegisterInterceptor`, that calls `ex.Request.Cookie("b")`.
  - **Route:** a fiber route that returns `c.Get("Cookie")` and the raw `Cookie` lines (`AllInOrder`).
  - **Inputs, sent through `app.Test`:**
    - two lines, `a="x y"` and `b=2`;
    - `a="x"; b=2`;
    - `a=x\y; b=2`.
  - **Assertion:** the route reads the lines exactly as sent.
- [ ] **Step 2:** Run `cd httpsec/fibersec && go test -run TestCookieRead_LeavesCookieHeaderAsSent -count=1 .`.
  Expected: FAIL. Output such as `get=a=x y; b=2` against the sent bytes, from fasthttp's rebuild.
  Report the lines. Leave the test red; it is the red step of 2.2.

### Task A2: Pin library-issued cookie values (task 1.2)

**Files:** `httpsec/cookie_values_test.go`.

- [ ] **Step 1:** Find every `Writer.SetCookie` call with a non-empty value, using gopls references
  on `httpsec.ResponseWriter.SetCookie` and not grep. Known sites:
  - `session_delivery.go`, the session cookie;
  - `magiclink.go`, the nonce;
  - `oidc_authorize.go`, the flow and browser cookies;
  - `oidc_endsession.go`.

  List the value producer of each.
- [ ] **Step 2:** Write `TestIssuedCookieValues_AreValidCookieOctets`. For each producer, generate
  values through its real code path, at least 100 per producer. Assert
  `(&http.Cookie{Name: name, Value: v}).Valid()` is nil.
- [ ] **Step 3:** It should pass. Show it red: in a scratch edit, make one producer emit `"é"`, run
  `go test -run TestIssuedCookieValues_AreValidCookieOctets -count=1 ./httpsec/`, see FAIL, then edit
  back. Report.

### Task B: The read (tasks 2.1–2.4)

**Interfaces:**
- **Consumes:** A's red test.
- **Produces:**
  - the unexported `func (r request) Cookie(name string) (value string, ok bool)` with the new
    semantics;
  - one scratch `*fasthttp.RequestHeader` pool, shared by `Cookie` and `DelHeaders`. Reuse the one
    `DelHeaders` already has.

- [ ] **Step 1 (2.1):** Write `TestCookieRead_MatchesNetHTTP`, a table test. Each row runs the same
  `Cookie` lines through the fiber adapter (`app.Test`) and the net/http adapter
  (`httpsec.NewHTTPRequest`). It asserts equal `(value, ok)` for the named cookie, and an unchanged
  `Cookie` header afterwards. Rows:
  - the 11 inputs of `tasks.md` 2.1;
  - the Review Focus rows: name case `A`, a lower-case `cookie:` line, and an empty `Cookie:` line.
- [ ] **Step 2:** Run red: `go test -run 'TestCookieRead_' -count=1 .`. Expected: FAIL on `a=é`
  (fiber present), on `a=` (fiber absent), and on the mutation assertions. Report.
- [ ] **Step 3 (2.2):** Implement `request.Cookie`:
  1. Copy the request header into a pooled scratch header with `CopyTo`.
  2. Read `scratch.Cookie(name)`. A nil result means absent.
  3. Copy the value out to a string, and reset the scratch header before `Put`.
  4. Apply net/http's value rule with `(&http.Cookie{Name: name, Value: v}).Valid() == nil`. If it
     is not valid, the cookie reads as absent.
  5. An empty valid value reads as present.

  If `Valid` disagrees with `http.Request.Cookie` on any 2.1 row, use the standard library's parse
  of `name + "=" + v` instead. Report which one was used.
- [ ] **Step 4:** Add a Review Focus 1 test, `TestCookieRead_ConcurrentReads`: 200 goroutines, each
  running `app.Test` with its own `Cookie: a=<i>` and reading `a`. Each must get its own `<i>`. Run
  under `-race`.
- [ ] **Step 5:** Add `BenchmarkCookieRead`, with the typical case (15 headers, 5 cookies, one read)
  and the heavy case (40 headers, 30 cookies, two reads), as D1 measured them. Run
  `go test -run XXX -bench BenchmarkCookieRead -benchmem -count=10 .` and report the medians. The
  main session records them in `design.md` D1.
- [ ] **Step 6:** Run the fibersec suite. A's test and the 2.1 table pass, and everything else stays
  green.
- [ ] **Step 7 (2.3):** Write `TestCookieRead_SeesMiddlewareCookies`, a table test.
  - **The `encryptcookie` row:** the app runs `encryptcookie.New` with a generated key, ahead of
    `fibersec.Middleware`. The request carries a cookie the middleware encrypted, made with the
    middleware's own `EncryptCookie` helper. The interceptor must read the decrypted value.
  - **The Review Focus 5 row:** a middleware calls `c.Request().Header.SetCookie("n", "v")`, and the
    interceptor must read `v`.
  - **The no-raw-block row:** a `fiber.Ctx` acquired from the app over a `fasthttp.RequestCtx` whose
    `Cookie` is set with `Header.Set`. It must read the value and leave `Get("Cookie")` unchanged.

  These pass on the old code too. Show each red by a scratch edit that reads `HeaderValues("Cookie")`
  (raw lines) instead, then edit back.
- [ ] **Step 8 (2.4):** Godoc:
  - `request.Cookie` states the copy, the value rule, that an empty cookie is present, and that a
    middleware rewrite is seen;
  - `doc.go` removes the "cannot tell an empty cookie from an absent one" paragraph and states that
    a cookie read leaves the request unchanged;
  - `HeaderValues` adds one sentence: a `DelHeaders` that removes `Cookie` does not update the raw
    lines.

  Verify with `go doc .`, `go doc . request.Cookie` and lint.

### Task C: Parity and the changelog (tasks 3.1–3.2)

**Interfaces:** consumes B's read.

- [ ] **Step 1 (3.1):** In `test/httpsecconformance/cookie_scenarios.go`, add the five scenarios of
  `tasks.md` 3.1 in the suite's `Scenario{Name, Build, Request, Assert}` shape. Follow the
  existing scenario files and `realm_scenarios.go`.
  - **Interceptor:** a consumer interceptor reads the cookie and records it on the route's probe.
  - **Lines:** the route reports the `Cookie` lines it reads.
  - **Registration:** register them where `Scenarios()` collects groups, unexported.
- [ ] **Step 2:** Show them red with a wrong expected value, then correct it. Run
  `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`. All pass on
  the three adapters.
- [ ] **Step 3 (3.2):** Add a `CHANGELOG.md` entry under the unreleased section, in the file's style.
  It covers three things: the read no longer rebuilds `Cookie`; values net/http refuses read as
  absent on fiber; an empty cookie reads as present on fiber.

### Final gate (tasks 4.1–4.2), main session

- [ ] **4.1:** Run `make check && make spec-check`, and read the whole output after the last code
  edit.
- [ ] **4.2:** A fresh Opus reviewer checks the branch diff against both spec requirements and
  D1–D3. It enumerates failure modes first and labels claims `REPRODUCED` or `UNREPRODUCED`.
  Findings go to a fresh dispatch of the owning lane; then 4.1 runs again.

---

## Every dispatch prompt carries

- **Binding rules:** `golang-tdd.md`, `library-design.md`, `defect-claims.md`,
  `defensive-coding.md`, `legacy-reference.md`, `gopls-navigation.md`.
- **Skills to read:** `cc-skills-golang:golang-how-to`, `table-test`, and
  `cc-skills-golang:golang-concurrency` (Task B).
- **Context:** the task's section of this plan, the files it owns and those other lanes hold, and
  the `design.md` failure modes it covers.
- **The full test-first order,** and the lane's scoped verification commands.
- **What to report:** files changed, tests added, the red output seen at each red step, the final
  suite output, and anything unfinished.
- **Prohibitions:** no git commands, and no edits under `openspec/`.
