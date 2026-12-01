# fibersec Cookie Read Fidelity Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development
> (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use
> checkbox (`- [ ]`) syntax for tracking. Tick boxes in `tasks.md` only from the main session.

**Goal:** A cookie read through the fiber adapter changes nothing in the request, and answers what
the net/http adapter answers.

**Architecture:**
- `fibersec`'s `request.Cookie` takes the request's `Cookie` lines with
  `RequestHeader.PeekAll("Cookie")`, which never runs fasthttp's in-place cookie parse, copies them
  out, and answers with `http.Request.Cookie` over them.
- Before any parse, `PeekAll` returns the lines as received. After a middleware parsed or rewrote
  the cookies (`encryptcookie`, `SetCookie`, `Header.Set`), it returns the line fasthttp rebuilds
  from its cookie list, so the rewrite is seen.
- Every answer is the standard library's: presence, value, quoting, first-sent, refused values,
  the per-request cookie cap. An empty cookie reads as present.
- Only when `PeekAll` finds no line (no `Cookie` header, a non-canonical spelling under
  `DisableHeaderNormalizing`, or a middleware that removed every cookie), the read falls back to a
  pooled header copy, collects cookies on the copy, and gives the rebuilt line to the same reader.
- Parity is pinned by a cross-adapter table in fibersec and by the shared conformance suite.

**Tech Stack:** Go 1.27, `net/http` (`Request.Cookie`), fiber v3.7.0, fasthttp v1.81.0
(`RequestHeader.PeekAll`, `RequestHeader.CopyTo`), `sync.Pool`.

**Spec:** `openspec/changes/fibersec-cookie-read-fidelity/specs/framework-adapters/spec.md`, with
`design.md` (D1–D6 and failure modes) and `tasks.md` in the same directory. Every task below names
the `tasks.md` items it implements, and nothing here goes beyond them.

## Global Constraints

- **Scope:** the production change is in `httpsec/fibersec` only. The net/http and gin adapters,
  the browser session cookie's raw-line read, and `HeaderValues` behaviour stay unchanged.
- **Request unchanged:** a cookie read never calls `c.Cookies`, `Request().Header.Cookie`,
  `VisitAllCookie`, `Cookies()` or any other fasthttp call that runs `collectCookies` on the
  request's own header. The only call on the request's header is `PeekAll("Cookie")`, plus
  `CopyTo` in the fallback; cookies are collected only on the scratch copy.
- **Pooled scratch header (fallback):** the `DelHeaders` pool; reset before it returns to the pool,
  never shared between concurrent calls, the rebuilt line copied to a string before release.
- **`PeekAll` buffer:** it returns the header's reused `mulHeader` slice; every line is copied to a
  string before any other header call.
- **Parity by construction:** the answer comes from `http.Request.Cookie`; no hand-written value or
  name rule, and no `http.Cookie.Valid` call, remains in the cookie read.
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

1. **Concurrent reads:** many concurrent requests each read cookies. Every read answers its own
   request, with no data race, on both paths: half the requests carry `Cookie: a=<i>` (the
   `PeekAll` path) and half carry `cookie: a=<i>` on a `DisableHeaderNormalizing` app (the fallback,
   which shares the `DelHeaders` pool). Owner: Task B (2.2), run under `-race`.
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
6. **`PeekAll` buffer reuse:** a cookie read followed by a second header read in the same stage
   (`HeaderValues`, another `Cookie` read) still returns the first read's value unchanged. Owner:
   Task B (2.2), one row in `TestCookieRead_MatchesNetHTTP` that reads `a` then `b` and asserts both.
7. **Header-copy path under concurrency:** many concurrent header reads on a
   `DisableHeaderNormalizing` app share the scratch pool; each answers its own request, race-free.
   Owner: Task B3 (2.5), the concurrent test extended.
8. **A header read after a cookie read in one stage** (and the reverse) on a
   `DisableHeaderNormalizing` app: both answer, the request unchanged. Owner: Task B3 (2.5), one row
   in `TestHeaderRead_LeavesRequestUnchanged`.
9. **A body read followed by `FormValue`, and the reverse,** on one request: both see the same
   undecoded bytes, and the handler can still read the body. Owner: Task B4 (2.7), one row in
   `TestBodyRead_MatchesNetHTTP`.

---

## File Structure

| File | Responsibility | Lane |
|---|---|---|
| `httpsec/fibersec/realm_cookie_test.go` or a new `cookie_read_test.go` | 1.1 reproduction, 2.1 fidelity table, 2.3 rewrite and no-raw-block tests, Review Focus rows | A, B |
| `httpsec/fibersec/exchange.go` | `request.Cookie` (PeekAll + standard reader, header-copy fallback), the scratch-header pool shared with `DelHeaders`, the `HeaderValues` godoc | B |
| `httpsec/fibersec/doc.go` | package doc: limitation removed, read guarantees stated (cookie and header) | B, B3 |
| `httpsec/fibersec/header_read_test.go` | 2.5 tests: request unchanged, parity with `Ctx.Get` | B3 |
| `httpsec/fibersec/body_read_test.go` | 2.7 tests: request unchanged, parity with net/http, streamed body | B4 |
| `httpsec/fibersec/cookie_read_bench_test.go` | benchmark of the final read (2.2) | B |
| `httpsec/cookie_values_test.go` (root `httpsec`, external test package) | 1.2: library-issued cookie values lie in the cookie octet set | A2 |
| `test/httpsecconformance/cookie_scenarios.go` plus its registration in `scenarios.go` | 3.1 parity scenarios | C |
| `CHANGELOG.md` | 3.2 | C |

## Lanes, dispatch order and models

```
wave 1:  A  (1.1, Sonnet)   A2 (1.2, Sonnet)     # independent modules and files
wave 2:  B  (2.1–2.4, Opus)                      # after A: 1.1 is B's red step
wave 2b: B3 (2.4 doc line, 2.5, 2.6, Opus)       # same lane, after B's review
wave 2c: B4 (2.7, Sonnet)                        # same lane, after B3's review
wave 2d: B4b (2.7 findings, Sonnet)              # same lane, after B4's review
wave 3:  C  (3.1–3.2, Sonnet)                    # after B4: the scenarios need every read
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

**State when re-dispatched (2026-11-30, second time).** `request.Cookie` already reads
`PeekAll("Cookie")` and answers with `http.Request.Cookie`. `TestCookieRead_MatchesNetHTTP` has 25
rows, and `TestCookieRead_ConcurrentReads`, `TestCookieRead_SeesMiddlewareCookies` (3 rows) and
`BenchmarkCookieRead` exist. This dispatch adds D1 step 4, the fallback.

**Interfaces:**
- **Consumes:** the tests as they stand; `scratchHeaders`, the pool `DelHeaders` uses.
- **Produces:** `func (r request) Cookie(name string) (value string, ok bool)` with D1 steps 1–4.

- [ ] **Step 1 (2.1):** Add to `TestCookieRead_MatchesNetHTTP`, on an app built with
  `fiber.Config{DisableHeaderNormalizing: true}`: `cookie: a=1` and `COOKIE: a=1`, reading `a`,
  expecting `("1", true)` on both adapters, with the request's header unchanged afterwards. If
  `app.Test` cannot keep the spelling, build the request from raw bytes and say so.
- [ ] **Step 2 (2.3):** Add a row to `TestCookieRead_SeesMiddlewareCookies`: a middleware ahead of
  the chain calls `c.Request().Header.DelAllCookies()`; the request sent `a=1`; the read gives
  `("", false)`.
- [ ] **Step 3:** Run red: `cd httpsec/fibersec && go test -run 'TestCookieRead_(MatchesNetHTTP|SeesMiddlewareCookies)' -count=1 .`.
  Expected: FAIL on both normalizing rows (`("", false)`). The `DelAllCookies` row passes on the
  current read; show it red later, in step 6.
- [ ] **Step 4 (2.2):** In `request.Cookie`, when `PeekAll` returns no line: take a scratch header
  from `scratchHeaders`, `CopyTo` it, read the copy's `Cookie` line (`copy.Peek("Cookie")`, which
  rebuilds from the collected list once the copy's cookies are collected; collect them with a call
  that runs `collectCookies` on the copy), copy it to a string, reset and return the scratch
  header, and answer with the same `http.Request.Cookie` path. Extract the reader into one helper
  shared by both paths. Do not touch the request's own header beyond `PeekAll` and `CopyTo`.
- [ ] **Step 5:** Extend `TestCookieRead_ConcurrentReads` as Review Focus 1 now states (half the
  goroutines on the fallback path), then run `go test -race -count=1 -run 'TestCookieRead_' .`:
  every row green.
- [ ] **Step 6:** Show the `DelAllCookies` row red by a scratch edit whose fallback reads the raw
  block (`rawLines(…, "Cookie")`) instead of the copy; see it read `("1", true)`; edit back by hand.
- [ ] **Step 7:** Re-run `BenchmarkCookieRead` (typical, heavy, absent; parse-only and read),
  `-count=10`, medians via benchstat. Report them; the main session records them in `design.md` D1.
- [ ] **Step 8 (2.4):** Godoc: `request.Cookie` adds the fallback (one sentence: when no `Cookie`
  line matches exactly, the read uses a copy of the header so a non-canonical spelling under
  `DisableHeaderNormalizing` is still found). `doc.go` adds the same in one sentence.
- [ ] **Step 9:** The lane's scoped verification, below.

### Task B3: Header reads (tasks 2.4 doc line, 2.5, 2.6)

**State.** `request.Cookie` implements D1 steps 1–4; `request.Header` is `r.c.Get(name)`;
`parsePostedForm` calls `r.c.Get(fiber.HeaderContentType)`. Lane B's scratch reproduction of the header-read rebuild is kept outside the tree.

**Interfaces:**
- **Consumes:** `scratchHeaders`; the cookie-read test helpers.
- **Produces:** `func (r request) Header(name string) string` with D4 semantics, also used by
  `parsePostedForm` for `Content-Type`.

- [ ] **Step 1 (2.5 red):** `TestHeaderRead_LeavesRequestUnchanged` in `header_read_test.go`, table
  rows per `tasks.md` 2.5 plus Review Focus 8. Each row asserts the stage's value and that the
  handler's `c.Get("Cookie")` and raw lines equal a no-chain control's.
- [ ] **Step 2:** `go test -run TestHeaderRead_LeavesRequestUnchanged -count=1 .` → FAIL with the
  rebuilt header (`a=x y; b=2` against `a="x y"`). Record it.
- [ ] **Step 3 (2.5 parity):** `TestHeaderRead_MatchesFiberGet`: each row builds one request and
  compares `request.Header(name)` (through an interceptor) with `c.Get(name)` read by a control route
  on an identical request on a separate app. Rows per `tasks.md` 2.5. It passes on the current code
  (it is `c.Get`); it guards the rewrite.
- [ ] **Step 4 (2.5 implement):** in `request.Header`: if the app keeps names normalized and
  `Request().Header.PeekTrailerKeys()` is empty, return `r.c.Get(name)`. Otherwise copy the header
  into a `scratchHeaders` header and compute fiber's answer there: absent if `name` matches a
  trailer key case-insensitively; else the first non-empty value whose key matches `name`
  case-insensitively (`scratch.VisitAll`); `Cookie` resolves to the copy's rebuilt line, as fiber's
  walk does. Copy the value out, reset, put. Read `DisableHeaderNormalizing` once per call cheaply
  (`r.c.App().Config()` copies the whole struct; prefer a value captured where the adapter is built,
  or measure and justify). Route `parsePostedForm`'s `Content-Type` read through `r.Header`.
- [ ] **Step 5:** both `TestHeaderRead_` tests green; the parity test also green after the rewrite.
- [ ] **Step 6:** extend `TestCookieRead_ConcurrentReads` (or add `TestHeaderRead_ConcurrentReads`)
  per Review Focus 7, under `-race`.
- [ ] **Step 7:** `BenchmarkHeaderRead`: keyed path, copy path (`DisableHeaderNormalizing`), copy
  path (trailer), each parse-only and read, `-count=10`, benchstat medians. Report; the main session
  records them in D4.
- [ ] **Step 8 (2.6):** add to `TestCookieRead_MatchesNetHTTP` the chain rows `cookie: a=1` and
  `COOKIE: a=1` on a `DisableHeaderNormalizing` app; they pass with the request unchanged.
- [ ] **Step 9 (2.4, 2.5 docs):** `request.Header` godoc states D4; `doc.go` states that no header
  read changes the request; `request.Cookie` godoc and `doc.go` state the accepted mixed-spelling
  case.
- [ ] **Step 10:** the lane's scoped verification.

### Task B4: Body read (task 2.7)

**Model.** Sonnet: the decision (D5) fixes the call, and the tests are stated; no concurrency or
pool work.

**State.** `request.Body(limit)` calls `r.c.Body()` (decodes, walks headers, returns error text on
failure). `FormValue` reads `r.c.Request().Body()`.

**Interfaces:**
- **Produces:** `func (r request) Body(limit int64) ([]byte, error)` with D5 semantics.

- [ ] **Step 1 (red):** `TestBodyRead_LeavesRequestUnchanged` in `body_read_test.go`, rows per
  `tasks.md` 2.7; each asserts the handler's `c.Get("Cookie")` and raw lines equal a no-chain
  control's. Run `go test -run TestBodyRead_LeavesRequestUnchanged -count=1 .` → FAIL with the
  rebuilt header. Record it.
- [ ] **Step 2 (parity red):** `TestBodyRead_MatchesNetHTTP`, rows per `tasks.md` 2.7 plus Review
  Focus 9, net/http adapter as oracle. Expected red on the gzip row (fiber returns the decoded
  bytes).
- [ ] **Step 3 (streamed):** `TestBodyRead_StreamedBody` on `fiber.Config{StreamRequestBody: true,
  BodyLimit: 64}`: a 32-byte body is read whole and the handler reads it too; a 128-byte body gives
  `httpsec.ErrRequestTooLarge` and a nil body. Run it on the current code and record what it
  answers (expected: error text returned as a body, or a pass; say which).
- [ ] **Step 4 (implement):** `request.Body` reads `r.c.BodyRaw()`. Detect a buffering failure
  without trusting the bytes: check `r.c.Request().IsBodyStream()` before the call, and if it was a
  stream, verify the buffering succeeded (verify in fiber v3.7.0 `getBody`/`bufferBodyStream`, and
  fasthttp, what state a failure leaves, e.g. the response status set to 413 or the body still a
  stream) and map over-the-limit to `httpsec.ErrRequestTooLarge`, other failures to a wrapped error.
  Keep the existing `limit` check and `bytes.Clone`.
- [ ] **Step 5:** all `TestBodyRead_` green; the existing fibersec suite green (any test that
  relied on decoding must be reported, not silently changed).
- [ ] **Step 6 (docs):** `request.Body` godoc and `doc.go`: the body as received, no decoding, the
  departure, and the override (decode in a fiber middleware ahead of the chain); D6 (the router
  drops a trailer section before the chain) in `doc.go` if B3 has not already stated it.
- [ ] **Step 7:** the lane's scoped verification.

### Task B4b: Body read review findings (task 2.7, second dispatch)

**Model.** Sonnet: each fix is stated.

**State.** `request.Body` reads `BodyRaw()` on the non-stream path and buffers a stream itself
(`bufferBodyStream`, `failedBody`), with `TestBodyRead_LeavesRequestUnchanged`, `_MatchesNetHTTP`
and `_StreamedBody` green.

- [ ] **Step 1 (red, handler after refusal):** in `TestBodyRead_StreamedBody`'s over-limit rows, a
  stage that ignores the `Body` error and calls the next handler; assert the handler's `c.Body()`
  answers fiber's 413 response, not error text with 200. Run → FAIL today (error text, 200).
- [ ] **Step 2:** the failed stream carries `errors.Join(httpsec.ErrRequestTooLarge,
  fasthttp.ErrBodyTooLarge)` for the over-limit case; `request.Body` still returns an error that
  matches `httpsec.ErrRequestTooLarge`. Step 1 green.
- [ ] **Step 3 (multipart override):** `TestBodyRead_MultipartAsReceived`: an app with
  `DisablePreParseMultipartForm: true`, a multipart body with a preamble, epilogue and an extra part
  header, read through a server path that pre-parses when the setting is off (a real listener, or
  `ContinueReadBody(br, limit, true)` as fasthttp's server calls it). Assert the bytes as sent. A
  second row with the setting off pins the accepted rebuild (no preamble), so a change in fasthttp
  is noticed. Show the first row red by turning the setting off in a scratch edit.
- [ ] **Step 4 (docs):** `request.Body` godoc and `doc.go`: replace "the request is not changed" with
  "the headers are not changed; a streamed body is buffered once (see the trailer note)"; state that
  a refusal over `BodyLimit` is remembered, unlike net/http, and why; correct the "length check
  rather than a bounded read" paragraph for streaming mode; state the multipart case and the
  setting (`DisablePreParseMultipartForm` or `StreamRequestBody`); drop any wording about
  `BodyLimit <= 0` being read unbounded (fiber.New replaces it).
- [ ] **Step 5:** the lane's scoped verification.

### Task C: Parity and the changelog (tasks 3.1–3.2)

**Interfaces:** consumes B's, B3's and B4's reads.

- [ ] **Step 1 (3.1):** In `test/httpsecconformance/cookie_scenarios.go`, add the six scenarios of
  `tasks.md` 3.1 (the sixth sends a gzip body with `Content-Encoding: gzip` and asserts the
  compressed bytes on every adapter) in the suite's `Scenario{Name, Build, Request, Assert}` shape. Follow the
  existing scenario files and `realm_scenarios.go`.
  - **Interceptor:** a consumer interceptor reads the cookie and records it on the route's probe.
  - **Lines:** the route reports the `Cookie` lines it reads.
  - **Registration:** register them where `Scenarios()` collects groups, unexported.
- [ ] **Step 2:** Show them red with a wrong expected value, then correct it. Run
  `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`. All pass on
  the three adapters.
- [ ] **Step 3 (3.2):** Add a `CHANGELOG.md` entry under the unreleased section, in the file's style.
  It covers the five items of `tasks.md` 3.2, and names the override for compressed request bodies
  (decode in a fiber middleware ahead of the chain).

### Task R: Whole-branch review fixes (tasks 2.4, 2.7, 3.1)

**Model.** Opus: state after a partial stream failure, shared between two readers, where a mistake
passes the happy-path tests (escalated from the body lane's Sonnet dispatches, which did not cover
the form read).

**State.** `parsePostedForm` reads `r.c.Request().Body()`, which on a streamed body reads the whole
stream with no `BodyLimit` and stores a read error as the body; `request.Body`'s stream path
(`bufferBodyStream`, `failedBody`) then never runs. The reviewer's probe is kept outside the tree.

**Interfaces:**
- **Consumes:** `bufferBodyStream(req *fasthttp.Request, bodyLimit int) error` (or its current
  signature) and `failedBody`.
- **Produces:** `parsePostedForm` that buffers a stream through `bufferBodyStream` first and
  answers no form (`nil`) when it fails.

- [ ] **Step 1 (red):** add rows to `TestBodyRead_StreamedBody`, each with the stage order and the
  outcome: `formThenBody` over `BodyLimit` → `FormValue` empty, `Body` is
  `ErrRequestTooLarge`, handler gets 413; `formThenBody` hang-up → `FormValue` empty, `Body` is an
  error, no body; `bodyThenForm` over the limit and hang-up → `Body` refused, `FormValue` empty,
  handler gets 413 (over the limit) and never error text with 200. Run →
  FAIL today on the `formThenBody` rows (208 bytes past 64; `"unexpected EOF"` as body) and on the
  handler assertion after `bodyThenForm`.
- [ ] **Step 2 (fix):** in `parsePostedForm`, when `r.c.Request().IsBodyStream()`, call
  `bufferBodyStream` with the app's `BodyLimit` first; on error return `nil`. Then read the
  buffered body (`BodyRaw()`, never fiber's `Body()`). Correct `FormValue`'s godoc: under
  `StreamRequestBody` the limit is applied by the adapter's buffering, not by fiber before any
  handler.
- [ ] **Step 3:** all `TestBodyRead_` and the fibersec suite green under `-race`.
- [ ] **Step 4 (2.4 doc):** `request.Cookie` godoc and `doc.go`: one sentence that the chain and
  fiber's own `c.Cookies` can read different values for input net/http and fasthttp parse
  differently (`a=é; a=2` reads `2` through the chain, `é` through `c.Cookies`).
- [ ] **Step 5 (3.1):** in `test/httpsecconformance/cookie_read_scenarios.go`, a seventh
  scenario: no `Cookie` header, the interceptor reads `a` → absent, on net/http, gin and fiber.
  Show it red with a wrong expectation, then correct.
- [ ] **Step 6:** the lane's scoped verification for `httpsec/fibersec` and the `test` conformance
  run.

### Task R2: Second whole-branch review fixes (task 2.7)

**Model.** Opus: refusal logic over client-controlled input, and a numeric edge on a bounded read.

- [ ] **Step 1 (red, multipart):** rows in `TestBodyRead_MultipartAsReceived` on fiber's default
  config with a field value `--BNDx`, and one with `a\n--BNDb`: `Body` returns an error and a nil
  body; a `FormValue` for that field answers "" (not the query value, if one is sent). Run → FAIL
  today (`Body` answers `cannot write form field "f": multipart boundary in part content`, nil
  error).
- [ ] **Step 2 (fix, D5 step 4):** in the non-stream path, when the request holds a parsed
  multipart form and no received body bytes, rebuild with `fasthttp.WriteMultipartForm` into a
  buffer (the boundary from the request's `Content-Type`) and return its error wrapped
  (`fibersec: read body: …`); on success return those bytes. `parsePostedForm` answers no form on
  that error. Find in fasthttp v1.81.0 how to tell "pre-parsed, no raw bytes" without triggering a
  parse (e.g. the request's multipart-form state and `onlyMultipartForm`), and say which signal
  was used.
- [ ] **Step 3 (red, largest limit):** a row in `TestBodyRead_StreamedBody` (or a focused test on a
  context built outside the router) with `fiber.Config{StreamRequestBody: true, BodyLimit:
  math.MaxInt}` and a 5-byte stream: `Body(100)` returns the 5 bytes. FAIL today (empty, nil).
- [ ] **Step 4 (fix, D5 step 5):** in `bufferBodyStream`, read up to `bodyLimit+1` only when
  `bodyLimit < math.MaxInt64` (as fiber's `bodystream.Buffer` does), else up to `bodyLimit`.
- [ ] **Step 5:** reflow `FormValue`'s godoc line over 100 characters; all `TestBodyRead_`
  (`-race -count=3`) and the fibersec suite green.
- [ ] **Step 6:** the lane's scoped verification for `httpsec/fibersec` and the `test`
  conformance run.

### Task R3: Multipart form read and one rebuild (task 2.7)

**Model.** Opus: request state shared by the chain and the handler, where a mistake passes the
single-read tests.

**State.** `receivedBody` reads through `Request.BodyWriteTo`; on its error `Body` refuses and the
form read answers `""` for every field (diverges from the settled precedence requirement).

- [ ] **Step 1 (red, form parity):** rows in `TestBodyRead_MultipartAsReceived` on fiber's default
  config, values `--BNDx` and `a\n--BNDb`, query `?f=fromquery&g=q`: `FormValue("f")` equals what
  the net/http adapter answers for the same bytes (oracle run in the test), and `FormValue("g")`
  (absent from the form) answers `q`; `Body` still refused. Run → FAIL today (`""`).
- [ ] **Step 2 (red, one rebuild):** a row with an 8-field form on the default config: two `Body`
  reads, `FormValue` then `Body`, and the handler's own `c.Body()` all equal. Repeat the request
  enough times (or loop rebuilds) that the map-order difference shows on the current code; run →
  FAIL today.
- [ ] **Step 3 (fix):** on the multipart path, after a successful `BodyWriteTo`, store the bytes
  with `SetBody` (only when the bytes came from a rebuild if that can be told cheaply from public
  API; otherwise for every multipart body, documenting the extra parse a handler pays). On a
  `BodyWriteTo` error, the form read takes the values from `Request.MultipartForm()`, which returns
  the cached form without parsing (`MultipartFormWithLimit`'s first line); verify it is cached in
  that state, and never call it where it would parse.
- [ ] **Step 4:** all `TestBodyRead_` (`-race -count=3`) and the fibersec suite green; the
  `DisablePreParseMultipartForm` and streaming rows unchanged.
- [ ] **Step 5 (docs):** `request.Body`, `FormValue` godoc and `doc.go`: the refused rebuild, the
  form read from the parsed form, one rebuild kept as the body (handler pays one extra parse);
  remove the "order can differ between reads" wording R2 added.
- [ ] **Step 6:** scoped verification for `httpsec/fibersec` and the `test` conformance run.

### Task R4: Keep fasthttp's parsed form (task 2.7)

**Model.** Sonnet: the call and the tests are stated; the one subtlety (slice ownership) is named.

**State.** `receivedBody` stores the multipart bytes with `req.SetBody`, which drops fasthttp's
parsed form, so the handler re-parses and a middleware's parsed form (and its temp files) is lost.

- [ ] **Step 1 (red):** in `TestBodyRead_MultipartAsReceived`, on the default config: (a) the
  handler's `c.MultipartForm()` returns the same `*multipart.Form` pointer fasthttp held before
  the chain (capture it in a middleware ahead of the chain); (b) a row with a file part: after the
  chain reads the body, the handler's `c.FormFile` opens and reads the file's bytes. Run → FAIL
  today on (a) (a new form) and, if fasthttp kept the file on disk, on (b).
- [ ] **Step 2 (fix):** replace `SetBody` with `SwapBody`, passing a slice that is not the one
  returned to the caller (the swapped slice becomes the request's body buffer, pooled after the
  request).
- [ ] **Step 3:** all `TestBodyRead_` (`-race -count=3`) and the fibersec suite green; the
  one-rebuild rows still equal on every read.
- [ ] **Step 4 (docs):** `receivedBody`, `Body` godoc and `doc.go`: the parsed form is kept, no
  extra parse; remove the "one extra parse" and "middleware's form is dropped" wording.
- [ ] **Step 5:** scoped verification for `httpsec/fibersec` and the `test` conformance run.

### Task R5: Form cap on the bytes as sent (task 2.7)

**Model.** Sonnet: the check, where it goes and the tests are stated (the reviewer verified the fix
with an overlay).

- [ ] **Step 1 (red):** rows in `TestBodyRead_MultipartAsReceived` on fiber's default config with
  `BodyLimit` 64 MiB and query `?f=fromquery`: (a) a form fasthttp cannot rebuild (`f="--BNDx"`)
  plus a 33 MiB file part → `FormValue("f")` answers `fromquery`; (b) bytes as sent just over
  32 MiB (a 4 KiB preamble) whose rebuild is under, with `f=body` → answers `fromquery`. Run →
  FAIL today (`--BNDx`, `body`).
- [ ] **Step 2 (fix):** in `parsePostedForm`, after the media-type check, a multipart body whose
  declared `Content-Length` exceeds `formMultipartCap` answers no posted form (query fallback),
  before any rebuild; chunked bodies keep the existing length check on the buffered bytes.
- [ ] **Step 3 (held form missing):** when `receivedBody` fails and fasthttp holds no parsed form,
  answer no posted form (query fallback) instead of the all-empty `refused` state; remove `refused`
  if nothing else uses it, and update `FormValue`'s godoc.
- [ ] **Step 4:** reflow `doc.go`'s lines over 100 characters; all `TestBodyRead_`
  (`-race -count=3`), the fibersec suite and the fiber conformance "oversized upload" row green.
- [ ] **Step 5:** scoped verification for `httpsec/fibersec` and the `test` conformance run.

### Task R6: Form cap by declared length only (task 2.7)

**Model.** Sonnet: the rule and the tests are stated; the reviewer confirmed the fix in a copy.

- [ ] **Step 1 (red):** in `TestBodyRead_MultipartAsReceived` (default config, `BodyLimit` 64 MiB,
  `?f=fromquery`): a payload of exactly 33,554,432 bytes with terse part headers
  (`content-disposition:form-data;name=f`) and no trailing CRLF; `FormValue("f")` equals
  `netHTTPFormValue(wire, "f")` (the posted `body`). Run → FAIL today (`fromquery`).
- [ ] **Step 2 (red):** in `TestBodyRead_StreamedBody` (or a multipart streamed row) with
  `StreamRequestBody` and a declared length over 32 MiB: `FormValue` answers the query and the
  stream was not buffered (a later `Body` with a large limit still reads the whole body).
- [ ] **Step 3 (fix):** for multipart, the cap is `ContentLength() > formMultipartCap` when
  `ContentLength() >= 0`, and `len(body) > formMultipartCap` only when it is negative; drop the
  rebuild-length check for declared lengths. Run the declared-length check before
  `bufferBodyStream`.
- [ ] **Step 4 (docs):** `FormValue` godoc and `doc.go` state the cap is measured on the bytes as
  sent in both directions (a rebuild smaller or larger does not count); reflow `doc.go`
  208–214.
- [ ] **Step 5:** all `TestBodyRead_` (`-race -count=3`), the fibersec suite and the conformance
  run green.

### Task R7: Chunked cap test and media type first (task 2.7)

**Model.** Sonnet: one test row family, one reordering, one reflow, all stated.

- [ ] **Step 1 (guard, chunked cap):** rows sending a chunked multipart body of 32 MiB + 1 KiB to
  `/?f=fromquery` (`BodyLimit` 64 MiB): on fiber's defaults and under `StreamRequestBody`,
  `FormValue("f")` answers `fromquery`; a 1 MiB chunked body answers `body`. Show it can fail by a
  scratch edit changing the chunked check to `if !ok`, then edit back.
- [ ] **Step 2 (red, media type first):** a row with `StreamRequestBody` and a streamed JSON POST:
  after `FormValue`, the handler sees the body still as a stream (`c.Request().IsBodyStream()`),
  and a later `Body` reads it whole. Run → FAIL today (buffered).
- [ ] **Step 3 (fix):** in `parsePostedForm`, return before `bufferBodyStream` when the media type
  is neither URL-encoded nor multipart.
- [ ] **Step 4:** reflow `doc.go` lines over 80 columns that the edits introduced (146, 148, 150,
  230), keeping every line at or under 100; all `TestBodyRead_` (`-race -count=3`), the fibersec
  suite and the conformance run green, run after the last edit.

### Task R8: PR review findings (tasks 2.8, 2.9, 2.10)

**Model.** Opus: a resource bound on an unauthenticated read path (2.8) and a cap that must not
break the at-the-cap parity case (2.9), where a mistake passes the single-case tests.

**State.** `Body(limit)` writes the body into an unsized `bytes.Buffer` (plus a `bytes.Clone` for
multipart) before comparing with `limit`. `parseFormBody` checks a multipart body only by its
declared length when one exists. A URL-encoded stream is buffered to `BodyLimit` before its 10 MiB
cap applies. Some `cookie_read_test.go` comments still say the chain's header reads go through
fiber's `Get`.

**Interfaces:**
- **Produces:** `const formMultipartAllowance = formMultipartCap / 16` (2 MiB) beside the existing
  caps; no exported API change.

- [ ] **Step 1 (2.8 red):** `TestBodyRead_RefusesBeforeCopying`, table rows: plain 4 MiB body,
  already-kept multipart body, already-buffered stream; each reads `Body(4 << 10)` and asserts
  `ErrRequestTooLarge`, with allocations per call (`testing.AllocsPerRun` on a context built
  outside the router, or bytes measured) far below 4 MiB. Run → FAIL today.
- [ ] **Step 2 (2.8 fix):** compare the held length with `limit` before copying for a body held as
  bytes (not multipart, or multipart already kept); write a rebuild into a buffer grown to the
  declared length, `SwapBody` it as it is, and clone for the caller only after the check. The
  existing `Body(limit)` contract rows stay green.
- [ ] **Step 3 (2.9 red):** rows in `TestBodyRead_MultipartAsReceived`: a middleware swaps in (via
  `SetBody`) a multipart body of cap + 2 MiB + 1 KiB with the original `Content-Length` of a small
  form; `FormValue("f")` answers `fromquery`. A swapped-in body under the cap answers its posted
  field. And in `TestBodyRead_StreamedMultipartForm` (or a sibling): `StreamRequestBody`, a
  URL-encoded body declaring over 10 MiB → `FormValue` answers the query, `IsBodyStream()` still
  true, a later `Body` reads it whole. Run → FAIL today on the over-allowance and URL-encoded rows.
- [ ] **Step 4 (2.9 fix):** in the multipart branch, refuse a held body longer than
  `formMultipartCap + formMultipartAllowance` whatever length was declared; keep the declared-length
  check. Before `bufferBodyStream`, a URL-encoded body declaring over `formURLEncodedCap` answers no
  form. `FormValue` godoc and `doc.go`: a middleware that replaces the body should update
  `Content-Length`. The at-the-cap terse-header row stays green.
- [ ] **Step 5 (2.10):** correct the comments on `readCookieFromWire` and in
  `TestCookieRead_ConcurrentReads`; add `TestCookieRead_FallbackThroughChain`: full chain on a
  `DisableHeaderNormalizing` app, `cookie: a=1`, interceptor reads `a` → `("1", true)`, request
  unchanged. Show it can fail by a scratch edit making `request.Header` call `c.Get` on every path,
  then edit back.
- [ ] **Step 6:** all `TestBodyRead_`, `TestCookieRead_` (`-race -count=3` for the body rows), the
  fibersec suite and the conformance run green after the last edit.

### Final gate (tasks 4.1–4.2), main session

- [ ] **4.1:** Run `make check && make spec-check`, and read the whole output after the last code
  edit.
- [ ] **4.2:** A fresh Opus reviewer checks the branch diff against all five spec requirements and
  D1–D6. It enumerates failure modes first and labels claims `REPRODUCED` or `UNREPRODUCED`.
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
