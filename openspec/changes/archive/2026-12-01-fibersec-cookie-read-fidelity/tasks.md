# Tasks

Every task is test-first. For each one:

1. Write the failing test.
2. Run it with a focused `go test -run '<Name>' -count=1`.
3. Confirm that it fails for the intended reason. A compile error is not a red step.
4. Implement.
5. Re-run the test.

Each task states how completion is verified.

**Scoped verification** follows `test-scope.md`. The change is in the `httpsec/fibersec` module.
Its dependents are the `test` module's fiber conformance run and the module itself. Each group's
scoped run is:

- `(cd httpsec/fibersec && go test -race -count=1 ./... && go vet ./...)`
- `test -z "$(gofmt -l httpsec/fibersec)"`
- `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`

The full suite runs once, in group 4.

## 1. Reproduce the defect and pin the library's own cookies

- [x] 1.1 Reproduce the rebuild (`defect-claims.md`). Write a fibersec test in which a consumer
  interceptor on the chain reads cookie `b`, and the fiber handler then reads the `Cookie` header and
  its raw lines. Send the request through `app.Test` with these inputs:
  - two lines, `a="x y"` and `b=2`;
  - a quoted value;
  - a value fasthttp drops (`a=x\y; b=2`).

  Verify that it fails on the current code, and that the failure output shows the rebuilt header
  (quotes stripped, lines merged). Keep it as the red step of 2.2. (spec scenario: "Handler reads
  the Cookie header after a stage read a cookie")
- [x] 1.2 Pin that every cookie value the library issues lies in the cookie octet set. A value
  outside it would read as absent after the change. For each producer, assert that
  `(&http.Cookie{Name: n, Value: v}).Valid()` is nil over generated values:
  - the browser session cookie;
  - the OIDC flow and browser-session cookies;
  - the magic-link nonce cookie;
  - any other site that calls `Writer.SetCookie` with a non-empty value. List them with gopls
    references, not grep.

  This task guards existing behaviour, so it may pass first time. Show it red by an inversion: feed
  one producer a non-ASCII value in a scratch edit, watch the test fail, then revert. Verify with
  `go test -run '<Name>' -count=1 ./httpsec/`.

## 2. Read cookies on fiber from the stored lines with net/http's reader

- [x] 2.1 Write a cross-adapter fidelity table test (`table-test` skill), run on the fiber adapter
  and the net/http adapter. It asserts, for cookie `a`, the same `(value, present)` on both for each
  input below, and that the request's `Cookie` header is unchanged afterwards:
  - `a=1`;
  - `a="x y"`;
  - `a=é`;
  - `a=`;
  - `a=1; a=2`;
  - two lines `a=1` then `a=2`;
  - absent;
  - `a=1; =novalue; b=2`, reading `b`;
  - a leading space before the name;
  - `a=1;b=2`, reading `b`;
  - a 4 KiB value;
  - the malformed pairs D1 lists: `a` with no `=`, `a; b=2`, `a= 1`, `a= "x"`, and a tab after `=`;
  - more cookies than the standard reader's per-request cap, on an app whose header buffer admits
    them;
  - on an app with `DisableHeaderNormalizing`, a line sent as `cookie: a=1` and one as
    `COOKIE: a=1`, reading `a`.

  Verify it fails today on `a=é` (fiber present, net/http absent), on `a=` (fiber absent), and on
  the mutation assertions. (spec scenarios: "Quoted value", "Value the standard reader refuses",
  "Empty value", "Same name twice", "Absent cookie")
- [x] 2.2 Implement D1 and D2 in `httpsec/fibersec/exchange.go`. `request.Cookie` does three
  things:
  - it takes the lines with `RequestHeader.PeekAll("Cookie")`, copies them out at once, and never
    calls fiber's or fasthttp's cookie read on the request itself;
  - it answers with `http.Request.Cookie` over those lines, so a value the standard reader refuses
    is absent and an empty cookie is present;
  - only when `PeekAll` finds no line, it falls back to D1 step 4: a pooled copy of the header
    (the pool `DelHeaders` uses), cookies collected on the copy, and the rebuilt line given to the
    same standard reader.

  Add a benchmark of the final read on the typical and heavy requests D1 measured, and record the
  result in `design.md` D1. Verify that 1.1 and 2.1 turn green, and that the whole fibersec suite
  passes under `-race`.
- [x] 2.3 Pin which cookies a read sees (D3). Three tests:
  - **Middleware rewrite.** A fiber app runs fiber's `encryptcookie` middleware ahead of
    `fibersec.Middleware`. A consumer interceptor reads the encrypted cookie, and it must read the
    decrypted value. It must not be red against the old code; if it passes first time, show it red by
    a scratch edit that reads the raw lines instead.
  - **No raw header block.** A request has no raw header block and its `Cookie` is set in code. The
    read must answer from the header map and leave `Get("Cookie")` unchanged.
  - **Middleware removed every cookie.** A middleware ahead of the chain calls
    `c.Request().Header.DelAllCookies()`. The read must answer absent, not the cookies the client
    sent.

  Verify each with a focused run. (spec scenario: "Cookie rewritten by a framework middleware ahead
  of the chain")
- [x] 2.4 Update the documentation:
  - `request.Cookie`'s godoc states D1 and D2, and that a middleware rewrite is seen;
  - `doc.go` drops the "cannot tell an empty cookie from an absent one" limitation and states that
    a cookie read leaves the request unchanged;
  - `HeaderValues`' godoc states that the raw lines are not updated by a `DelHeaders` that removes
    `Cookie` (D3);
  - `request.Cookie`'s godoc and `doc.go` state that the chain and fiber's own `c.Cookies` can read
    different values on input net/http and fasthttp parse differently (accepted, D1);
  - `request.Cookie`'s godoc and `doc.go` state the accepted mixed-spelling case: under
    `DisableHeaderNormalizing`, a cookie on a `cookie:` line is not read when the same request also
    carries a `Cookie:` line.

  Verify with `go doc ./httpsec/fibersec` and `go doc ./httpsec/fibersec request.Cookie` in the
  module, and `golangci-lint` clean.
- [x] 2.5 Implement D4: a header read leaves the request unchanged. Test-first:
  - **Red.** A table test, `TestHeaderRead_LeavesRequestUnchanged`, where a chain stage reads a
    header through `ex.Request.Header` and the fiber handler then reads the `Cookie` header and its
    raw lines. Rows:
    - an app with `DisableHeaderNormalizing`, the stage reading `User-Agent`, the request sending
      `a="x y"` and `b=2` on two lines;
    - a default app, a request that announces a trailer section, the same `Cookie` lines;
    - a posted form on a `DisableHeaderNormalizing` app, so the `Content-Type` read runs.

    Each row asserts the stage's value and that the handler reads the lines as sent. Confirm that it
    fails on the current code with the rebuilt header.
  - **Answer parity.** A table test, `TestHeaderRead_MatchesFiberGet`, comparing `request.Header`
    with `Ctx.Get` on an identical request, for: a canonical name; a name in another case under
    `DisableHeaderNormalizing`; an empty first line followed by a non-empty one; a name in the
    trailer section; an absent name; `Cookie` itself.
  - **Implement** `request.Header` and the `Content-Type` read as D4 states: `Ctx.Get` on the keyed
    path, and the answer evaluated on a pooled header copy otherwise. The setting is read without
    copying fiber's `Config` per call.
  - **Concurrency.** Extend the concurrent test so some goroutines take the header-copy path, under
    `-race`.
  - **Benchmark** the keyed path and the copy path, and record the figures in `design.md` D4.
  - **Docs.** `request.Header`'s godoc states D4; `doc.go` states that no header read changes the
    request.

  Verify the focused runs, then the lane's scoped verification. (spec requirement: "Reading a header
  leaves the request unchanged")
- [x] 2.6 Through the chain, on a `DisableHeaderNormalizing` app, add the rows `cookie: a=1` and
  `COOKIE: a=1` to the fidelity table (2.1), which D4 makes possible. Verify that they pass with the
  request unchanged.
- [x] 2.7 Implement D5: a body read returns the body as received. Test-first:
  - **Red.** A table test, `TestBodyRead_LeavesRequestUnchanged`: a chain stage reads the body, and
    the handler then reads the `Cookie` header and its raw lines. Rows: a `DisableHeaderNormalizing`
    app with a plain body; a default app with `Content-Encoding: gzip` and a gzip body. Each asserts
    the lines as sent. Confirm it fails on the current code with the rebuilt header.
  - **Parity.** A table test, `TestBodyRead_MatchesNetHTTP`: the same request through the fiber
    and net/http adapters gives the same `Body(limit)` answer, for: a plain body; a gzip body with
    `Content-Encoding: gzip` (the compressed bytes); a body at the limit; one byte over the limit
    (`ErrRequestTooLarge`); an empty body.
  - **Streamed body.** On an app with `StreamRequestBody` and a `BodyLimit`: a streamed body within
    the limit is read whole and stays readable by the handler; one over `BodyLimit` gives
    `ErrRequestTooLarge` and no body, never error text.
  - **Form read on a streamed body.** `FormValue` then `Body`, and `Body` then `FormValue`, on a
    streamed body over `BodyLimit` and on one whose client hangs up: the form read buffers through
    the same bounded path, gives no form on failure, and the `Body` read is refused as alone; after an
    over-limit refusal the handler gets fiber's 413 (after a hang-up, fiber's own text, as without
    the chain). `FormValue`'s godoc no longer claims
    fiber applies `BodyLimit` before any handler under streaming.
  - **Multipart rebuild failure.** On fiber's default config, a multipart field value containing
    the boundary (`--BNDx`, `a\n--BNDb`): `Body` is refused with an error and no body, and
    `FormValue` answers from fasthttp's parsed form, as the net/http adapter answers for the same
    bytes (posted value first, the query only when the field is absent).
  - **One rebuild per request.** On fiber's default config, a multipart form with several fields:
    two `Body` reads, a `FormValue` then `Body`, and the handler's own `c.Body()` all read the same
    bytes.
  - **Largest limit.** `BodyLimit: math.MaxInt` with `StreamRequestBody`: a 5-byte stream reads
    whole.
  - **Handler after a refusal.** In the streamed over-limit rows, a stage that ignores the error and
    calls the next handler: the handler's body read gets fiber's 413, never error text with 200.
  - **Multipart (D5 step 4).** On an app with `DisablePreParseMultipartForm`, a multipart body with
    a preamble reads as sent, read through a server path that would otherwise pre-parse it (not
    `serveWire`'s non-parsing read).
  - **Form cap on the bytes as sent.** On fiber's default config with `BodyLimit` above 32 MiB: a
    multipart body whose declared length is over 32 MiB answers a field from the query, both when
    fasthttp holds a form it cannot rebuild and when the bytes as sent are over the cap but their
    rebuild is under it (a large preamble). A body exactly at the cap as sent whose rebuild is over
    it (terse part headers) answers the posted field, as the net/http adapter does. A streamed body
    declaring a length over the cap answers from the query without being buffered. A chunked
    multipart body (no declared length) over the cap answers from the query, measured on its
    buffered length, both on fiber's defaults and under `StreamRequestBody`. A field read on a
    streamed body that is not a form leaves the stream unbuffered.
  - **Implement** `request.Body` without fiber's `Ctx.Body()`, buffering a stream itself and reading
    through `Request.BodyWriteTo`, mapping a buffering failure to an error as D5 states.
  - **Docs.** `request.Body`'s godoc and `doc.go` state D5, the departure, the multipart setting,
    and that a streamed body is buffered once (D6), without claiming the request is never changed.

  Verify the focused runs, then the lane's scoped verification. (spec requirements: "Every adapter
  reads the body as received", "A body read that cannot complete is refused")

- [x] 2.8 The caller's limit before any copy (D5 step 6). Test-first:
  - **Red.** A test that reads a body longer than the caller's limit (4 MiB against a 4 KiB limit,
    the login endpoint's read) and asserts `ErrRequestTooLarge` with no copy of the body made:
    measure allocations with `testing.AllocsPerRun` or a benchmark's `B/op` around `Body(limit)`,
    and assert they stay far below the body's size. Rows: a plain body, an already-kept multipart
    body, and a streamed body already buffered. Confirm it fails today (the body is copied first).
  - **Implement.** Compare the held body's length with the limit before copying; write a rebuild
    into a buffer sized from the declared length and hand it to `SwapBody` as it is; copy for the
    caller only after the check passes.
  - **Verify** the existing `Body(limit)` contract rows (each call its own limit, a refused read
    leaves the body readable) stay green.
- [x] 2.9 Form caps the declared length cannot be trusted for, and the URL-encoded stream (D5 step
  4). Test-first:
  - **Stale length.** A middleware ahead of the chain swaps in a multipart body over the cap plus
    2 MiB with `SetBody`, leaving the original small `Content-Length`; `FormValue` answers from the
    query. A swapped-in body under the cap still answers its posted field.
  - **URL-encoded stream.** With `StreamRequestBody`, a URL-encoded body declaring a length over
    10 MiB: `FormValue` answers from the query and the stream is not buffered (`IsBodyStream()`
    still true); a later `Body` reads it whole.
  - **Implement** both, and add the documentation sentence asking a body-replacing middleware to
    update `Content-Length` (`FormValue` godoc and `doc.go`).
- [x] 2.10 The cookie fallback through the chain. Correct the comments in `cookie_read_test.go`
  (`readCookieFromWire`, `TestCookieRead_ConcurrentReads`) that say the chain's header reads go
  through fiber's `Get`; since D4 they do not collect cookies. Add a test that runs the full chain on
  a `DisableHeaderNormalizing` app with a `cookie:` line, reads a cookie through the fallback, and
  asserts the request unchanged. Show it can fail by a scratch edit that makes the chain's header
  read call fiber's `Get` again.

## 3. Adapter parity and the changelog

- [x] 3.1 Add conformance scenarios to `test/httpsecconformance`, run through net/http, gin and
  fiber:
  - a consumer interceptor reads cookie `b`, and the route reports the `Cookie` lines it reads,
    which must equal the lines sent;
  - a quoted value reads without quotes;
  - `a=é` reads as absent;
  - `a=` reads as present and empty;
  - two lines with the same name read the first;
  - a body sent with `Content-Encoding: gzip` reads as the compressed bytes;
  - a request with no `Cookie` header reads cookie `a` as absent.

  Show them red by wiring the interceptor to fiber's old cookie read in a scratch edit, or by
  asserting a wrong value, then correct. Verify with
  `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`. (spec
  requirements: "Every adapter reads a cookie the same way", "Reading a cookie leaves the request
  unchanged", "Every adapter reads the body as received")
- [x] 3.2 Add a `CHANGELOG.md` entry under the unreleased section, in the file's existing style. It
  covers five changes on fiber:
  - a cookie read no longer rebuilds the `Cookie` header;
  - a header read no longer rebuilds it on an app with `DisableHeaderNormalizing`;
  - a body read returns the body as received: no `Content-Encoding` decoding, no header rebuild,
    and a buffering failure is an error rather than error text;
  - values net/http refuses now read as absent;
  - an empty cookie now reads as present.

  Verify by reading the entry against the proposal's What Changes.

## 4. Final gate

- [x] 4.1 Run the full suite once after the last code edit: `make check` and `make spec-check`.
  Verify by reading the whole output in the main session.
- [x] 4.2 Run one whole-branch review against every requirement of this change's spec delta and
  decisions D1 to D6. Verify that the review is clean or that every finding is resolved, then rerun
  4.1 if any code changed.

## Workflow follow-up

- Archive the change after the review requirements are satisfied, and verify the archived spec.
