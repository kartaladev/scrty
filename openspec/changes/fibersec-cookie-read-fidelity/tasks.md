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

- [ ] 1.1 Reproduce the rebuild (`defect-claims.md`). Write a fibersec test in which a consumer
  interceptor on the chain reads cookie `b`, and the fiber handler then reads the `Cookie` header and
  its raw lines. Send the request through `app.Test` with these inputs:
  - two lines, `a="x y"` and `b=2`;
  - a quoted value;
  - a value fasthttp drops (`a=x\y; b=2`).

  Verify that it fails on the current code, and that the failure output shows the rebuilt header
  (quotes stripped, lines merged). Keep it as the red step of 2.2. (spec scenario: "Handler reads
  the Cookie header after a stage read a cookie")
- [ ] 1.2 Pin that every cookie value the library issues lies in the cookie octet set. A value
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

## 2. Read cookies on fiber from a header copy with net/http's value rules

- [ ] 2.1 Write a cross-adapter fidelity table test (`table-test` skill), run on the fiber adapter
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
  - a 4 KiB value.

  Verify it fails today on `a=é` (fiber present, net/http absent), on `a=` (fiber absent), and on
  the mutation assertions. (spec scenarios: "Quoted value", "Value the standard reader refuses",
  "Empty value", "Same name twice", "Absent cookie")
- [ ] 2.2 Implement D1 and D2 in `httpsec/fibersec/exchange.go`. `request.Cookie` does three
  things:
  - it reads the cookie from a pooled copy of the request's header and never calls fiber's or
    fasthttp's cookie read on the request itself;
  - it reports a value that the standard library's cookie-value rules refuse as absent;
  - it reports an empty cookie as present.

  Add a benchmark of the final read on the typical and heavy requests D1 measured, and record the
  result in `design.md` D1. Verify that 1.1 and 2.1 turn green, and that the whole fibersec suite
  passes under `-race`.
- [ ] 2.3 Pin which cookies a read sees (D3). Two tests:
  - **Middleware rewrite.** A fiber app runs fiber's `encryptcookie` middleware ahead of
    `fibersec.Middleware`. A consumer interceptor reads the encrypted cookie, and it must read the
    decrypted value. It must not be red against the old code; if it passes first time, show it red by
    a scratch edit that reads the raw lines instead.
  - **No raw header block.** A request has no raw header block and its `Cookie` is set in code. The
    read must answer from the header map and leave `Get("Cookie")` unchanged.

  Verify each with a focused run. (spec scenario: "Cookie rewritten by a framework middleware ahead
  of the chain")
- [ ] 2.4 Update the documentation:
  - `request.Cookie`'s godoc states D1 and D2, and that a middleware rewrite is seen;
  - `doc.go` drops the "cannot tell an empty cookie from an absent one" limitation and states that
    a cookie read leaves the request unchanged;
  - `HeaderValues`' godoc states that the raw lines are not updated by a `DelHeaders` that removes
    `Cookie` (D3).

  Verify with `go doc ./httpsec/fibersec` and `go doc ./httpsec/fibersec request.Cookie` in the
  module, and `golangci-lint` clean.

## 3. Adapter parity and the changelog

- [ ] 3.1 Add conformance scenarios to `test/httpsecconformance`, run through net/http, gin and
  fiber:
  - a consumer interceptor reads cookie `b`, and the route reports the `Cookie` lines it reads,
    which must equal the lines sent;
  - a quoted value reads without quotes;
  - `a=é` reads as absent;
  - `a=` reads as present and empty;
  - two lines with the same name read the first.

  Show them red by wiring the interceptor to fiber's old cookie read in a scratch edit, or by
  asserting a wrong value, then correct. Verify with
  `(cd test && go test -race -count=1 -run 'TestConformance(NetHTTP|Gin|Fiber)$' .)`. (spec
  requirements: "Every adapter reads a cookie the same way", "Reading a cookie leaves the request unchanged")
- [ ] 3.2 Add a `CHANGELOG.md` entry under the unreleased section, in the file's existing style. It
  covers three changes on fiber:
  - a cookie read no longer rebuilds the `Cookie` header;
  - values net/http refuses now read as absent;
  - an empty cookie now reads as present.

  Verify by reading the entry against the proposal's What Changes.

## 4. Final gate

- [ ] 4.1 Run the full suite once after the last code edit: `make check` and `make spec-check`.
  Verify by reading the whole output in the main session.
- [ ] 4.2 Run one whole-branch review against every requirement of this change's spec delta and
  decisions D1 to D3. Verify that the review is clean or that every finding is resolved, then rerun
  4.1 if any code changed.

## Workflow follow-up

- Archive the change after the review requirements are satisfied, and verify the archived spec.
