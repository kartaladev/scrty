# Design

## Context

See proposal.md for why. The facts below shape how it is done.

- **How fiber reads a cookie today.** The fiber adapter's `Cookie(name)` calls fiber's
  `Ctx.Cookies`. That calls fasthttp's `RequestHeader.Cookie` (v1.81.0, the version the module
  pins), which runs `collectCookies` (`header.go:4191`). `collectCookies` parses every `Cookie` line into the
  header's cookie list and takes the lines out of the header map in place. From then on, `Get` and
  `Peek` for `Cookie` return a value rebuilt from the parsed list.
- **Who reads cookies through the chain.**
  - The OIDC flows: authorize, completion, resume, device, end-session, logout confirmation, and the
    parked failure page.
  - Magic link.
  - The browser session cookie is the exception. It parses the received lines itself, through
    `HeaderValues("Cookie")` (`session_cookie.go:411`), and is not affected.
- **How the other adapters read.** The net/http adapter answers `Cookie(name)` with
  `http.Request.Cookie`, the standard library's reader. gin runs the net/http adapter.
- **What fiber already exposes.** `HeaderValues("Cookie")` returns the lines as received. It reads
  fasthttp's raw header block, which no cookie parse changes. When the request has no raw block, it
  falls back to the header map.
- **How fiber reads any header.** fibersec's `request.Header` calls fiber's `Ctx.Get`, and the
  posted-form reader calls it for `Content-Type`. fiber v3.7.0 (`internal/fieldname`, `First` and
  `Lines`) takes a keyed lookup, which parses nothing, unless the app sets
  `DisableHeaderNormalizing` or the request holds a trailer section (`PeekTrailerKeys` non-empty).
  Then it walks every line with fasthttp's `VisitAll`, which runs `All()`, and `All()` calls
  `collectCookies` (`header.go:1855`). So on those requests every header read rebuilds the `Cookie`
  header in place. The chain reads `User-Agent` on every request (`httpsec/client.go:119`), so this
  happens before any cookie stage runs. fiber answers a name in the trailer section as absent.
- **How fiber reads the body.** fibersec's `request.Body` calls fiber's `Ctx.Body()`. Unless the
  app keeps names normalized and the request has no `Content-Encoding` field, `Body()` reads
  `Content-Encoding` with `VisitAll` (`helpers.go:567`), rebuilding `Cookie`, then decodes the
  body. On a decoding failure it writes 413, 415 or 501 to the response and returns the error text
  as the body (`req.go:189`). `Ctx.BodyRaw()` buffers a streamed body under `BodyLimit`, as
  `Body()` does, and decodes nothing. fibersec's `FormValue` already reads the undecoded body
  (`Request().Body()`), and the net/http adapter never decodes a request body.
- **fiber drops a request's trailer section, and that rebuilds `Cookie`.** fiber v3.7.0 discards
  the section (`router.go:1023`, `:1071`, `:1110`). For announced trailer names, or a buffered body,
  it does so before any middleware runs (`fieldname.DropTrailers`, which calls fasthttp's `All()`),
  so the request reaches the chain with `Cookie` already rebuilt and no trailer keys. For a streamed
  chunked body (`StreamRequestBody`) whose trailers were not announced, it wraps the body stream and
  clears the section when the body is read to its end (`fieldname.ClearTrailers`, which calls
  `h.Cookie("")`), so whoever first reads the body to its end triggers the rebuild.
- **The established design has no fiber adapter**, so it sets no default here.

## Goals / Non-Goals

**Goals:**
- A cookie read on fiber returns what the net/http adapter returns for the same lines.
- A stage on fiber still reads what a framework middleware ahead of the chain rewrote, as today.
- A cookie read changes nothing in the request, on any adapter.
- A header read changes nothing in the request, on any adapter, and answers what fiber's `Get`
  answers today.
- A body read changes nothing in the request, and returns the body as received, on every adapter.

**Non-Goals:**
- Changing how the net/http or gin adapters read cookies.
- Changing how the browser session cookie is parsed. It already reads raw lines with its own rules.
- Making header removal keep the order of repeated lines. That is a documented fasthttp limit
  (#185).

## Decisions

### D1. Read the stored `Cookie` lines with the standard library's reader

**Choice (decided with the user, 2026-11-30; revised the same day after implementation).**
1. The fiber adapter takes the request's `Cookie` lines with fasthttp's
   `RequestHeader.PeekAll("Cookie")`. That call never runs `collectCookies`:
   - while fasthttp has not parsed the cookies, which is the case for a request as read from the
     wire, it returns the stored lines as received;
   - once something has parsed or rewritten them (a framework middleware ahead of the chain, or a
     `Set`/`Add`/`SetCookie` in code), it returns one line rebuilt from fasthttp's cookie list, the
     rewritten values included.
2. It copies the lines out to strings at once, because `PeekAll` returns a buffer the next `Peek*`
   call reuses.
3. It answers with the standard library's reader, `http.Request.Cookie`, over those lines: the same
   reader the net/http adapter uses. Presence, value, quoting, the first-sent rule, the refusal of
   values outside the cookie octet set and the per-request cookie cap are all the standard library's.
4. **Fallback, only when `PeekAll` finds no line.** `PeekAll` matches the header key exactly. With
   fiber's `DisableHeaderNormalizing`, a line received as `cookie:` or `COOKIE:` is stored under
   that spelling, and `PeekAll("Cookie")` misses it. fasthttp exposes neither the normalizing
   setting nor whether the cookies were already parsed. So when `PeekAll` returns nothing, the
   adapter copies the request's header into a pooled scratch header (`CopyTo`, the pool
   `DelHeaders` already uses), lets fasthttp collect the cookies on the copy, whose parse ignores
   key case, and gives the line rebuilt from the copy's cookie list to the same standard reader.
   The request is still never changed. The copy carries the parsed state, so a middleware that
   removed every cookie still reads as none; falling back to the raw header block instead would
   bring them back.

**Default.** This is the only behaviour. It is not configurable.

**Override.** None, because this is the adapter's fidelity guarantee, not a policy. A consumer who
wants other semantics reads `HeaderValues("Cookie")`, the raw lines, or supplies their own adapter.

**Why `PeekAll`, not the raw header block: middleware rewrites.** fiber's `encryptcookie`
middleware (v3.7.0, `encryptcookie.go:103-158`) decrypts request cookies by rewriting fasthttp's
parsed cookies. fasthttp's raw header block, which `HeaderValues` reads, keeps the ciphertext.
- **A raw-block read would break those apps.** The OIDC and magic-link stages, which work today
  behind `encryptcookie`, would read the ciphertext and fail.
- **`PeekAll` returns the rewritten cookies** once a middleware has rewritten them, so those stages
  keep reading what they read today.
- **The browser session cookie is unchanged.** It reads the raw block on purpose, because a session
  presented twice or quoted is refused as sent. Its documentation already names `encryptcookie`.

**Why the standard reader, not fasthttp's: parity.** fasthttp's parser trims around a value and
has no representation for a pair without `=`. That information is gone before any check on the
value can run, so no value check over fasthttp's answer can match net/http. The standard reader
over the stored lines matches the net/http adapter by construction, on every input that reaches the
handler unparsed.

**Measured on 2026-11-30** (Go 1.27.4, Apple M4 Pro; median of 10 runs with benchstat; each
iteration re-reads the request from raw bytes, and the cost of that parse alone is subtracted). The
planning candidates, in a throwaway module on fiber v3.7.0 and fasthttp v1.79.0:

| Case | Header copy, fasthttp reader | Raw lines + standard reader | Old read (mutates) |
|---|---|---|---|
| Typical: 15 headers, 5 cookies, one read | +232 ns, 16 B, 1 alloc | +543 ns, 352 B, 4 allocs | +126 ns, 0 B |
| Heavy: 40 headers, 30 cookies, two reads | +4.70 µs, 160 B, 2 allocs | +3.93 µs, 6.1 KiB, 8 allocs | +2.09 µs, 0 B |
| Absent cookie | +213 ns, 0 B | +504 ns, 160 B, 3 allocs | +115 ns, 0 B |

In the repository (`BenchmarkCookieRead`, fiber v3.7.0, fasthttp v1.81.0):
- the header copy with `http.Cookie.Valid`: typical +340 ns, 32 B, 1 alloc; heavy +2.62 µs, 64 B,
  2 allocs; absent +293 ns, 0 B;
- `PeekAll` and the standard reader, before the fallback was added: typical +219 ns, 448 B,
  4 allocs; heavy +1.33 µs, 3.1 KiB, 8 allocs; absent +164 ns, 256 B, 3 allocs.

- the final read, `PeekAll` and the standard reader with the fallback (task 2.2):

  | Case | Read cost | Memory |
  |---|---|---|
  | Typical: 15 headers, 5 cookies, one read | +213 ns | 448 B, 4 allocs |
  | Heavy: 40 headers, 30 cookies, two reads | +1.34 µs | 3.1 KiB, 8 allocs |
  | Cookie line present, name missing | +165 ns | 256 B, 3 allocs |
  | No `Cookie` line (fallback) | +134 ns | 0 B |
  | `cookie:` line under `DisableHeaderNormalizing` (fallback) | +592 ns | 793 B, 8 allocs |

Measurement limit: these are microbenchmarks on one machine, not end-to-end latency.

**Alternatives considered.**
- *Copy the header into a pooled scratch header, read with fasthttp, then apply
  `http.Cookie.Valid`*: the first choice, and built. Rejected after implementation, when a probe
  found five malformed inputs on which it still disagreed with net/http, because fasthttp had
  already trimmed or dropped what a value check would need:

  | Line sent | net/http | header copy + `Valid` |
  |---|---|---|
  | `a` (no `=`) | present, empty | absent |
  | `a; b=2` | present, empty | absent |
  | `a= 1` | ` 1` | `1` |
  | `a= "x"` | absent | `x` |
  | `a=<tab>1` | absent | `1` |

  It also had no equivalent of net/http's per-request cookie cap.
- *Parse fasthttp's raw header block with the standard reader*: exact parity, but it never sees a
  middleware rewrite, so it breaks `encryptcookie` apps.
- *Keep the old read*: rejected. It is the defect.

### D2. An empty cookie is present

**Choice.** `Cookie(name)` reports a cookie sent with an empty value (`a=`) as present, with an
empty value. That is what the standard reader and the net/http adapter answer.

**Departure from the current fiber adapter.** It reported an empty cookie as absent, because fiber
answered `""` for both. The fiber package documented that as a known limitation. The limitation and
its documentation are removed.

**Default and override.** As in D1.

### D3. Which `Cookie` lines a read sees

**Choice.** A cookie read sees what `PeekAll("Cookie")` returns when the read runs. That is the
lines as received, unless a framework middleware ahead of the chain parsed or rewrote them, in which
case it is the line fasthttp rebuilds from its cookie list. A request built in code, with no raw
header block, is read the same way, because `PeekAll` answers from the header map and the cookie
list, never from the raw block.

`HeaderValues("Cookie")` keeps reading the raw lines, unchanged, and the browser session cookie
keeps relying on that.

**`HeaderValues("Cookie")` after a removal.** If a caller removes `Cookie` through `DelHeaders`, the
raw block still holds the removed lines. The chain never removes `Cookie`: the test realm reserves
the name, and the trusted-proxy stage removes only forwarded names. So this cannot be reached
through the chain. The fiber package documentation states it, and nothing else changes.

### D4. A header read leaves the request unchanged

**Choice (decided with the user, 2026-11-30, when implementation found the defect).** `request.Header`
and the posted-form reader's `Content-Type` read answer what fiber's `Ctx.Get` answers (the first
non-empty line under the name, the name matched case-insensitively where fiber does, a name in the
trailer section absent), and never parse the request's cookies:
1. **When fiber takes its keyed lookup** (`DisableHeaderNormalizing` off and no trailer keys), the
   read calls `Ctx.Get` as today. That path parses nothing.
2. **Otherwise** the read copies the header into a pooled scratch header (the pool `DelHeaders` and
   the cookie fallback use) and evaluates the same answer on the copy, so the walk that parses
   cookies runs on the copy only. The value is copied to a string before the copy is released.

The setting is read without copying fiber's whole `Config` on every header read; task 2.5 measures
the read.

**Default and override.** As in D1: a fidelity guarantee, with no override.

**Why not a walk of the raw header block.** It parses nothing, but it misses a header a middleware
set or changed, and a request built in code has none. The copy answers what fiber answers.

**Departure from the current fiber adapter.** None in the answer. Only the request is no longer
changed.

**How the setting is read.** `c.App().Config().DisableHeaderNormalizing` per call: measured at
1.8 ns and 0 allocs, the same as `PeekTrailerKeys()` alone, because the compiler does not copy the
struct.

**Measured** (task 2.5; Go 1.27.4, Apple M4 Pro, benchstat medians of 10; read cost over the
parse-only baseline):

| Path | scrty `Header` | fiber's `Get`, for comparison |
|---|---|---|
| Keyed (default app) | +15.5 ns, 0 B | +12.8 ns, 0 B |
| Copy, `DisableHeaderNormalizing` | +124 ns, 16 B, 1 alloc | +252 ns, 56 B, 2 allocs |
| Copy, trailer keys present | +124 ns, 16 B, 1 alloc | +268 ns, 64 B, 3 allocs |

**Trailers.** The copy path also serves a request that still holds trailer keys when the chain runs.
Through fiber's router that does not happen, because the router drops the section first (Context);
the path is exercised on a context built outside the router.

### D5. A body read returns the body as received

**Choice (decided with the user, 2026-11-30, when implementation found the defect).**
`request.Body` never calls fiber's `Ctx.Body()`. It buffers a streamed body itself (step 3) and
reads the buffered or received body through fasthttp's `Request.BodyWriteTo` (step 4):
1. No `Content-Encoding` lookup, so no header walk and no change to the request.
2. No decoding: the chain receives the bytes as received, as on net/http and gin, and as fibersec's
   own `FormValue` already reads them.
3. A streamed body (`StreamRequestBody`) is buffered by the adapter itself, under `BodyLimit` (read
   up to one byte past it), and then handed back to fasthttp with `SwapBody`, as fiber does, so the
   handler reads the same bytes. fiber's own buffering cannot be used for this: `getBody`
   (`req.go:1865`) returns the error text as the body, and when a declared length is within
   `BodyLimit` fasthttp's `SwapBody` (`http.go:1032`) drains the stream and turns a read error into
   text with no signal. Over the limit is `httpsec.ErrRequestTooLarge`; any other read failure, a
   client hanging up mid-body included, is returned wrapped. After a failure the body reads as a
   stream that fails the same way, so no later reader takes a partial body for the whole. The
   adapter does not set fiber's 413 status itself; the chain maps `ErrRequestTooLarge` to 413.
   `BodyLimit` is never zero or less here: `fiber.New` replaces such a value with its 4 MiB
   default (`app.go:782`). A refusal over `BodyLimit` is remembered, unlike net/http's adapter,
   which does not remember a too-large refusal: no caller limit can read past `BodyLimit`, so a
   later call could only fail the same way. The failed stream carries both
   `httpsec.ErrRequestTooLarge` and fasthttp's `ErrBodyTooLarge`, so a handler that reads the body
   after the chain gets fiber's own 413 handling.
4. **A multipart form fiber parsed on arrival.** With fiber's default `DisablePreParseMultipartForm`
   off and no streaming, fasthttp's server parses a `multipart/form-data` body with a declared
   length and keeps only the parsed form (`http.go:1765`), so `Request.Body()` is rebuilt from it
   (`http.go:1067`): no preamble, no epilogue, only `Content-Disposition` part headers, canonical
   header case. The received bytes are gone before the chain runs. The read returns that rebuilt
   body; the form values are intact, and the chain and the handler see the same bytes (see "One
   rebuild per request" below). Accepted
   (decided with the user, 2026-11-30): no built-in stage reads a multipart body through `Body`
   (`postedField` refuses multipart). A consumer who needs the bytes as sent sets
   `DisablePreParseMultipartForm` or `StreamRequestBody`; the fibersec documentation says so.
   fasthttp's rebuild can fail: `WriteMultipartForm` (`http.go:1508`) refuses a field value that
   contains the boundary, and `Request.Body()` then returns the error text as the body, which a
   client can trigger. So the adapter rebuilds through `Request.BodyWriteTo` (`http.go:880`), which
   makes `Body()`'s decision (`onlyMultipartForm`, `http.go:2217`) but returns the write error
   instead of text, and refuses the read with that error (decided with the user, 2026-12-01).
   - **A form read on such a request** (decided 2026-12-01, from the settled form-field precedence
     requirement): fasthttp still holds the parsed form, and `MultipartForm()` returns that cached
     form without parsing again (`http.go`, `MultipartFormWithLimit`). The form read answers from
     it, posted value first and the query only when the field is absent, as the settled
     requirement's precedence says, so it reads what the net/http adapter reads from the same bytes.
   - **The form cap on the bytes as sent** (decided 2026-12-01, from the settled form-field
     precedence requirement's 32 MiB multipart cap and the net/http adapter, which measures the
     body it read): the form read measures a multipart body against the cap by its declared
     `Content-Length` whenever the request declares one, and by the buffered length only for a
     body without one (chunked), and answers from the query above it. The check runs before any
     rebuild and before a streamed body is buffered, as the net/http adapter stops reading at the
     cap. fasthttp's rebuild cannot stand in for that size in either direction: it drops a preamble
     and epilogue, and it rewrites terse part headers longer (`Content-Disposition: form-data;
     name="f"`), so a form under the cap as sent can be over it rebuilt. fasthttp pre-parses only a
     body with a declared length.
   - **A replaced body behind a stale length** (decided with the user, 2026-12-01, from the PR
     review): fasthttp's `SetBody` leaves `Content-Length` as it was, and D5's own override (decode
     a compressed body in a middleware ahead of the chain) replaces the body that way, so the
     declared length alone cannot bound the form. The form read therefore also refuses, answering
     from the query, a held multipart body longer than the cap plus an allowance of 2 MiB (1/16 of
     the cap). A rebuild adds about 128 bytes plus the field name per part, so the allowance covers
     the rebuild of a form with over 10,000 parts and the at-the-cap parity case holds for any
     realistic form. The fibersec documentation tells a middleware that replaces the body to update
     `Content-Length` as well.
   - **The URL-encoded cap before buffering** (decided 2026-12-01, from the PR review): a
     URL-encoded body whose declared length is over the settled 10 MiB cap answers from the query,
     streamed or held, as the multipart branch does; a stream is left unbuffered. For a request no
     middleware touched, the declared length is the held length, so only a body replaced behind a
     larger stale length reads differently, and it is refused, the safe outcome (decided with the
     user, 2026-12-01). A URL-encoded body is never rebuilt, so the length actually held is also
     checked against the cap, which covers a chunked body with no declared length.
   - **One rebuild per request** (decided 2026-12-01): `WriteMultipartForm` ranges over the form's
     value map, so two rebuilds of a form with more than one field can order the parts
     differently, and the settled requirement says a body read before or after a form read returns
     the same bytes. The first successful read of a multipart body is therefore stored as the
     request body with `SwapBody`, as step 3 hands a buffered stream back, and every later reader,
     the handler included, reads those bytes. `SwapBody` replaces only the body buffer and keeps
     fasthttp's parsed form (`http.go`, `SwapBody`), so a handler that asks for the form gets the
     form fasthttp parsed, with its files, and pays no extra parse; `SetBody` was rejected because
     it drops that form. A body held as received bytes is told apart from a rebuild by how
     `BodyWriteTo` delivers it (step 6): a held body arrives in one write, a rebuild of a form with
     parts in several. A held multipart body is kept only when a read accepts it; a form fasthttp
     parsed on arrival is rebuilt and kept on its first read, whatever that read's limit. The
     swapped-in slice becomes the request's body buffer, so it is never the slice returned to the
     caller.
5. **A limit at the largest integer.** `BodyLimit` set to `math.MaxInt` is kept by `fiber.New`.
   Reading one byte past it would overflow, so the adapter reads up to the limit itself when it is
   already the largest value, as fiber's own buffering does.
6. **The caller's limit before any copy** (decided 2026-12-01, from the PR review). `Body(limit)`
   compares the length with the caller's limit before copying whenever the body is held as bytes:
   a body that is not multipart, a multipart body already rebuilt and kept, or a multipart body
   held as received and not yet kept (`DisablePreParseMultipartForm`, a chunked or buffered-stream
   body, a body a middleware set). The held length is measured by a `BodyWriteTo` probe that
   records the first write and copies nothing: fasthttp (v1.81.0, the pinned version) writes a
   held body in one `Write` of its own buffer, while a rebuild of a form with parts writes several
   times, so the probe stops it and the rebuild path runs. The probe ignores the declared length,
   so a forged, stale or missing `Content-Length` cannot mislead it, and it never touches a body
   stream. A form with no parts rebuilds in one write, always to the same bytes, so one rebuild
   per request still holds. A rebuild is written
   into a buffer sized from the declared length and handed to `SwapBody` as it is; the caller's
   copy is made only after the limit check passes. A refused read therefore copies nothing, as
   before this change, where `Body()`'s length was compared first. A held multipart body that a
   read accepts is kept in a buffer sized to the length the probe measured. A rebuild has no
   measured length, so its buffer's size is taken from the declared length, capped at the smaller
   of 64 MiB and `BodyLimit`, so a forged or stale `Content-Length` cannot make the adapter
   allocate more than the body can hold.

**Default and override.** As in D1. A consumer who accepts compressed request bodies decodes them
in a fiber middleware ahead of the chain, which then sees the decoded body.

**The form read.** `FormValue` reads the same body, so on a streamed body it buffers the stream
through the same bounded path first, and answers no form when that fails.

**Departure from the current fiber adapter.** A body sent with a `Content-Encoding` coding now
reaches the chain undecoded, so a chain endpoint that parses it refuses the request, as on net/http
and gin. A decoding failure no longer reaches the chain as a body made of error text.

### D6. A request's trailer section, through fiber's router

**Choice.** Accepted, not handled. fiber drops the trailer section and rebuilds `Cookie` in place:
- before any middleware runs, for announced trailer names or a buffered body; the chain adds no
  further change;
- when the body is read to its end, for a streamed chunked body with unannounced trailers. If a
  chain stage (a form or body read) is first to read it, the rebuild happens during the chain.

The rebuild is done by fiber's own body reader, which any reader of the body triggers, the handler
included; scrty cannot read the body without it. The fibersec documentation states both cases.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A chain stage reads a cookie, and the handler then reads the `Cookie` header | Handled, tested | The handler reads the lines exactly as sent, on all three adapters |
| A cookie value net/http refuses (bytes outside the cookie octet set, e.g. non-ASCII) | Handled, tested | Absent on every adapter |
| A quoted value | Handled, tested | Returned without the quotes, on every adapter |
| An empty cookie | Handled, tested | Present with an empty value, on every adapter |
| The same name on two lines, or twice on one line | Handled, tested | The first one the standard reader accepts wins, on every adapter: `a=1; a=2` reads `1`, and `a=é; a=2` reads `2` |
| No `Cookie` header | Handled, tested | Absent |
| A request without a raw header block (built in code) | Handled, tested | Read from what the header map holds, and the request is still unchanged |
| A framework middleware ahead of the chain rewrote the parsed cookies (fiber's `encryptcookie`) | Handled, tested | A chain stage reads the rewritten value, as today. The browser session cookie still reads the raw lines, as documented |
| The middleware already parsed the cookies, so the handler's `Cookie` header was rebuilt before the chain ran | Accepted: done by the consumer's middleware, not the chain | The chain's read changes nothing further, and reads the rebuilt line with the standard reader; what fasthttp already trimmed or dropped stays trimmed or dropped |
| A very large header | Accepted: bounded by the server's header-size limit, which fasthttp and fiber enforce before the chain | One copy of the `Cookie` lines and one standard-library parse per read; task 2.2 records the cost |
| More cookies than the standard reader's per-request cap | Handled, tested (task 2.1) | The standard reader's answer, on every adapter. fiber's default 4 KiB header buffer makes it reachable only when the consumer raises the buffer |
| A malformed pair: no `=`, space or tab after `=`, a quoted value after a space | Handled, tested (task 2.1) | The standard reader's answer, on every adapter |
| fiber's `DisableHeaderNormalizing` is on and the line arrives as `cookie:` or `COOKIE:` | Handled, tested (task 2.1) | Read through the fallback (D1 step 4), so the cookie is found as on net/http. Its value is the standard reader's answer over fasthttp's rebuilt line, so a malformed pair is answered as fasthttp kept it |
| A header read on an app with `DisableHeaderNormalizing`, or with trailer keys present when the chain runs | Handled, tested (task 2.5) | The same value fiber's `Get` answers; the chain's read changes nothing |
| A request with a trailer section, through fiber's router | Accepted (D6): fiber drops the section and rebuilds `Cookie`, before the chain or when the body is read to its end | The handler reads fasthttp's rebuilt `Cookie` line. For a streamed chunked body with unannounced trailers, a chain stage that reads the body triggers that rebuild |
| A consumer middleware leaves fasthttp's `DisableSpecialHeader` on for a received request | Accepted: neither fiber nor fasthttp's server leaves it on; `CopyTo` does not copy it | The header-copy path could answer `Host` or `Content-Type` where fiber's `Get` answers nothing |
| A body read on an app with `DisableHeaderNormalizing`, or of a request with a `Content-Encoding` field | Handled, tested (task 2.7) | The body as received; the handler reads the `Cookie` lines as sent |
| A body sent with a `Content-Encoding` coding | Handled, tested (task 2.7) | Returned undecoded, on every adapter; a chain endpoint that parses it refuses the request |
| A streamed body over `BodyLimit`, or a stream read error (a client hanging up mid-body) | Handled, tested (task 2.7) | `ErrRequestTooLarge` over the limit, a wrapped error otherwise; never error text as a body, and no later reader sees a partial body |
| `BodyLimit` zero or less with a streamed body | Accepted, untested: `fiber.New` replaces it with 4 MiB, so it cannot be reached through a fiber app; the adapter keeps a defensive fallback to `fiber.DefaultBodyLimit` so the read stays bounded | — |
| A multipart body on fiber's default config (`DisablePreParseMultipartForm` off, no streaming) | Accepted (D5 step 4) | The body rebuilt from fasthttp's parsed form; form values intact; chain and handler see the same bytes. `DisablePreParseMultipartForm` gives the bytes as sent (tested) |
| A form read (`FormValue`) on a streamed body, before or after a `Body` read | Handled, tested (task 2.7) | The form read buffers the stream through the same bounded path as `Body` (D5 step 3); a buffering failure gives no form, and a later `Body` read is refused as `Body` alone would be. A form read never reads past `BodyLimit` and never turns a failure into a body |
| A handler reads `c.Cookies` for a cookie the chain read, on input net/http and fasthttp parse differently (`a=é; a=2`, `a= "x"`, a pair without `=`) | Accepted: the chain follows net/http by decision (D1); fiber's own reader is the consumer's choice | The chain and the handler can read different values for that cookie. The fibersec documentation states it |
| A multipart body fasthttp parsed on arrival and cannot rebuild (a field value containing the boundary) | Handled, tested (task 2.7) | The body read is refused with fasthttp's write error, never error text as a body. A form read answers from fasthttp's parsed form, as the net/http adapter reads the same bytes |
| Two reads of a multipart body fasthttp parsed on arrival, with more than one field | Handled, tested (task 2.7) | The same bytes on every read, chain and handler: the first rebuild is kept as the body |
| A consumer's own code changes the request ahead of the chain so that a multipart rebuild fails and fasthttp holds no parsed form | Accepted, untested: not reachable from request bytes | The form read finds no posted form and answers from the query, as the settled precedence requirement says for an unparseable body |
| A multipart body over the settled 32 MiB form cap, measured as sent, on fiber's default config (`BodyLimit` above 32 MiB) | Handled, tested (task 2.7) | The form read answers from the query, as the net/http adapter does: the cap is measured on the declared `Content-Length` (the bytes as sent), not on fasthttp's rebuild; a chunked body is never pre-parsed, so its buffered length is the bytes as sent |
| A multipart body at or just under the cap as sent whose rebuild is over it (terse part headers) | Handled, tested (task 2.7) | The posted field, as the net/http adapter reads it: the rebuild's length is not checked when a length was declared |
| A chunked multipart body (no declared length) over the cap | Handled, tested (task 2.7) | The form read answers from the query, measured on the buffered length, which for a chunked body is the bytes as sent |
| A field read on a streamed body that is not a form (JSON, for example) | Handled, tested (task 2.7) | The form read checks the media type first and leaves the stream unbuffered; a later `Body` read buffers it |
| A streamed multipart body declaring a length over the cap | Handled, tested (task 2.7) | The form read answers from the query without buffering the stream; a later `Body` read still buffers it under `BodyLimit` |
| A middleware replaces the body (`SetBody`, as D5's decoding override does) and leaves the declared `Content-Length` stale | Handled, tested (task 2.9) | A held multipart body longer than the cap plus 2 MiB answers from the query, whatever length was declared. A smaller one behind a large stale length answers from the query too. The fibersec documentation tells such a middleware to update `Content-Length` |
| A replaced multipart body between the cap and the cap plus 2 MiB, behind a declared length under the cap | Accepted: the allowance that keeps the at-the-cap parity case; bounded at 2 MiB over the cap | The form is parsed, as a form at the cap would be |
| A form at the cap as sent with more than about 10,000 terse parts, whose rebuild grows past the cap plus 2 MiB | Accepted: not a realistic form; the safe outcome | The field is answered from the query, where the net/http adapter reads the posted value |
| A streamed URL-encoded body declaring a length over the 10 MiB cap | Handled, tested (task 2.9) | The form read answers from the query without buffering the stream; a later `Body` read still buffers it under `BodyLimit` |
| A held URL-encoded body behind a declared length over the 10 MiB cap (a middleware replaced the body and left the length stale) | Handled, tested (task 2.9) | The form read answers from the query, as the multipart branch does |
| A chunked URL-encoded body (no declared length) over the 10 MiB cap | Handled, tested (task 2.9) | The form read answers from the query, measured on the length held |
| A forged or stale large `Content-Length` on a multipart body that is rebuilt | Handled, tested (task 2.8) | A held body is kept in a buffer sized to its measured length; a rebuild's buffer is pre-sized from the declared length, capped at the smaller of 64 MiB and `BodyLimit` |
| A body longer than the caller's limit (a 4 MiB POST to an endpoint that reads 4 KiB) | Handled, tested (task 2.8) | Refused with `ErrRequestTooLarge` before any copy of the body is made, multipart bodies held as received included; a multipart body fiber parsed on arrival is rebuilt once (as any read would) and kept, with no extra copy |
| A held multipart body longer than `BodyLimit` (a middleware set it with `SetBody`, which fiber's limit does not bound) is read within the caller's limit | Accepted: the bytes are already in memory; keeping them costs one copy of the same size, once per request | The read is accepted and the body kept, as any held body within the caller's limit |
| A future fasthttp writes a held body in more than one `Write` | Handled; detected by the task 2.8 allocation rows | The probe classes the body as a rebuild and the keep path runs: the read stays correct and only the refused read's copy returns. The 2.8 allocation rows fail, which flags the change on a dependency bump |
| A body set with `SetBodyRaw` is refused, then something ahead of the handler parses fasthttp's multipart form, then the body is read | Accepted: the chain never triggers that parse on this path; a consumer setting a raw body and parsing the form owns the difference | The later read returns the rebuild of the parsed form, not the raw bytes |
| A multipart body is kept in memory for the rest of the request after the first read (one rebuild per request) | Accepted: bounded by `BodyLimit`; one 30 MiB upload measured about 110 MiB allocated against about 165 MiB for fasthttp's own rebuild on each read | The rebuilt bytes, file parts included, stay as the request body until the request ends |
| A consumer's own code calls `SetBodyRaw` and then parses a multipart form, ahead of the chain | Accepted: fasthttp's `Body()` then returns the raw bytes while `BodyWriteTo` rebuilds the parsed form; a consumer setting both owns the difference | The chain's body read returns the rebuild of the parsed form, kept once per request, not the raw bytes the consumer set |
| `BodyLimit` set to `math.MaxInt` with a streamed body | Handled, tested (task 2.7) | The body is read whole, as within any other limit |
| A handler's own body read after a stream failure that is not over the limit (a client hang-up) | Accepted: fiber's own behaviour, the same without the chain; the client is gone | The handler's `c.Body()` answers fiber's error text |
| A handler reads the body after the chain refused a streamed body over `BodyLimit` | Handled, tested (task 2.7) | fiber's 413 handling, because the failed stream carries fasthttp's `ErrBodyTooLarge` too |
| A streamed body whose trailer section has more names than fiber allows | Accepted: fiber's `ErrRequestHeaderFieldsTooLarge` arrives wrapped, and the chain answers with its generic failure status rather than 431 | A refused request with the chain's status |
| A header read names a field in the trailer section | Handled, tested (task 2.5) | Absent, as fiber's `Get` answers |
| Under `DisableHeaderNormalizing`, one request carries both a `cookie:` and a `Cookie:` line | Accepted: needs a non-default setting and two spellings of one field in one request; handling it would cost a header copy on every cookie read of such a request | `PeekAll` finds the `Cookie:` line, so a cookie on the `cookie:` line reads as absent, where net/http reads it. The fibersec documentation states it |
| A middleware removed every cookie, and `PeekAll` finds none | Handled, tested (task 2.3) | Absent: the fallback's copy carries the parsed, empty state |
| `PeekAll` returns a buffer the next `Peek*` call reuses | Handled | The lines are copied out before anything else runs. A consumer slice taken from an earlier `PeekAll` was already invalid under fasthttp's contract |
| A control byte in a cookie value | Accepted: unreachable | Both servers reject the request before any handler runs |
| `HeaderValues("Cookie")` after a caller removes `Cookie` with `DelHeaders` | Accepted: unreachable through the chain | Returns the removed lines. The fiber package documentation states it |
| A consumer interceptor relied on fiber reporting an empty cookie as absent | Accepted: the change aligns fiber with net/http and gin | That interceptor now sees the empty cookie as present, as it already did on net/http and gin. The changelog and package documentation state the change |
| A value the library itself issues is non-ASCII, so it would now read as absent | Handled, tested (task 1.2) | A test pins every library-issued cookie to the cookie octet set, before the parsing change lands |

## Risks / Trade-offs

- [The 2 MiB allowance on a held multipart body lets a replaced body exceed the cap by up to 2 MiB
  before the form read refuses it] → It is what keeps a form at the cap as sent answered as on
  net/http when fasthttp's rebuild grows it; the documentation asks a body-replacing middleware to
  update `Content-Length`, which closes the window.

- [An application on fiber that stored non-ASCII cookie values and read them through the chain's
  request abstraction now reads them as absent] → This matches net/http and gin, and RFC 6265's
  cookie-octet grammar. It is stated in the changelog. A consumer who needs such values reads
  `HeaderValues("Cookie")` themselves.
- [A copy of the `Cookie` lines and a standard-library parse per cookie read: about 0.5 µs on a
  typical request in the planning measurement, and a few small allocations] → It applies only to
  requests that read a cookie, and those are OIDC and magic link, already the costliest paths. Task
  2.2 measures the final read.
- [A request with no `Cookie` line, or a line in a non-canonical case under
  `DisableHeaderNormalizing`, pays one header copy on top of the cookie read; a missing name on a
  present line does not] → The same pooled copy `DelHeaders` uses: +134 ns with no `Cookie` line,
  +592 ns for a `cookie:` line.
- [Every header read on an app with `DisableHeaderNormalizing` pays one header copy] → Only that
  configuration: +124 ns, 16 B, cheaper than fiber's own walk; the default path is unchanged.
- [A fiber application that relied on the chain decoding a compressed request body] → It now sees
  the body undecoded and the request is refused, as on net/http and gin. The changelog states it,
  with the override (decode in a middleware ahead of the chain).
- [On a request whose cookies a middleware already parsed, the read sees fasthttp's rebuilt line,
  so parity holds only for what fasthttp kept] → That rebuild is done by the consumer's own
  middleware before the chain runs; the chain adds no further change.

## Migration Plan

Behaviour changes on fiber only, as listed. This is a pre-1.0 change, recorded in the changelog.
Rollback is reverting the adapter change.

## References

### Researched (accessed 2026-11-30 and 2026-12-01)

**D1, D2 and D3 (cookie read: mechanism, empty cookie, which lines a read sees)**
- [fasthttp v1.81.0 `header.go`](https://github.com/valyala/fasthttp/blob/v1.81.0/header.go), the
  version the module pins, read from the module cache (v1.79.0, used for the planning measurement,
  has the same code at different lines). `RequestHeader.Cookie` calls `collectCookies`, which parses
  the `Cookie` lines into the cookie list and takes them out of the header map. `RequestHeader.PeekAll`
  (`header.go:2707-2745`) never collects: for `Cookie` it returns the stored lines while
  `cookiesCollected` is false, and a line rebuilt from the cookie list once it is true. It matches
  the key exactly, while `collectCookies` (`header.go:4191`) ignores case, which is why D1 has a
  fallback. No exported accessor reports the normalizing setting or `cookiesCollected`.
- [gofiber/fiber v3.7.0 `ctx.go`](https://github.com/gofiber/fiber/blob/v3.7.0/ctx.go), read from
  the module cache. `Ctx.Cookies` delegates to the request's cookie read.
- [gofiber/fiber v3.7.0 `middleware/encryptcookie`](https://github.com/gofiber/fiber/tree/v3.7.0/middleware/encryptcookie),
  read from the module cache. It decrypts by rewriting the parsed request cookies, which is why D1
  reads `PeekAll` and not the raw header block.
- The planning benchmark and fidelity comparison in D1 ran in a throwaway module, not in the
  repository. The five-input disagreement table comes from a probe run against the built
  header-copy read. All figures are from one machine on that date and drift with versions.

**D4 (header read)**
- [gofiber/fiber v3.7.0 `internal/fieldname`](https://github.com/gofiber/fiber/tree/v3.7.0/internal/fieldname),
  read from the module cache. `First` and `Lines` take the keyed lookup only with normalizing on and
  no trailer section (`HasTrailers`), and otherwise walk with `VisitAll`; `InTrailer` makes a
  trailer-section name absent. fasthttp's `All` (`header.go:1855`) calls `collectCookies`, and
  `PeekTrailerKeys` (`header.go:2875`) parses nothing.

**D5 (body read)**
- [gofiber/fiber v3.7.0 `req.go` and `helpers.go`](https://github.com/gofiber/fiber/blob/v3.7.0/req.go),
  read from the module cache. `Body()` (`req.go:189`) reads `Content-Encoding` through
  `lookupJoinedRequestHeader` (`helpers.go:567`, `VisitAll`), decodes, and on failure writes a
  status and returns the error text; `BodyRaw()` (`req.go:125`) and `getBody` (`req.go:1865`)
  buffer a stream under `BodyLimit`, decode nothing, and return the error text on failure.
- [gofiber/fiber v3.7.0 `app.go`](https://github.com/gofiber/fiber/blob/v3.7.0/app.go), read from
  the module cache: `New` replaces a `BodyLimit` of zero or less with the 4 MiB default
  (`app.go:782`), and forces multipart pre-parsing off when streaming (`app.go:1691`).
- [fasthttp v1.81.0 `http.go`](https://github.com/valyala/fasthttp/blob/v1.81.0/http.go), read from
  the module cache: the server pre-parses a multipart form and rebuilds the body from it
  (`http.go:1765`, `:1067`); `SwapBody` drains a stream and turns a read error into text
  (`http.go:1032`), and otherwise replaces only the body buffer, keeping the parsed form;
  `BodyWriteTo` (`http.go:880`) makes `Body()`'s choice through `onlyMultipartForm`
  (`http.go:2217`) but returns `WriteMultipartForm`'s error (`http.go:1490`, which ranges over the
  form's value map) instead of text; `MultipartFormWithLimit` (`http.go:1307`) returns a held form
  before any parsing; `SetBody` drops the parsed form through `RemoveMultipartFormFiles`.

**D6 (trailer section)**
- [gofiber/fiber v3.7.0 `router.go`](https://github.com/gofiber/fiber/blob/v3.7.0/router.go), read
  from the module cache, lines 1023, 1071 and 1110: the trailer section is dropped before middleware,
  or wrapped and cleared at the end of a streamed body.

### Primary documentation

- [Go `net/http` `Request.Cookie`](https://pkg.go.dev/net/http#Request.Cookie): the reader the
  net/http adapter uses, and the one D1 applies on fiber.
- [RFC 6265 §4.2.1 and §5.4](https://www.rfc-editor.org/rfc/rfc6265): the `Cookie` request header
  and its cookie-octet grammar, which net/http's reader enforces.

### Project

Parity is reasoned from scrty's own settled `framework-adapters` spec, its form-field precedence
requirement in particular. The rest rests on the `DelHeaders` fix that landed with #185.
