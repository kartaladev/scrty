# Design

## Context

See proposal.md for why. The facts below shape how it is done.

- **How fiber reads a cookie today.** The fiber adapter's `Cookie(name)` calls fiber's
  `Ctx.Cookies`. That calls fasthttp v1.79.0's `RequestHeader.Cookie`, which runs
  `collectCookies` (`header.go:4071`). `collectCookies` parses every `Cookie` line into the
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
- **The established design has no fiber adapter**, so it sets no default here.

## Goals / Non-Goals

**Goals:**
- A cookie read on fiber returns what the net/http adapter returns for the same lines.
- A stage on fiber still reads what a framework middleware ahead of the chain rewrote, as today.
- A cookie read changes nothing in the request, on any adapter.

**Non-Goals:**
- Changing how the net/http or gin adapters read cookies.
- Changing how the browser session cookie is parsed. It already reads raw lines with its own rules.
- Making header removal keep the order of repeated lines. That is a documented fasthttp limit
  (#185).

## Decisions

### D1. Read from a copy of the parsed header, then apply net/http's value rules

**Choice (decided with the user, 2026-11-30, after measurement).**
1. The fiber adapter copies the request's header into a pooled scratch header (`CopyTo`, as
   `DelHeaders` already does).
2. It reads the cookie from the copy with fasthttp's reader. fasthttp's parse runs on the copy, so
   the request is never changed.
3. A value that the standard library's cookie-value rules refuse, the rules `http.Request.Cookie`
   and `http.Cookie.Valid` apply, is reported absent.

**Default.** This is the only behaviour. It is not configurable.

**Override.** None, because this is the adapter's fidelity guarantee, not a policy. A consumer who
wants other semantics reads `HeaderValues("Cookie")`, the raw lines, or supplies their own adapter.

**Why the copy, not the raw lines: middleware rewrites.** fiber's `encryptcookie` middleware
(v3.7.0, `encryptcookie.go:103-158`) decrypts request cookies by rewriting fasthttp's parsed
cookies. The raw lines keep the ciphertext.
- **A raw-line read would break those apps.** The OIDC and magic-link stages, which work today
  behind `encryptcookie`, would read the ciphertext and fail. Every such application would have to
  list those cookie names in the middleware's exceptions.
- **The copy holds the rewritten cookies,** so those stages keep reading what they read today.
- **The browser session cookie is unchanged.** It reads the raw lines on purpose, because a session
  presented twice or quoted is refused as sent. Its documentation already names `encryptcookie`.

**Why the value check: parity.** Without it, fiber returns values net/http refuses (`a=é`), so a
chain stage sees input on fiber that it never sees on net/http or gin. With it, fiber agrees with
the net/http adapter on every input the measurement covered.

**Measured on 2026-11-30.** The run used fiber v3.7.0, fasthttp v1.79.0 and Go 1.27.4, on an Apple
M4 Pro. It took the median of 10 runs with benchstat. Each iteration re-read the request from raw
bytes, and the cost of that parse alone is subtracted. Three candidates were measured:

| Case | Copy (chosen; the value check is not included) | Raw lines + standard reader | Current (mutates) |
|---|---|---|---|
| Typical: 15 headers, 5 cookies, one read | +232 ns, 16 B, 1 alloc | +543 ns, 352 B, 4 allocs | +126 ns, 0 B |
| Heavy: 40 headers, 30 cookies, two reads | +4.70 µs, 160 B, 2 allocs | +3.93 µs, 6.1 KiB, 8 allocs | +2.09 µs, 0 B |
| Absent cookie | +213 ns, 0 B | +504 ns, 160 B, 3 allocs | +115 ns, 0 B |

The value check is one pass over the value's bytes, and was not part of the measured candidate.
Task 2.2 benchmarks the final read, so the cost is measured rather than assumed.

The fidelity comparison ran 14 inputs through each candidate and through the net/http adapter:
- **No changes to the request.** Neither replacement changed the request. The current read changed
  the handler's `Cookie` header on 7 of them.
- **Disagreements.** The copy disagreed with the net/http adapter only on non-ASCII values, which
  the value check closes.
- **Control bytes.** A value with a control byte (`\x01`) is rejected by both servers before any
  handler runs.

Measurement limit: these are microbenchmarks on one machine, not end-to-end latency.

**Alternatives considered.**
- *Parse the raw `Cookie` lines with the standard library's reader*: the first choice from the
  measurement, then rejected when planning found the middleware-rewrite case above. It is exact
  parity by construction, but it breaks `encryptcookie` apps.
- *Copy without the value check*: rejected. It keeps fiber's divergence on values net/http refuses.
- *Keep the current read*: rejected. It is the defect.

### D2. An empty cookie is present

**Choice.** `Cookie(name)` reports a cookie sent with an empty value (`a=`) as present, with an
empty value. That is what the standard reader and the net/http adapter answer.

**Departure from the current fiber adapter.** It reported an empty cookie as absent, because fiber
answered `""` for both. The fiber package documented that as a known limitation. The limitation and
its documentation are removed.

**Default and override.** As in D1.

### D3. Which `Cookie` lines a read sees

**Choice.** A cookie read sees what fasthttp's parsed header holds when the read runs. That is the
lines as received, unless a framework middleware ahead of the chain rewrote them. A request built
in code, with no raw header block, is read the same way, because the copy holds whatever the header
map holds.

`HeaderValues("Cookie")` keeps reading the raw lines, unchanged, and the browser session cookie
keeps relying on that.

**`HeaderValues("Cookie")` after a removal.** If a caller removes `Cookie` through `DelHeaders`, the
raw block still holds the removed lines. The chain never removes `Cookie`: the test realm reserves
the name, and the trusted-proxy stage removes only forwarded names. So this cannot be reached
through the chain. The fiber package documentation states it, and nothing else changes.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| A chain stage reads a cookie, and the handler then reads the `Cookie` header | Handled, tested | The handler reads the lines exactly as sent, on all three adapters |
| A cookie value net/http refuses (bytes outside the cookie octet set, e.g. non-ASCII) | Handled, tested | Absent on every adapter |
| A quoted value | Handled, tested | Returned without the quotes, on every adapter |
| An empty cookie | Handled, tested | Present with an empty value, on every adapter |
| The same name on two lines, or twice on one line | Handled, tested | The first one sent wins, on every adapter |
| No `Cookie` header | Handled, tested | Absent |
| A request without a raw header block (built in code) | Handled, tested | Read from what the header map holds, and the request is still unchanged |
| A framework middleware ahead of the chain rewrote the parsed cookies (fiber's `encryptcookie`) | Handled, tested | A chain stage reads the rewritten value, as today. The browser session cookie still reads the raw lines, as documented |
| The middleware already parsed the cookies, so the handler's `Cookie` header was rebuilt before the chain ran | Accepted: done by the consumer's middleware, not the chain | The chain's read changes nothing further |
| A very large header | Accepted: bounded by the server's header-size limit, which fasthttp and fiber enforce before the chain | One pooled copy of the header per read, about 4.7 µs for two reads on a 40-header, 30-cookie request |
| A control byte in a cookie value | Accepted: unreachable | Both servers reject the request before any handler runs |
| `HeaderValues("Cookie")` after a caller removes `Cookie` with `DelHeaders` | Accepted: unreachable through the chain | Returns the removed lines. The fiber package documentation states it |
| A consumer interceptor relied on fiber reporting an empty cookie as absent | Accepted: the change aligns fiber with net/http and gin | That interceptor now sees the empty cookie as present, as it already did on net/http and gin. The changelog and package documentation state the change |
| A value the library itself issues is non-ASCII, so it would now read as absent | Handled, tested (task 1.2) | A test pins every library-issued cookie to the cookie octet set, before the parsing change lands |

## Risks / Trade-offs

- [An application on fiber that stored non-ASCII cookie values and read them through the chain's
  request abstraction now reads them as absent] → This matches net/http and gin, and RFC 6265's
  cookie-octet grammar. It is stated in the changelog. A consumer who needs such values reads
  `HeaderValues("Cookie")` themselves.
- [A header copy per cookie read: about 0.1 µs more than today on a typical request, and about 2.6 µs
  more on a large one] → It applies only to requests that read a cookie, and those are OIDC and magic
  link, already the costliest paths. Task 2.2 measures the final read.
- [The value check is a re-implementation of the standard library's rule, so it could drift from
  net/http] → It delegates to the standard library where the library exposes the rule
  (`http.Cookie.Valid`). The cross-adapter table (2.1) and the conformance scenarios (3.1) pin
  parity.

## Migration Plan

Behaviour changes on fiber only, as listed. This is a pre-1.0 change, recorded in the changelog.
Rollback is reverting the adapter change.

## References

### Researched (accessed 2026-11-30)

**D1 and D3 (mechanism and choice)**
- [fasthttp v1.79.0 `header.go`](https://github.com/valyala/fasthttp/blob/v1.79.0/header.go), read
  from the module cache. `RequestHeader.Cookie` calls `collectCookies`, which parses the `Cookie`
  lines into the cookie list and takes them out of the header map. `CopyTo` deep-copies the header.
- [gofiber/fiber v3.7.0 `ctx.go`](https://github.com/gofiber/fiber/blob/v3.7.0/ctx.go), read from
  the module cache. `Ctx.Cookies` delegates to the request's cookie read.
- [gofiber/fiber v3.7.0 `middleware/encryptcookie`](https://github.com/gofiber/fiber/tree/v3.7.0/middleware/encryptcookie),
  read from the module cache. It decrypts by rewriting the parsed request cookies, which is the
  reason for the copy in D1.
- The benchmark and fidelity comparison in D1 ran in a throwaway module, not in the repository. Its
  figures are from one machine on that date and drift with versions.

### Primary documentation

- [Go `net/http` `Request.Cookie`](https://pkg.go.dev/net/http#Request.Cookie) and
  [`Cookie.Valid`](https://pkg.go.dev/net/http#Cookie.Valid): the reader the net/http adapter uses,
  and the value rules D1 applies.
- [RFC 6265 §4.2.1 and §5.4](https://www.rfc-editor.org/rfc/rfc6265): the `Cookie` request header
  and its cookie-octet grammar, which net/http's reader enforces.

### Project

Parity is reasoned from scrty's own settled `framework-adapters` spec, its form-field precedence
requirement in particular. The rest rests on the `DelHeaders` fix that landed with #185.
