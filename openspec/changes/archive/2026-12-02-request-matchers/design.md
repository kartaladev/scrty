# Design

## Context

See proposal.md for the motivation. The current state:

- **Requests are selected in two places**, both through a bare `func(Request) bool`:
  - centralized authorization rules (`authorize.Rule[Request].Match`, given to
    `EnableAuthorization`);
  - header profiles (`WithHeaderProfile(profile, matcher RouteMatcher)`).

  `authorize` is generic over the request type, so it cannot name an `httpsec` type.
- **`RouteMatcher` and `PathPrefix` shipped in v0.7.0** (`httpsec/headers.go`). `PathPrefix`
  matches whole segments, and quietly reads a prefix without a leading `/` as if it had one.
  Besides the header-profile tests, `ginsec` and `fibersec` use it in authorization rules
  (`pathdiff_test.go`).
- **The established design had the same shape.** Its matcher type had `And` and `Or`, an Ant-style
  `AntPath` glob compiled to a regular expression, a byte-wise (not segment-wise) `PathPrefix`, and
  `AnyRequest`. It had no method, host or header matcher, and no `Not`. Where this design departs
  from it, the decision says so.
- **What `Request` already guarantees.** `Request.Path` is decoded. The chain refuses `.` and `..`
  segments (as sent and decoded) before any interceptor or rule runs. `Host` and `Secure` are the
  resolved answers under `EnableTrustedProxies` and `WithHTTPSDeployment`. `HeaderValues` returns
  every line.

## Goals / Non-Goals

**Goals:**

- One matcher type, used unchanged by authorization rules, header profiles and the consumer's own
  code.
- Built-ins whose edge cases (segment boundaries, `HEAD`, letter case, ports) are decided once,
  documented and tested.
- A wiring mistake fails at startup, never as a rule that silently stops covering its routes.

**Non-Goals:**

- **Matching what a particular router would route.** Matchers judge the request as the chain sees
  it. Framework routing differences stay documented caveats (D5).
- **Regular-expression or partial-segment globs.** A consumer who needs one writes a predicate
  (D7).
- **Changing `authorize.Rule`'s field type.** It stays `func(R) bool`. A `RequestMatcher` is
  assignable to it.
- **Matchers over the body, form, cookies or query.** Reading the body inside a matcher would
  buffer it on every request. Cookies and the query are consumer predicates if wanted.

## Decisions

### D1. One type, `RequestMatcher`. `RouteMatcher` and `PathPrefix` are removed

**Choice (decided with the user, 2026-12-01).**

- **The type.** `type RequestMatcher func(r Request) bool` lives in `httpsec/request_matcher.go`.
- **Removals.** `RouteMatcher` and `PathPrefix` are removed outright (pre-1.0, a recorded break).
  `RequestWithPathPrefix` replaces `PathPrefix`.
- **Header profiles.** `WithHeaderProfile` takes `matcher RequestMatcher`.

**Why this name.** Most built-ins (method, host, header, scheme) select requests, not routes. It
also says what it reads.

**Why it fits both sites.**

- **Authorization rules.** A named func type is assignable to the unnamed `func(Request) bool`
  field of `authorize.Rule[Request]`, so `Match: httpsec.RequestWithPath("/x")` compiles with no
  conversion.
- **Header profiles.** A function literal still converts implicitly to `RequestMatcher`.

**Alternatives.**

- **A deprecated alias** `type RouteMatcher = RequestMatcher`. It would keep v0.7.0 code
  compiling, but the user chose one name now.
- **An interface `Matches(Request) bool`.** It would make consumer predicates need a wrapper type,
  and would not be assignable to `authorize.Rule.Match`.

**Default.** No matcher is applied anywhere unless the consumer passes one.

**Override.** Any `func(Request) bool` is a matcher.

### D2. Composition: `And`, `Or`, `Not`, binary and short-circuit

- **Signatures.** All three take a value receiver:
  - `func (m RequestMatcher) And(other RequestMatcher) RequestMatcher`
  - `Or`, with the same shape;
  - `func (m RequestMatcher) Not() RequestMatcher`.
- **Evaluation.** Operands are evaluated left to right with Go's `&&` and `||` short-circuit. The
  order is observable, because a consumer predicate may be costly or count calls.
- **Immutability.** Composition captures the operand values. Nothing about a built matcher can
  change afterwards.
- **Departures from the established design.**
  - `Not` is added. The user chose it, and without it a negation is a hand-written closure.
  - A nil operand is refused at composition time (D3), where the established design took it and
    panicked on the first request it matched.

**Alternative.** Variadic `And(others ...RequestMatcher)`. Rejected to keep the user's binary
shape: chaining covers n operands, and a zero-argument call would need a meaning of its own.

**Default / override.** These are combinators, not policy. A consumer composes however they like,
or writes one predicate.

### D3. A wiring mistake panics when the matcher is built, with an `ErrConfig` error

**Choice (decided with the user, 2026-12-01).**

- **When it panics.** These calls panic synchronously:
  - every built-in given a refused argument;
  - `And` or `Or` with a nil operand;
  - `And`, `Or` or `Not` on a nil receiver.
- **The panic value.** It is `newConfigError(...)`, so `errors.Is(v, httpsec.ErrConfig)` holds for
  a recovered value. The message names the function and the mistake, for example
  `RequestWithMethod was given no method`.
- **Option checks are unchanged.**
  - `WithHeaderProfile(…, nil)` still returns a construction error.
  - `authorize.NewRules` still refuses a rule with a nil `Match`.

**Why a panic and not an error return.** A matcher is a value used inside other expressions, so it
cannot carry an error. The other choices are both silent:

- **"Match nothing."** In a deny-by-default rule set, a protect rule that matches nothing lets its
  routes fall through to a later rule, possibly the trailing `PermitAll`.
- **"Match everything."** This over-applies a permit.

Matchers are built while wiring, so the panic happens at startup, before traffic. That is the
same moment `New` would refuse a bad option.

**Precedent.** `net/http`'s `ServeMux.Handle` panics on an invalid pattern, and
`regexp.MustCompile` panics on an invalid expression.

**Override.** None, because the outcome is a wiring mistake, not a policy. A consumer who builds
matchers from runtime input validates the input first, or recovers and checks for `ErrConfig`.

**Library-design line.** This departs from "construction errors are returned". It is recorded here
because the API shape makes a returned error impossible, and godoc on each built-in states
"panics if …".

### D4. Method matching: exact, case-sensitive, and `GET` also matches `HEAD`

- **The matcher.** `RequestWithMethod(methods ...string)` matches when `Request.Method()` equals
  one of the names, byte for byte (RFC 9110 §9.1: methods are case-sensitive). When `GET` is among
  the names, `HEAD` also matches.
- **Refused at build:**
  - no names;
  - an empty name;
  - a name with any character outside the RFC 9110 `token` set.
- **Defensive copy.** The names are copied, so a caller who reuses their slice cannot change the
  matcher.

**Why `GET` implies `HEAD`.** `net/http`'s `ServeMux` answers `HEAD` from a `GET` pattern
(verified in `go doc net/http.ServeMux`, Go 1.27). Rules written for `GET` without `HEAD` fail in
opposite directions:

- **A protect rule leaks.** With a protect rule on `GET /reports` and a trailing `PermitAll`, a
  `HEAD /reports` request reaches the handler unchecked. The handler runs, and its status and
  headers are returned.
- **A permit rule fails closed.** A `GET`-only permit fails closed for `HEAD`, which is safe but
  surprising.

Matching `HEAD` too makes both rules cover what the router serves. For a header profile it gives
`HEAD` the same headers as `GET`, which is what the representation should carry.

**Default.** `GET` covers `HEAD`.

**Override.** A consumer predicate `func(r Request) bool { return r.Method() == http.MethodGet }`.
No option is added, because a function is the override.

### D5. Path matchers read the decoded `Request.Path`, case-sensitively

**The rules.** Every path matcher compares against `Request.Path()`:

- the comparison is byte-exact and case-sensitive;
- the arguments are written decoded (`/café`, not `/caf%C3%A9`).

**Refused at build:**

- an argument that is empty;
- an argument that does not start with `/`;
- an argument that holds a `.` or `..` segment, which can never match, since the chain refuses
  such paths;
- an argument that holds an empty segment (`//`, including a prefix ending in `//`), which can
  never match either, since the chain refuses such paths (D13). A prefix's single trailing `/`
  is not an empty segment (D6).

This is a departure from today's `PathPrefix`, which read `api` as `/api`. A relative argument is
more often a typo than intent, and D3 refuses rather than guesses.

**Why decoded, not `EscapedPath`.** The main use is protecting routes. Under the escaped spelling,
`/ad%6Din` would miss a rule on `/admin` while every router in scope serves `/admin`. That makes
the escaped spelling an under-match, which is a bypass. The decoded spelling is also what today's
`PathPrefix`, the `EnableAuthorization` godoc and the established design use.

The CSRF exemption reads `EscapedPath` for the opposite reason: an exemption must under-match.
Exemptions keep their own syntax and are not built from matchers.

**Known divergences.** These are accepted and documented, and listed under Failure modes:

- fiber routes letter case and a trailing slash to one handler by default;
- an encoded slash (`%2F`) decodes to a separator here, while `ServeMux` keeps it inside one
  segment.

The godoc says a protect rule should use a prefix or `**` where these differ, and the
`pathdiff_test.go` suites gain cases that pin them (task 4.3).

**Default.** Case-sensitive decoded comparison.

**Override.** A consumer predicate, for example one using `strings.EqualFold` or `EscapedPath`.

### D6. Prefix: whole segments, trailing slash ignored

`RequestWithPathPrefix(prefix)` strips trailing `/` from the prefix. The result `base` matches when
any of these holds:

- `base` is empty, which happens when the prefix was `/`;
- `path == base`;
- `path` has the prefix `base + "/"`.

This is today's `PathPrefix` without the leading-slash repair. The established design's byte-wise
prefix let `/api` select `/apix`. scrty's segment rule is already settled in `security-headers`
and is kept.

### D7. Pattern: whole-segment `*` and `**` only

**Syntax.** `RequestWithPathPattern(pattern)` splits the pattern on `/` at build time. Each
segment is one of:

- a literal;
- `*`, exactly one non-empty segment;
- `**`, zero or more segments, of any content including empty.

**Refused at build:**

- `*` inside a segment (`*.pdf`), or `***`;
- an empty interior segment (`/a//b`);
- the general path-argument refusals (D5).

A trailing empty segment (`/api/`) is a literal that matches only a trailing slash.

**Matching.**

- **Algorithm.** It walks the path without splitting it, using the classic single-backtrack
  wildcard algorithm over segments.
- **Bounds.** No recursion, worst case O(path segments × pattern segments), and no allocation per
  request.
- **Consecutive `**`.** They are collapsed at build time.

**Departure from the established design.** It compiled Ant globs to a regular expression, and
allowed `*` inside a segment. This design matches whole segments only:

- **The same vocabulary as scrty's CSRF exemption patterns.** One rule for `*` across the library.
- **No escaping pitfalls.** Nothing is compiled to a regular expression, so there is no
  `QuoteMeta` to get wrong.
- **No ambiguity.** It avoids questions such as whether `/a*` can match `/a/b`.

**Override.** A consumer predicate with `regexp` or `path.Match`.

### D8. Host: case-insensitive, trailing dot ignored, port only when given

**Building `RequestWithHost(host)`.**

- **Parsing.** `net.SplitHostPort` runs when the argument has a port, which handles bracketed IPv6.
- **Normalising.** The host is lowercased and one trailing `.` is dropped.
- **Refused at build:** an empty argument, or one holding `/`, `@`, `://`, whitespace or a control
  character. Also refused, because none can ever equal a resolved host: an empty, non-numeric or
  out-of-range port, a missing name or a bare `.`, an unbracketed IPv6 address, and an unclosed
  bracket.

**Matching.** The matcher normalises `Request.Host()` the same way, then:

- with no port in the argument, it ignores the request's port;
- with one, it requires the same port.

The request side is matched without allocating: `strings.EqualFold` on substrings.

**Security caveat (godoc).** `Host` is client-controlled unless the server or a trusted proxy pins
it. A rule that protects by host is only as strong as that pinning. A rule that permits by host
can be reached by any client that sends the header.

### D9. Header: any line equal to the value

`RequestWithHeader(name, value)` matches when any element of `Request.HeaderValues(name)` equals
`value` byte for byte.

- **The name** is compared case-insensitively, by the adapter.
- **Lists are not split.** A comma-separated line is one value: `Accept: a, b` does not equal `a`.
  A consumer predicate splits if needed.
- **Refused at build:** a name that is not a token, or a value holding a control character (CR,
  LF, NUL and the rest of the control range), which no received line can hold.
- **An empty value is allowed.** It matches a header sent empty.

### D10. `SecureRequest` and `AnyRequest`

- **`SecureRequest()`** returns `Request.Secure()`, the chain's resolved scheme (see Context).
- **`AnyRequest()`** returns true for every request. It is the trailing-rule matcher, kept from the
  established design.

**Naming.** Both are adjectival, so they read as `AnyRequest()` and `SecureRequest()`, beside the
`RequestWith…` family the user chose.

### D11. Built-ins read only method, path, host, scheme and headers

No built-in reads `Body`, `FormValue`, `Cookie` or the query, and none holds mutable state. So any
composition of built-ins is safe for concurrent use, and its cost is independent of the request
body. The godoc of `RequestMatcher` says a consumer predicate that reads the body buffers it on
every request it judges.

### D12. Where it lives and what else changes

- **New code.**
  - `httpsec/request_matcher.go`: the type, the combinators and the built-ins.
  - `httpsec/request_matcher_test.go`: external `httpsec_test`, table tests over
    `httpsec.NewHTTPRequest`.
- **`headers.go`.** `RouteMatcher` and `PathPrefix` are removed, and `WithHeaderProfile` and
  `routedProfile` take `RequestMatcher`.
- **Callers migrated to `RequestWithPathPrefix`.**
  - `headers_test.go`, `headers_edit_test.go`, `test/httpsecconformance/headers_scenarios.go`.
  - `ginsec`'s and `fibersec`'s `pathdiff_test.go`. The `headers_test.go` case
    `PathPrefix("api")` changes to assert the panic instead (D5).
- **Docs.**
  - The `EnableAuthorization` godoc and `doc.go` point at the built-ins.
  - `README.md` changes its two `PathPrefix` examples and adds a short matcher section.
  - `CHANGELOG.md` gets an *Added* entry and a *Changed* entry for the break.

### D13. The chain refuses empty path segments

**Choice.**

- **What is refused.** Before any interceptor, the chain refuses with 400 (`ErrMalformedRequest`) a request whose path holds `//`, read as sent or decoded once. The check sits next to the existing dot-segment check in `httpsec/path_canonical.go`, and has no option to turn it off.
- **What is allowed.** A single trailing slash and `/` are not refused.

**Why.**

- An audit of v0.7.0 reported this gap, and it was reproduced in a disposable export (`TestF8_GinAndServeMux_DenyListBypass`). With gin's `RemoveExtraSlash` on, `GET //admin/users` reached the `/admin/users` handler, while a rule denying `/admin` saw `//admin/users`.
- Matchers judge the path as sent (D5), so they cannot fix this themselves.
- Refusing is the one rule that holds for every router and every rule a consumer writes.
- No mainstream router gives `//` a meaning of its own. `ServeMux` redirects it, and gin and fiber without that option answer 404.

**Consequences.** Measured by overlaying the refusal on `main` and running the suites:

- **Tests that pinned `//` behaviour and change to expect 400 or lose their row:**
  - `TestChain_RefusesDotSegments/repeated_slashes`
  - `TestResourceServer_Routing` (repeated slashes)
  - `TestCSRF_Exemptions/a_wildcard_does_not_match_an_empty_segment`
  - `TestRecoveryCooldown_Matching` (three rows)
  - `TestMFAVerify/an_empty_segment_before_the_method`
  - `TestBasePath_ResolvesCoreEndpoints` (seven "trailing slash" rows)
  - `TestSessionCookie_ProviderOnCookieChain/only_the_exact_resolved_path…`
  - in fibersec, `TestFiber_RecoveryCooldownHoldsForEveryPathFiberRoutesToTheMarkedRoute/two_trailing_slashes`
- **Packages that pass unchanged:** `ginsec`, `prblmsec` and every `test/...` package.
- **No endpoint is affected.** A built-in endpoint path never holds `//`: `checkEndpointPath` refuses it, and the base path is trimmed.
- **Resource server.** Its `canonicalPath` collapse (`resource_server_route.go:233`) is no longer reached through `//`. It stays as defence in depth.
- **The cool-down requirement** loses its `//` case (MODIFIED), and its broad matching keeps letter case and one trailing slash.
- **Stale comments** that name the old rule are updated: `chain.go:747`, `path_canonical.go:20` and `resource_server_route.go:230`.

**Alternatives considered:**

- **Collapse the slashes instead of refusing.** Rejected: that would change what the consumer's router receives, against D5's "judged as sent".
- **Document the divergence only.** Rejected: the bypass is silent, and it reaches deny-list rules.

**Decided by the owner (2026-12-02): refuse a URL carried inside one path segment.** For example, `/proxy/https%3A%2F%2Fexample.com` decodes to a path with `//` and is refused. `ServeMux` serves it today (200), and fiber keeps `%2F` inside a segment.
- **Why refuse:** narrowing the decoded check (for example, refusing only where one of the two slashes was literal) would leave `/admin%2F%2Fusers` able to pass an exact-path deny rule on a gin engine with `RemoveExtraSlash`.
- **What consumers do instead:** carry URLs in the query.

**Departure.** This tightens a settled requirement, which explicitly said "Repeated slashes SHALL NOT be refused". It is recorded in the spec delta as MODIFIED.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Nil operand to `And`/`Or`, or nil receiver of `And`/`Or`/`Not` | Handled, tested (2.2) | Panic at build with an `ErrConfig` error naming the call |
| Built-in given an invalid argument: no or bad method, empty, relative or dot-segment path, partial-segment wildcard, `***`, empty interior segment, malformed host, bad header name or control character | Handled, tested (3.x) | Panic at build with an `ErrConfig` error naming the function and the argument problem |
| `WithHeaderProfile` given a nil matcher | Handled, tested (existing test kept, 4.1) | `New` returns an `ErrConfig` error |
| Caller mutates the methods slice after building | Handled, tested (3.1) | The matcher keeps the names it was built with |
| `HEAD` request against a rule written for `GET` | Handled, tested (3.1) | Matches, so the rule covers what `ServeMux` serves |
| Encoded segment (`/ad%6Din`) | Handled, tested (3.2) | Matches `/admin`: the comparison is on the decoded path |
| Encoded slash (`/files/a%2Fb`) where `ServeMux` keeps one segment | Accepted, pinned (4.3): matching the router's segmentation would need per-framework logic the chain does not have | `/files/*` does not match. A protect rule written as `/files/**` or as a prefix covers it. The godoc says so |
| Encoded slash under a **permit** rule: `RequestWithPath("/public/report")` permits `GET /public%2Freport`, which `ServeMux` routes as one segment to another handler (for example `/{doc}`) | Accepted, documented (godoc, `EnableAuthorization`): the decoded comparison is the one that keeps protect rules from under-matching (D5), and no single comparison is right in both directions | The permit applies. A consumer who permits exact paths on a router that keeps `%2F` in one segment pairs the permit with `Not` of a predicate on `EscapedPath` containing `%2F`, or uses deny rules for what must stay protected. Open question for the owner: refuse `%2F` in paths at the chain, as D13 does for `//` |
| Path argument holding `?` or `#`, or written still percent-encoded | Accepted, documented (godoc): a decoded path can legitimately hold `?` (sent as `%3F`) or `%` (sent as `%25`), so the argument cannot be refused without refusing those | The matcher matches only a path that decodes to exactly those bytes |
| `RequestWithHeader` on `Host` or `Transfer-Encoding`, which `net/http` removes from the header map while fasthttp keeps them | Handled, tested (review fix) | Panic at build with an `ErrConfig` error pointing at `RequestWithHost` |
| Header value or host argument that can never equal a received one: leading or trailing SP/HTAB in a header value; a port with a leading zero; a non-ASCII host name | Handled, tested (review fix) | Panic at build with an `ErrConfig` error |
| A path with `//` (as sent or decoded), which a slash-collapsing router such as gin with `RemoveExtraSlash` serves as the single-slash route | Handled, tested (5.1, 5.2), D13 | 400 before any rule or handler runs |
| A URL carried inside a path segment (`/proxy/https%3A%2F%2F…`) | Accepted by owner decision (D13), documented and pinned (5.1) | 400. Carry the URL in the query |
| A client that sends `//` from a careless base-URL join, which `ServeMux` used to redirect with 307 | Accepted, documented under *Changed* | 400 in place of the redirect |
| `//` in the query | Handled, tested (5.1) | Not refused; the check reads only the path |
| fiber's case-insensitive and trailing-slash routing | Accepted, documented, pinned (4.3): the chain judges the request as sent | `/ADMIN` does not match `/admin`. The consumer covers the spellings or turns on fiber's strict routing |
| Matching on a client-controlled `Host` | Accepted, documented (D8) | The matcher answers from the header the client sent, unless a trusted proxy or the server pins it |
| Pathological pattern or long path (many `**`, thousands of segments) | Handled (D7 bound), tested (3.4) | A segment walk with one backtrack point, at worst O(path segments × pattern segments). No recursion, no allocation |
| A consumer predicate panics, or reads the body, inside a composition | Accepted: the consumer's code; combinators add no recovery | The panic propagates as from any interceptor. A body read buffers the body (godoc, D11) |
| Concurrent requests share one composed matcher | Handled, tested (3.8, `-race`) | Independent answers, no race |
| Nested module tests (`ginsec`, `fibersec`, `test`) built with `GOWORK=off` against v0.7.0 | Accepted: lockstep release bumps the `require` | Those test files fail to compile outside the workspace until the release, as with every API change between releases |

## Risks / Trade-offs

- **[A v0.7.0 consumer's code stops compiling.]** → The changelog *Changed* entry names the
  one-line migration (`PathPrefix` becomes `RequestWithPathPrefix`; `RouteMatcher` becomes
  `RequestMatcher`). Pre-1.0 policy allows it.
- **[A consumer used `PathPrefix("api")`, without a slash, and now panics at startup.]** → The
  panic message names the argument and the fix. Failing loudly at startup is the intended outcome
  (D3).
- **[Panicking APIs surprise callers who build matchers from runtime data.]** → Godoc states each
  panic condition, and the value matches `ErrConfig` for a recover-and-check.
- **[`GET` implying `HEAD` widens a permit rule.]** → It widens it only to what the router already
  serves from the same handler. The consumer override is a one-line predicate (D4).

## Migration Plan

This is a pre-1.0 break, recorded in `CHANGELOG.md` under *Changed*:

- replace `httpsec.PathPrefix(p)` with `httpsec.RequestWithPathPrefix(p)`, and make sure `p` starts
  with `/`;
- replace `httpsec.RouteMatcher` with `httpsec.RequestMatcher`.

Function literals passed to `WithHeaderProfile` or `authorize.Rule.Match` need no change.

Rollback is reverting the change.

## References

### D13 sources (accessed 2026-12-02)

- **D13, router behaviour.**
  - [gin `Engine.RemoveExtraSlash`](https://pkg.go.dev/github.com/gin-gonic/gin#Engine): the request path is cleaned of repeated slashes before routing.
  - [net/http `ServeMux`](https://pkg.go.dev/net/http#ServeMux): an unclean path is redirected to its cleaned form.
  - [fiber v3 `Config`](https://pkg.go.dev/github.com/gofiber/fiber/v3#Config): `StrictRouting` and `CaseSensitive`.
- **D13, the bypass.** Reproduced against v0.7.0 and `main` by the test kept under `repro/` in this change. Its command is given there.


### Researched (accessed 2026-12-01)

**D3 (panic at build) and D4 (`GET` covers `HEAD`)**

- [Go `net/http` `ServeMux`](https://pkg.go.dev/net/http#ServeMux), read with
  `go doc net/http.ServeMux` on Go 1.27.4. A `GET` pattern matches `GET` and `HEAD`. Patterns and
  paths are unescaped segment by segment, so `%2F` stays inside a segment. `Handle` panics on an
  invalid or conflicting pattern.

**D5 (decoded path) and D7 (pattern syntax)**

- Reasoned from scrty's own settled `security-headers`, `http-security-chain` and
  `csrf-protection` specs, and from the established design.

### Primary documentation

- [RFC 9110 §9.1, Methods](https://www.rfc-editor.org/rfc/rfc9110#section-9.1) and
  [§5.6.2, Tokens](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.2): method names are
  case-sensitive tokens. This is the validation in D4 and D9.
- [RFC 3986 §3.2.2, Host](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.2): the host is
  case-insensitive (D8).
- [Go `regexp.MustCompile`](https://pkg.go.dev/regexp#MustCompile): precedent for panicking on an
  invalid build-time argument (D3).
