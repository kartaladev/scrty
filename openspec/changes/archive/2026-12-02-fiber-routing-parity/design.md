# Design

## Context

- **What the matchers compare.** `httpsec`'s path matchers (`RequestWithPath`, `RequestWithPathPrefix` and `RequestWithPathPattern` in `httpsec/request_matcher.go`) compare `Request.Path`, the decoded path, case-sensitively. A trailing slash is significant to the exact and pattern matchers.
- **What fibersec hands them.** `fibersec`'s `Path()` (`httpsec/fibersec/exchange.go:159`) is fasthttp's original path, decoded, with its case kept.
- **How fiber v3.7.0 routes:**
  - With `CaseSensitive: false`, the default, it folds the request path with an ASCII-only lower-casing (`appendCopyLowerASCII`, `helpers.go:241`, called at `ctx.go:846`). Route patterns are folded the same way (`normalizeRoutePattern`).
  - With `StrictRouting: false`, the default, it trims **every** trailing `/` (`ctx.go:854-860`), keeping `/` as the root.
  - It folds only to **choose the route**. Parameter and wildcard values, and `c.Path()`, keep the case the client sent.
  - It keeps interior empty segments distinct.
  - It resolves dot segments, and keeps `%2F` encoded unless `UnescapePath` is set.
  - A sub-app attached with `Mount` has its routes re-registered under the **parent's** config (`router.go:1146` `addPrefixToRoute`; `mount.go:776`), and `c.App()` is the parent while serving them.
- **What the chain already refuses.** It refuses dot segments and empty segments, as sent and once decoded, before any rule runs (`httpsec/path_canonical.go`, `chain.go:428`). That is the "framework-adapters" requirement "Every adapter refuses a path its router could resolve differently". A run of slashes, trailing ones included, is therefore answered 400 before any rule, so a matcher only ever sees one trailing slash. Letter case and a single trailing slash are the two differences still unhandled.
- **Precedent for ASCII folding.** Resource-server routing (`covers`, `resource_server_route.go:200-207`) and the recovery cool-down (`normalizeRoute`) already fold ASCII case; `internal/ascii` has `EqualFold`.
- **The chain wraps requests.** When it resolves the client (`EnableTrustedProxies` or `WithHTTPSDeployment`), `begin` replaces the request with `resolvedRequest` (`httpsec/client.go:121-133, 186`), which embeds `Request`. An embedded interface passes on only that interface's methods, so any optional interface the adapter's request implements is hidden behind it.
- **What gin and net/http do:**
  - gin v1.12.0 routes case-sensitively. It *redirects* a trailing-slash variant (`RedirectTrailingSlash`) and does not serve it, and `RedirectFixedPath` is off.
  - ServeMux is case-sensitive and redirects to the cleaned path.
  - Neither exposes a rule to this differential.
- **A departure from the established design.** In `harden-chain-boundary`, folding fiber's `Path()` was rejected, because it would silently change every exact-match endpoint and every consumer predicate written with capitals. That decision left fiber's folding to the consumer. This change departs from that decision only for the built-in path matchers. `Path()` stays as it is, so the reason for the rejection still holds and is respected.

## Goals / Non-Goals

**Goals:**
- On fiber, a built-in path matcher selects exactly the requests fiber routes to the path it names.
- No behaviour change on net/http, on gin, or for a consumer predicate.
- Folding is read from fiber's own configuration, so a consumer who changes routing gets matching rules with no other change.

**Non-Goals:**
- **Changing `Request.Path` or `EscapedPath`.**
- **Mirroring fiber's `%2F` handling.** That divergence, a permit reaching a path a router keeps as one segment, is already stated in the matcher godoc for every router. Here the godoc names fiber beside ServeMux. Accepted (see Failure modes).
- **Following a consumer's own `Request` wrapper.** A consumer who wraps a `Request` must forward `FoldsRoutes`; the godoc says so. Accepted (see Failure modes).

## Decisions

### D1. The request declares its router's folding; matchers read the declaration

- **Mechanism.** A new optional interface in `httpsec`:

  ```go
  // RouteFolding is implemented by a Request whose router treats some
  // different paths as one route.
  type RouteFolding interface {
      FoldsRoutes() RouteFold
  }

  // RouteFold says how: Case is ASCII letter case, TrailingSlash is
  // trailing slashes, DecodedPath says the router routes (and trims) the
  // decoded path rather than the path as sent.
  type RouteFold struct{ Case, TrailingSlash, DecodedPath bool }
  ```

- **The path matchers.** They type-assert the request once per call:
  - **Case folding declared:** they compare with an ASCII fold-compare (`internal/ascii.EqualFold`, and a prefix variant beside it), not by lower-casing the path, so a folded comparison allocates nothing. The argument is folded once at construction.
  - **Trailing-slash folding declared:**
    - the request path loses its trailing `/` (every one, as fiber trims; through the chain there is at most one), except that `/` stays `/`;
    - the exact and pattern arguments are compared in the same trimmed form;
    - the prefix matcher already ignores a trailing slash.
  - which trailing slashes are trimmed follows the path the router routes on. fiber routes the path as sent unless `UnescapePath` is set, so by default only slashes written literally in the escaped path are trimmed, except before a final `*` in a pattern, which takes the encoded slash into its segment as fiber's parameter does: a trailing `%2F` stays part of the route segment (`/public%2F` routes to `/:doc`), and trimming it would let an exact permit for `/public` select it. With `UnescapePath`, fiber decodes first and then trims, so `DecodedPath` is declared and every trailing `/` of the decoded path is trimmed; otherwise a deny on exact `/admin` would miss `/admin%2F`, which fiber routes to `/admin`. Both directions came out of the whole-branch review.
  - The pattern matcher folds segment by segment with the same function, so `**` and `*` keep their meaning.
- **ASCII only.** fiber folds only `A`–`Z`, so `strings.ToLower` would be wrong. For example, it would map U+212A KELVIN SIGN to `k`, which fiber does not do, and open a new differential in the other direction.
- **The chain's own wrapper forwards the declaration.** `resolvedRequest` gains a `FoldsRoutes` method that forwards to the request it wraps (exact when that one declares nothing). It is the only type in `httpsec` that embeds `Request`. Without it, every fiber deployment behind a trusted proxy or with `WithHTTPSDeployment` would silently match exactly and keep the bypass.
- **No new helpers.** The fold-compare reuses `internal/ascii`; the existing `equalFoldASCII` and `hasPrefixFold` in `resource_server_route.go` move there if the implementer needs them in both places.
- **Default:** a `Request` that does not implement `RouteFolding` is compared exactly, as today. net/http, gin and every consumer `Request` stay as they are.
- **Override:** fibersec's declaration follows fiber's own `Config`. Setting `CaseSensitive: true` and `StrictRouting: true` returns exact matching. A consumer predicate can read `FoldsRoutes` through a type assertion to apply the same fold. The godoc gives the two-line example.
- **Rejected:**
  - **Lower-casing `Path()` on fiber:** the reason recorded by the established design, given in Context.
  - **Refusing fiber's defaults at construction** (audit option B): it breaks every fiber application on defaults to fix a rule-matching problem that the library can solve itself.
  - **Documentation only** (option C): it leaves a reachable deny-rule bypass. That is CWE-647.

### D2. fibersec reads the serving application's settings on each request

- **Mechanism.** fibersec's `request` answers `FoldsRoutes` from `r.c.App().Config()`: case folding when `CaseSensitive` is false, trailing-slash folding when `StrictRouting` is false, and `DecodedPath` when `UnescapePath` is true. It is read once per request, when fibersec builds the request (`exchange.go:79` already reads the config there), and kept as a `RouteFold`, so a matcher call copies no configuration and nothing outlives the request.
- **Why per request.** `fibersec.Middleware(chain)` is never given a `*fiber.App`, so it cannot read the config at construction. Caching the first request's answer would be wrong when one middleware handler is registered on two apps with different settings: the second app would get the first app's fold and keep the bypass.
- **Mounted sub-apps.** fiber serves a mounted sub-app's routes under the parent's config, and `c.App()` is the parent there, so reading `c.App()` follows exactly the config that routed the request.
- **Default:** fiber's defaults declare both foldings.
- **Override:** fiber's own config. No fibersec option is added, because an option to turn off the fold could only reopen the bypass. Rule 4 of `library-design.md` says not to accept a configuration that silently degrades a guarantee.

### D3. Documentation states the remaining lines

- **`fibersec/doc.go`** gets a new section, "Routing and path matching". It covers what is folded and why, and how to get exact matching. It states that consumer predicates see `Path()` unfolded, that a consumer `Request` wrapper must forward `FoldsRoutes`, and the permit-direction limit (below).
- **The matcher godoc** names fiber beside ServeMux for `%2F`. It replaces "some frameworks route letter case …" with what fibersec now does, and states the permit-direction limit.
- **Text that becomes false** and is rewritten in the same pass:
  - the `EnableAuthorization` godoc (`httpsec/authorization.go:329-332`, "on fiber … a rule must cover those spellings");
  - `httpsec/recovery_cooldown.go:44-47`;
  - the `Request.Path` godoc (`httpsec/exchange.go:47-55`);
  - `httpsec/doc.go:36`;
  - `httpsec/session_bearer_confine.go:151`, `httpsec/headers.go:516`;
  - the comment in `httpsec/fibersec/pathdiff_test.go:77`.

### D4. The permit-direction limit is stated, not engineered away

- **The limit.** fiber folds case only to choose the route; the handler sees the case the client sent. Once matchers fold, a permit rule that names a resource *beneath* a `:param` or `*` route also selects that resource's case variants. Example: `Permit RequestWithPath("/files/readme.txt")` in front of `app.Get("/files/*", static)` also permits `/FILES/README.TXT`, and the handler serves `README.TXT`, a different object on a case-sensitive store. Today that request is denied.
- **The same holds for a trailing slash.** `Permit RequestWithPath("/readme.txt")` in front of `app.Get("/*", serve)` also permits `/readme.txt/`, and the handler receives `readme.txt/`. `StrictRouting: true` removes it.
- **Decision (owner, 2026-12-02):** fold everywhere, matching fiber's routing, and state the limit in godoc, the README, the CHANGELOG **Breaking** entry and a failure-mode row. A consumer who permits a resource below a parameter or wildcard route uses their own exact predicate, or sets `CaseSensitive: true`.
- **Rejected:**
  - **Exact-case variants of the matchers:** more API, and the consumer must still choose correctly.
  - **Folding only in deny rules:** a matcher does not know the direction of the rule that holds it, so this needs a redesign of how rules hold matchers.
- **The README** fiber section gets one paragraph.
- **The CHANGELOG** gets **Security** (F8-residual) and **Breaking** (fiber rules now match case variants).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| fiber defaults, deny rule on `/admin/**`, request `/ADMIN/users` | Handled, tested (1.2, 3.1) | Refused by the rule. The handler does not run |
| fiber defaults, deny rule on `/admin/users` (exact) or `/admin/*`, request `/admin/users/` | Handled, tested (1.3, 3.1) | Refused by the rule, because the trailing slash is trimmed as fiber does |
| Any request with `//` (trailing or interior) | Handled by the existing empty-segment refusal | 400 before any rule runs; the matcher's trimming of several slashes is reachable only when a consumer calls a matcher outside the chain, where `//` has not been refused |
| fiber defaults plus `WithHTTPSDeployment` or `EnableTrustedProxies`, request `/ADMIN/users` | Handled, tested (1.6, 3.1) | Refused: `resolvedRequest` forwards the declaration |
| A consumer `Request` wrapper that does not forward `FoldsRoutes` | Accepted, documented (D3) | Exact matching behind that wrapper; the godoc says to forward |
| Consumer predicate combined with a built-in matcher (`RequestWithPathPrefix("/admin").And(myPred)`) | Accepted, documented (D3) | The consumer's half compares `Path()` as sent; the godoc shows reading `FoldsRoutes` |
| Permit naming a resource below a `:param` or `*` route (`/files/readme.txt` before `/files/*`) | Accepted, documented (D4) | Case variants are permitted too, and the handler sees the client's case. Use an exact predicate or `CaseSensitive: true` |
| Permit naming a resource below a `*` route, requested with a trailing slash (`/readme.txt/` before `/*`) | Accepted, documented (D4) | The trailing-slash variant is permitted too, and the handler sees `readme.txt/`. Use an exact predicate or `StrictRouting: true` |
| Request ending in an encoded slash (`/public%2F`) on fiber defaults, permit on exact `/public` | Handled, tested (review fix) | Not trimmed, because fiber does not trim it either: the permit does not select it |
| Request ending in an encoded slash (`/admin/x%2F`) on fiber defaults, deny on the pattern `/admin/*` | Handled, tested (review fix) | fiber routes it to `/admin/:id` with the encoded slash inside the parameter; a pattern whose last segment is `*` trims every trailing slash, so the deny selects it. A pattern ending in a literal trims only literal slashes |
| Deny on an exact path or a literal-last pattern (`/admin/x`) above a `:param` route, request `/admin/x%2F` | Accepted, documented (D1) | Not selected: fiber routes it to the parameter route with the value `x%2F`, not to `/admin/x`. Trimming would let the same rule as a permit select a request fiber routes elsewhere, and a matcher cannot tell a deny from a permit. Deny the parameter route itself |
| Request ending in an encoded slash (`/admin%2F`) on fiber with `UnescapePath`, deny on exact `/admin` | Handled, tested (review fix) | fiber decodes, trims and routes it to `/admin`; the request declares `DecodedPath`, the slash is trimmed, and the deny selects it |
| Header profiles and session-bearer confinement on fiber | Handled, tested (3.1) | Their matchers fold too, so they select what fiber routes. Stated under **Breaking** |
| Exact-match exemptions (CSRF on `EscapedPath`, session-cookie guard, recovery gate) and built-in endpoint dispatch | Accepted (fail closed) | They stay exact, so a case variant gets the stricter treatment |
| Request path or argument holding non-ASCII letters (`/Ä`, U+212A) | Handled, tested (1.2) | Compared exactly outside `A`–`Z`, as fiber routes |
| Rule argument written in capitals (`/Admin`) on fiber | Handled, tested (1.2) | Matches every case variant fiber routes to it |
| The root path `/` with trailing-slash folding | Handled, tested (1.3) | `/` matches `/`. It is never trimmed to empty |
| fiber app with `CaseSensitive` and `StrictRouting` true | Handled, tested (2.2, 3.1) | Exact matching, unchanged from today |
| Consumer `Request` implementation, net/http or gin | Handled, tested (1.4, 3.1) | No declaration, so exact matching, unchanged |
| Consumer predicate written over `Path()` | Accepted, documented (D3) | Sees the path as sent. The godoc shows how to read `FoldsRoutes` |
| `%2F` kept encoded by fiber but decoded by the chain | Accepted, documented (D3) | The existing permit-direction caveat, now naming fiber. Pair a permit with a deny, or use `Not` on `EscapedPath` |
| A sub-app mounted with `Mount` | Handled, tested (2.1; fiber's own routing pinned in the fiber harness) | fiber routes it under the parent's config and `c.App()` is the parent, so the declaration follows the config that routed it |
| One middleware handler registered on two apps with different settings | Handled, tested (2.1) | Each request reads its own serving app's config |
| fiber changes its folding in a later release | Handled, tested (3.1) | The conformance case compares against fiber's real router, so an upgrade that changes folding fails CI |
| Concurrent requests read the folding | Handled, tested (2.1) | fiber's config is read-only while serving; the concurrent row runs under `-race` |

## Risks / Trade-offs

- [A permit rule on fiber now also covers case variants] → For a permit naming a literal route this is the routing fiber already applies, so nothing new is reached. For a permit naming a resource beneath a parameter or wildcard route, a case variant **is** newly permitted (D4). Stated under **Breaking**, with the remedy.
- [Per-call type assertion and config read on the hot path] → One interface assertion per matcher call and one config read per request. The benchmark in task 1.5 checks that the folded paths allocate nothing. Measured (Apple M4 Pro, 6 runs): a folded comparison that matches costs about 15–33 ns more per call than an exact comparison that fails early on length (exact 27 vs 4 ns, prefix 20 vs 5 ns, pattern 43 vs 10 ns), so the true added cost is smaller, at 0 allocations. Accepted: a chain evaluates a handful of matchers per request, so the added cost is well under a microsecond.

## Migration Plan

No data change. The CHANGELOG **Breaking** entry tells fiber users who need exact-case rules to set `CaseSensitive: true`.

## References

### Researched (accessed 2026-12-02)

- **D1, deciding on the canonical form.**
  - [CWE-647](https://cwe.mitre.org/data/definitions/647.html): an authorization decision on a non-canonical URL (its capitalisation example is on the host; the weakness covers the path alike).
  - [CWE-178](https://cwe.mitre.org/data/definitions/178.html): canonicalise before deciding on a name that has alternate forms.
- **D1, consistent parsers.** [ASVS 5.0.0 V1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md): 1.1.1 (decode or canonicalise once), 1.5.3 (parsers of the same data behave consistently).
- **D1, authorization at a trusted layer.** [ASVS 5.0.0 V8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md): 8.3.1 enforces it there; 8.2.1 requires explicit permissions.
- **D1, the matcher has to share the router's semantics.**
  - [Spring Security CVE-2016-5007](https://spring.io/security/cve-2016-5007) and [CVE-2023-34034](https://spring.io/security/cve-2023-34034): pattern differentials between the security matcher and the framework router. The fix aligned the two.
  - [Spring Security HTTP firewall](https://docs.spring.io/spring-security/reference/servlet/exploits/firewall.html): un-normalised requests are refused, and matching is case-insensitive.
- **D2, what fiber folds.** [fiber API, Config](https://docs.gofiber.io/api/fiber): `CaseSensitive` and `StrictRouting` default to false. The behaviour was read in fiber v3.7.0 source (`ctx.go`, `helpers.go`, `path.go`, `router.go`, `mount.go`), and checked by throwaway tests: a mounted sub-app is routed under the parent's config, and wildcard values keep the request's case.
- **Non-goal, gin.** gin v1.12.0 source (`gin.go`) confirms gin redirects a trailing-slash variant and does not fold case.

### Primary documentation

- **D1, the existing canonical-path refusal and the established line on `Path()`.** Reasoned from scrty's own settled specs (`http-request-matching`, `framework-adapters`) and the established design.
