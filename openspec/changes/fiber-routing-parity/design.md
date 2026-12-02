# Design

## Context

- **What the matchers compare.** `httpsec`'s path matchers (`RequestWithPath`, `RequestWithPathPrefix` and `RequestWithPathPattern` in `httpsec/request_matcher.go`) compare `Request.Path`, the decoded path, case-sensitively. A trailing slash is significant to the exact and pattern matchers.
- **What fibersec hands them.** `fibersec`'s `Path()` (`httpsec/fibersec/exchange.go:159`) is fasthttp's original path, decoded, with its case kept.
- **How fiber v3.7.0 routes:**
  - With `CaseSensitive: false`, the default, it folds the request path with an ASCII-only lower-casing (`appendLowerASCII`, `ctx.go:830-851`).
  - With `StrictRouting: false`, the default, it trims **every** trailing `/` (`utils.TrimRight(path, '/')`, `ctx.go:853`).
  - It keeps interior empty segments distinct.
  - It resolves dot segments, and keeps `%2F` encoded unless `UnescapePath` is set.
- **What the chain already refuses.** It refuses dot segments and empty segments, as sent and once decoded, before any rule runs (`httpsec/path_canonical.go`). That is the "framework-adapters" requirement "Every adapter refuses a path its router could resolve differently". Letter case and trailing slashes are the two differences still unhandled.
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
- **Per-route folding for mounted sub-applications** whose settings differ from the parent's. Accepted (see Failure modes).

## Decisions

### D1. The request declares its router's folding; matchers read the declaration

- **Mechanism.** A new optional interface in `httpsec`:

  ```go
  // RouteFolding is implemented by a Request whose router treats some
  // different paths as one route.
  type RouteFolding interface {
      // FoldsRoutes reports how: case is ASCII letter case, slash is
      // trailing slashes.
      FoldsRoutes() (caseFold, trailingSlash bool)
  }
  ```

- **The path matchers.** They type-assert the request once per call:
  - **Case folding declared:** they compare `asciiLower(path)` with the argument folded once at construction. The argument is kept twice, as written and folded, so building a matcher still costs nothing per request.
  - **Trailing-slash folding declared:**
    - the request path loses every trailing `/`, except that `/` stays `/`;
    - the exact and pattern arguments are compared in the same trimmed form;
    - the prefix matcher already ignores a trailing slash.
  - The pattern matcher folds segment by segment with the same function, so `**` and `*` keep their meaning.
- **ASCII only.** fiber folds only `A`–`Z`, so `strings.ToLower` would be wrong. For example, it would map U+212A KELVIN SIGN to `k`, which fiber does not do, and open a new differential in the other direction.
- **Default:** a `Request` that does not implement `RouteFolding` is compared exactly, as today. net/http, gin and every consumer `Request` stay as they are.
- **Override:** fibersec's declaration follows fiber's own `Config`. Setting `CaseSensitive: true` and `StrictRouting: true` returns exact matching. A consumer predicate can read `FoldsRoutes` through a type assertion to apply the same fold. The godoc gives the two-line example.
- **Rejected:**
  - **Lower-casing `Path()` on fiber:** the reason recorded by the established design, given in Context.
  - **Refusing fiber's defaults at construction** (audit option B): it breaks every fiber application on defaults to fix a rule-matching problem that the library can solve itself.
  - **Documentation only** (option C): it leaves a reachable deny-rule bypass. That is CWE-647.

### D2. fibersec reads the settings once, from the application the middleware is built for

- **Mechanism.**
  - `fibersec.New` (or the middleware constructor) has the `*fiber.App`. If it doesn't, it reads `c.App().Config()` on the first request and caches the result with `sync.Once`.
  - From `CaseSensitive` and `StrictRouting` it takes two booleans, which its `request` value returns from `FoldsRoutes`.
  - The implementation checks which of the two the constructor allows. A read on the first request is equivalent, because fiber's config is fixed once the app is serving.
- **Default:** fiber's defaults declare both foldings.
- **Override:** fiber's own config. No fibersec option is added, because an option to turn off the fold could only reopen the bypass. Rule 4 of `library-design.md` says not to accept a configuration that silently degrades a guarantee.

### D3. Documentation states the remaining lines

- **`fibersec/doc.go`** gets a new section, "Routing and path matching". It covers what is folded and why. It explains how to get exact matching. It states that consumer predicates see `Path()` unfolded, and that sub-apps with different settings are not followed.
- **The matcher godoc** names fiber beside ServeMux for `%2F`. It replaces "some frameworks route letter case …" with what fibersec now does.
- **The README** fiber section gets one paragraph.
- **The CHANGELOG** gets **Security** (F8-residual) and **Breaking** (fiber rules now match case variants).

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| fiber defaults, deny rule on `/admin/**`, request `/ADMIN/users` | Handled, tested (1.2, 3.1) | Refused by the rule. The handler does not run |
| fiber defaults, request `/admin/users//` (several trailing slashes) | Handled, tested (1.3, 3.1) | Refused, because every trailing slash is trimmed as fiber does |
| Request path or argument holding non-ASCII letters (`/Ä`, U+212A) | Handled, tested (1.2) | Compared exactly outside `A`–`Z`, as fiber routes |
| Rule argument written in capitals (`/Admin`) on fiber | Handled, tested (1.2) | Matches every case variant fiber routes to it |
| The root path `/` with trailing-slash folding | Handled, tested (1.3) | `/` matches `/`. It is never trimmed to empty |
| fiber app with `CaseSensitive` and `StrictRouting` true | Handled, tested (2.2, 3.1) | Exact matching, unchanged from today |
| Consumer `Request` implementation, net/http or gin | Handled, tested (1.4, 3.1) | No declaration, so exact matching, unchanged |
| Consumer predicate written over `Path()` | Accepted, documented (D3) | Sees the path as sent. The godoc shows how to read `FoldsRoutes` |
| `%2F` kept encoded by fiber but decoded by the chain | Accepted, documented (D3) | The existing permit-direction caveat, now naming fiber. Pair a permit with a deny, or use `Not` on `EscapedPath` |
| A sub-app mounted with `Mount` whose `CaseSensitive` or `StrictRouting` differs from the parent's | Accepted, documented (D3) | Matching follows the parent app the middleware was built on. Give the sub-app the parent's settings, or mount the middleware on the sub-app |
| fiber changes its folding in a later release | Handled, tested (3.1) | The conformance case compares against fiber's real router, so an upgrade that changes folding fails CI |
| Concurrent requests read the folding | Handled | Immutable booleans set once before serving; covered by `-race` |

## Risks / Trade-offs

- [A permit rule on fiber now also covers case variants] → This is the routing fiber already applies. The permit was reaching those handlers anyway, so nothing becomes reachable that was not. Stated under **Breaking**.
- [Per-call type assertion on the hot path] → One interface assertion per matcher call. The benchmark in task 1.5 checks it stays within noise.

## Migration Plan

No data change. The CHANGELOG **Breaking** entry tells fiber users who need exact-case rules to set `CaseSensitive: true`.

## References

### Researched (accessed 2026-12-02)

- **D1, deciding on the canonical form.**
  - [CWE-647](https://cwe.mitre.org/data/definitions/647.html): an authorization decision on a non-canonical URL path; capitalisation and trailing slashes are named.
  - [CWE-178](https://cwe.mitre.org/data/definitions/178.html): canonicalise before deciding on a name that has alternate forms.
- **D1, consistent parsers.** [ASVS 5.0.0 V1](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md): 1.1.1 (decode or canonicalise once), 1.5.3 (parsers of the same data behave consistently).
- **D1, authorization at a trusted layer.** [ASVS 5.0.0 V8](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md): 8.3.1 enforces it there; 8.2.1 requires explicit permissions.
- **D1, the matcher has to share the router's semantics.**
  - [Spring Security CVE-2016-5007](https://spring.io/security/cve-2016-5007) and [CVE-2023-34034](https://spring.io/security/cve-2023-34034): pattern differentials between the security matcher and the framework router. The fix aligned the two.
  - [Spring Security HTTP firewall](https://docs.spring.io/spring-security/reference/servlet/exploits/firewall.html): un-normalised requests are refused, and matching is case-insensitive.
- **D2, what fiber folds.** [fiber API, Config](https://docs.gofiber.io/api/fiber): `CaseSensitive` and `StrictRouting` default to false. The behaviour was read in fiber v3.7.0 source (`ctx.go`, `path.go`, `router.go`, `mount.go`).
- **Non-goal, gin.** gin v1.12.0 source (`gin.go`) confirms gin redirects a trailing-slash variant and does not fold case.

### Primary documentation

- **D1, the existing canonical-path refusal and the established line on `Path()`.** Reasoned from scrty's own settled specs (`http-request-matching`, `framework-adapters`) and the established design.
