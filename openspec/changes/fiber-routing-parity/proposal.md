# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F8-residual, Medium on fiber) shows that scrty's path matchers and fiber's router disagree on default settings. Status: **UNREPRODUCED**; the first task is the failing test.

- fiber v3 routes with `CaseSensitive: false` and `StrictRouting: false` by default:
  - `GET /ADMIN/users` reaches the handler registered as `/admin/users`;
  - `GET /admin/users//` reaches it too, because fiber trims every trailing slash before routing.
- `RequestWithPath`, `RequestWithPathPrefix` and `RequestWithPathPattern` compare `Request.Path` byte for byte, with a significant trailing slash. A deny rule such as "`/admin/**` requires role `admin`" therefore does not match `/ADMIN/users`, and the request falls through to a broader permit.
- `fibersec` reads fiber's `Config()` for other settings, but never `CaseSensitive` or `StrictRouting`. The divergence is stated only in the matcher godoc, as the consumer's to handle.
- gin and net/http do not route a case variant to the same handler, and redirect a trailing-slash variant instead of serving it, so only fiber is exposed.

CWE-647 and CWE-178 name exactly this: an authorization decision made on a different form of the path than the one the resource is served under. ASVS 5.0 1.5.3 asks that parsers of the same data behave consistently.

## What Changes

- **On fiber, path matchers compare the path in the form fiber routes it.** `Request.Path` is unchanged. Instead, the fiber request tells the matchers how its router folds paths. When `CaseSensitive` is false, path matchers compare ASCII case-insensitively, exactly as fiber folds, on both the request path and the matcher's argument. When `StrictRouting` is false, they compare with every trailing `/` removed, except from `/` itself.
- **The folding is read once, when the fiber middleware is built**, from the application the middleware is created for.
- **Other adapters are unchanged.** net/http, gin, and any consumer `Request` that does not declare folding keep exact comparison.
- **Consumer predicates are unchanged.** A `RequestMatcher` the consumer writes over `Path()` still sees the path as sent; the godoc says how to ask for the fold.
- **Documentation:**
  - `fibersec/doc.go` gains a "Routing and path matching" section;
  - the matcher godoc names what fibersec does;
  - the README fiber section is updated;
  - `CHANGELOG.md` gets **Security**, plus **Breaking** for fiber rules that relied on case-sensitive matching.
- **BREAKING (0.x):** on fiber with default routing, a rule written for `/Admin` now also selects `/admin` and `/ADMIN`, as fiber's router already does. A fiber application that needs exact-case rules sets `CaseSensitive: true`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `http-request-matching`:
  - "Path matchers read the decoded request path, case-sensitively" becomes conditional on the request's declared routing fold;
  - a new requirement covers the fold.
- `framework-adapters`: new requirement, the fiber adapter declares fiber's routing fold.

## Impact

- **Code:**
  - `httpsec/request_matcher.go`: the path, prefix and pattern matchers;
  - a new optional interface beside `httpsec.Request` in `httpsec/exchange.go`;
  - `httpsec/fibersec/exchange.go` and the constructor.
- **Tests:**
  - matcher tables in `httpsec`;
  - fibersec unit tests;
  - `test/httpsecconformance`, which compares on fiber's real router.
- **API:** one new exported interface in `httpsec`, and no signature changes.
- **Dependencies:** none.
