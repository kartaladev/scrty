# Proposal

## Why

Every place `httpsec` selects requests takes a bare `func(Request) bool`. Centralized authorization rules (`authorize.Rule[Request].Match`) and header profiles (`WithHeaderProfile`) both do. The only built-in is `PathPrefix`, typed as `RouteMatcher`, which belongs to the security-headers layer. As a result, consumers hand-write the same path, method and prefix closures for each rule. They cannot compose them, and every closure is a fresh chance to get segment boundaries, `HEAD` or letter case wrong, which in an authorization rule means a route left open. One composable matcher type with tested built-ins removes that.

## What Changes

- **New `httpsec.RequestMatcher`** (`type RequestMatcher func(r Request) bool`), with the composition methods `And`, `Or` and `Not`. It can be assigned directly to `authorize.Rule[Request].Match`, and it is the type `WithHeaderProfile` takes.
- **Built-in matchers:**
  - `AnyRequest`
  - `RequestWithMethod(methods ...string)`
  - `RequestWithPath(path)` (exact)
  - `RequestWithPathPrefix(prefix)` (whole segments)
  - `RequestWithPathPattern(pattern)` (`*` matches one segment, `**` any number)
  - `RequestWithHost(host)`
  - `RequestWithHeader(name, value)`
  - `SecureRequest()`
- **Mistakes fail when the matcher is built.** A nil operand or an invalid argument (no method, an empty or relative path, a malformed pattern) panics with an error that matches `ErrConfig`. It is never turned into a matcher that silently matches nothing.
- **BREAKING:** `httpsec.RouteMatcher` and `httpsec.PathPrefix` are removed. `WithHeaderProfile` now takes a `RequestMatcher`, and `RequestWithPathPrefix` replaces `PathPrefix`. A function literal passed to `WithHeaderProfile` still compiles. Code that names `RouteMatcher`, or calls `PathPrefix`, must be updated.

- **The chain refuses empty path segments** (`//`, as sent or decoded once) with 400, beside the
  existing dot-segment refusal. A security audit of v0.7.0 reported that a deny-list rule could be
  bypassed when the router collapses repeated slashes. REPRODUCED in a disposable export of v0.7.0
  (`TestF8_GinAndServeMux_DenyListBypass`): with gin's `RemoveExtraSlash` on, `GET //admin/users`
  reached the `/admin/users` handler while a rule denying the prefix `/admin` saw `//admin/users`
  (status 200). On fiber defaults, net/http and gin defaults the same request was not served.
  Matchers built here judge the path as sent (D5), so without this refusal the gap would carry into
  every rule written with them. A trailing slash and `/` stay allowed.
  - **Re-checked on `main`:** the same bypass reproduces through `/%2Fadmin/users` (200), using an overlay test whose text is kept under `repro/` in this change with its command.
  - **Behaviour change:**
    - a URL carried inside a path segment (`/proxy/https%3A%2F%2F…`) is now refused;
    - `ServeMux`'s 307 redirect for `//admin` becomes 400;
    - the recovery cool-down's "run of trailing slashes" scenario becomes a 400 before the chain.

  These are recorded under *Changed*.

## Capabilities

### New Capabilities

- `http-request-matching`: the request matcher type, its composition (`And`, `Or`, `Not`), the built-in matchers and their matching rules, and how invalid construction is refused.

### Modified Capabilities

- `http-security-chain`:
  - the dot-segment requirement no longer exempts repeated slashes;
  - the cool-down requirement drops "any trailing slashes" for "a trailing slash";
  - a new requirement refuses a request path with an empty segment before the chain runs.

- `security-headers`: the requirement "API responses get a minimal profile chosen by route" now selects routes with a request matcher from `http-request-matching`, in place of its own path-prefix matcher.

## Impact

- **Changed code:**
  - `httpsec`: a new `request_matcher.go` and its tests.
  - `headers.go`: `RouteMatcher` and `PathPrefix` are removed, and the `WithHeaderProfile` signature changes.
  - The `EnableAuthorization` godoc now points at the built-in matchers.
- **Callers migrated:**
  - `httpsec/headers_test.go` and `httpsec/headers_edit_test.go`.
  - `httpsec/ginsec/pathdiff_test.go` and `httpsec/fibersec/pathdiff_test.go`.
  - `test/httpsecconformance/headers_scenarios.go`.
  - `README.md` and `CHANGELOG.md`.
- **Nested modules:** `ginsec`, `fibersec` and `test` build their tests against the workspace root. Under `GOWORK=off` they compile against `v0.7.0` until the release bumps their `require`, as with every lockstep release.
- **Depends on:** nothing unbuilt. No new dependencies.
- **Consumers:** anyone on v0.7.0 who names `RouteMatcher` or calls `PathPrefix`. The break is recorded under *Changed* in the changelog.

## References

**Researched (accessed 2026-12-01):**

- [net/http `ServeMux`, Go 1.27 (`go doc net/http.ServeMux`)](https://pkg.go.dev/net/http#ServeMux): a `GET` pattern also matches `HEAD`, request paths are unescaped segment by segment, and an invalid pattern panics when registered. This is precedent for both the method rule and for panicking on a wiring mistake.

**Primary documentation:**

- [RFC 9110 §9.1, Methods](https://www.rfc-editor.org/rfc/rfc9110#section-9.1): method names are case-sensitive.
- [RFC 3986 §3.2.2, Host](https://www.rfc-editor.org/rfc/rfc3986#section-3.2.2): the host is case-insensitive.
