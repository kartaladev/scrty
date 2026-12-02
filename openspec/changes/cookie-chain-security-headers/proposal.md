# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F4, Low) found a gap in cookie-authenticated chains. A chain that authenticates browsers by cookie, through `EnableSessionCookie` or a consumer's own `CookieAuthenticator`, builds without the security-headers layer, and that layer is off by default (`httpsec/headers.go:190`). Its pages then have no `frame-ancestors` (no clickjacking protection), no `nosniff`, no HSTS and no Referrer-Policy. Status: **UNREPRODUCED**; the first task is the failing test.

ASVS 5.0 V3.4 (3.4.1, 3.4.3–3.4.6) requires these headers for a browser application. Spring Security, Django, helmet and Rails all send them by default. scrty already refuses a cookie chain that makes no decision on CSRF protection, so it applies the same rule here.

## What Changes

- **A cookie chain needs a decision on security headers.**
  - Building a chain fails with `ErrConfig` when it registers any `CookieAuthenticator` and has neither `EnableSecurityHeaders` nor the new `WithoutSecurityHeaders()`.
  - This is the same rule, and the same trigger, as the CSRF refusal.
- **`WithoutSecurityHeaders()`** is a chain `Option`, the explicit opt-out, for a deployment whose proxy or CDN sets the headers. Its godoc says what it gives up. Giving it together with `EnableSecurityHeaders` is a configuration error.
- **A chain with no cookie authenticator is unaffected**: bearer-only, API keys, resource servers.
- **Documentation:**
  - godoc for `EnableSessionCookie`, `EnableSecurityHeaders`, `WithoutSecurityHeaders` and `CookieAuthenticator`;
  - the browser-session section of `httpsec/doc.go`;
  - the README cookie example, which gains `EnableSecurityHeaders`;
  - `CHANGELOG.md`, under **Security** and **Breaking**.
- **BREAKING (0.x):** a cookie chain built without either option now fails construction, with a message naming both options.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-headers`: new requirement, cookie authentication cannot be enabled without a decision on security headers.

## Impact

- **Code:** `httpsec/headers.go` (the new option and the construction check), `httpsec/chain.go` (config field, check wiring).
- **Tests:** `httpsec` construction tables. Every existing test, example and conformance chain that enables a cookie authenticator gains one of the two options. That includes the README example, the `test/` kits and `httpsectest`.
- **API:** one new exported option.
- **Dependencies:** none.
