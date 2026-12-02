# Proposal

## Why

A re-audit of `main` @ `e2e307cc` (finding F4, Low) found a gap in cookie-authenticated chains. A chain that authenticates browsers by cookie, through `EnableSessionCookie` or a consumer's own `CookieAuthenticator`, builds without the security-headers layer, and that layer is off by default (`httpsec/headers.go:190`). Its pages then have no `frame-ancestors` (no clickjacking protection), no `nosniff`, no HSTS and no Referrer-Policy. Status: **UNREPRODUCED**; the first task is the failing test.

ASVS 5.0 V3.4 (3.4.1, 3.4.3–3.4.6) requires these headers for a browser application. Spring Security, Django, helmet and Rails all send them by default. scrty already refuses a cookie chain that makes no decision on CSRF protection, so it applies the same rule here.

## What Changes

- **A cookie chain's pages must forbid framing.**
  - Building a chain fails with `ErrConfig` when it registers any `CookieAuthenticator`, has not given the new `WithoutSecurityHeaders()`, and either lacks `EnableSecurityHeaders` or has a layer whose document policy does not forbid framing. That is the same test the OIDC provider already applies (`forbidsFraming`).
  - This is the same trigger as the CSRF refusal, and it runs after it.
  - A consumer not ready for the nonce CSP enables the layer with a framing-only policy, `frame-ancestors 'none'`, which breaks no page.
- **`WithoutSecurityHeaders()`** is a chain `Option`, the explicit opt-out, for a deployment whose proxy or CDN sets the headers. Its godoc says what it gives up. Giving it together with `EnableSecurityHeaders` is a configuration error.
- **A chain with no cookie authenticator is unaffected**: bearer-only, API keys, resource servers.
- **Documentation:**
  - godoc for `EnableSessionCookie`, `EnableSecurityHeaders`, `WithoutSecurityHeaders` and `CookieAuthenticator`;
  - the browser-session section of `httpsec/doc.go`;
  - the README cookie example, which gains `EnableSecurityHeaders`;
  - `CHANGELOG.md`, under **Security** and **Breaking**.
- **BREAKING (0.x):** a cookie chain built without the layer, or with a layer that does not forbid framing, now fails construction, with a message naming the framing-only policy and the opt-out.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `security-headers`: new requirement, cookie authentication cannot be enabled unless its pages forbid framing. ADDED only: "Security headers are off until enabled" is unchanged.

## Impact

- **Code:** `httpsec/headers.go` (the new option and the check), `httpsec/options.go` (the config field, and the call in `validate()`).
- **Tests:** `httpsec` construction tables. Every existing chain that enables a cookie authenticator gains framing protection or the opt-out: about 22 files in `httpsec/`, two in `httpsec/fibersec`, and `test/httpsecconformance/session_cookie_scenarios.go` (task 1.2 lists them).
- **API:** one new exported option.
- **Dependencies:** none.
