# Design

## Context

- **The headers layer.** `EnableSecurityHeaders` (`httpsec/headers.go:190`) is off by default, as the settled requirement "Security headers are off until enabled" states. Once enabled, its default document profile sends:
  - a nonce-based CSP that includes `frame-ancestors 'none'`;
  - `X-Content-Type-Options: nosniff`;
  - `Referrer-Policy`;
  - `Cross-Origin-Opener-Policy`;
  - HSTS on secure requests.
- **The CSRF precedent.** A chain that registers a `CookieAuthenticator` and makes no CSRF decision already fails construction (`refuseCookiesWithoutCSRF`, `httpsec/csrf.go:625`). The trigger is `hasCookieAuthenticator(c)`, and the explicit opt-out is `WithoutCSRFProtection`.
- **Who triggers it.** The built-in cookie authenticator is `sessionCookie` (`EnableSessionCookie`), which declares `AuthenticatesByCookie()` (`httpsec/session_cookie.go:90`). A consumer's interceptor declares the same.
- **What a cookie chain without the layer exposes.** Its documents can be framed by any site (clickjacking), sniffed as another type, and referred with full URLs. This is the ASVS 5.0 V3.4 set. Clickjacking (3.4.6) is the part that matters with an ambient cookie. `SameSite=Lax` already keeps the cookie off cross-site subframes in current browsers. The headers are defence in depth, hence the Low severity.

## Goals / Non-Goals

**Goals:**
- No cookie chain builds without a stated decision on security headers.
- Same trigger and same shape as the CSRF rule, so there is one rule to learn.

**Non-Goals:**
- **Turning the layer on by default.** The settled requirement "Security headers are off until enabled" stands. The layer's nonce CSP with `strict-dynamic` can break an existing page that uses inline scripts without the nonce, so enabling it silently would degrade pages in ways the consumer did not choose. Forcing a decision is the safe default (`library-design.md` rule 1) without that surprise.
- **Checking which headers a proxy sets.** The opt-out is the consumer's statement. The library cannot verify it.

## Decisions

### D1. Refuse a cookie chain with no decision on security headers

- **Mechanism.**
  - A new `config` field `headersOptOut`, set by `WithoutSecurityHeaders()`.
  - A new check, `refuseCookiesWithoutHeaders`, run beside `refuseCookiesWithoutCSRF` after all options are applied, so the order of options does not matter:
    - the layer and the opt-out both given → `ErrConfig`, "give one or the other";
    - no layer, no opt-out, and `hasCookieAuthenticator(c)` → `ErrConfig`, naming the risk and both options.
  - "Layer given" is detected the way `refuseCookiesWithoutCSRF` detects the CSRF layer: by looking for the layer's interceptor among the registrations.
- **Default:** a cookie chain must give one of the two options. A chain with no cookie authenticator is unaffected.
- **Override:** `WithoutSecurityHeaders()`. Its godoc states:
  - that the chain then sends no security headers;
  - that the deployment must set `frame-ancestors` (or `X-Frame-Options: DENY`), `nosniff`, HSTS and a Referrer-Policy elsewhere;
  - that the library cannot check this.
- **Rejected:**
  - **A WARN at construction** (audit option B): a log nobody reads leaves the gap unhandled, and `defensive-coding.md` counts that as silent.
  - **Triggering only on `EnableSessionCookie`**: it would miss a consumer's own cookie authenticator, which has the same exposure, and it would split one rule into two.

### D2. Documentation

- **Godoc:**
  - `EnableSessionCookie` and `CookieAuthenticator` name both construction rules, CSRF and headers.
  - `EnableSecurityHeaders` states the requirement.
  - `WithoutSecurityHeaders` states what it gives up.
- **`httpsec/doc.go`**, in the browser-session section.
- **The README** cookie example adds `EnableSecurityHeaders()`.
- **The CHANGELOG** gets **Security** (F4) and **Breaking** entries, each naming both ways out.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Cookie chain with neither option | Handled, tested (1.1) | `ErrConfig` from `New`, naming both options |
| Consumer cookie authenticator with neither option | Handled, tested (1.1) | The same `ErrConfig` |
| Both options given | Handled, tested (1.1) | `ErrConfig`, "give one or the other" |
| `WithoutSecurityHeaders()` before or after the cookie option | Handled, tested (1.1) | The same result either way: the check runs after all options |
| Bearer-only chain, or a chain with neither option | Handled, tested (1.1) | Builds, unchanged |
| The opt-out is used but the proxy sets nothing | Accepted, documented (D1) | No headers. The opt-out's godoc names what must be set elsewhere |
| A consumer interceptor ahead of the layer writes a response | Accepted (existing, settled `security-headers` requirement) | That response carries no headers. The godoc already says so |
| Existing tests, examples or kits building a cookie chain | Handled (1.2) | Updated in the same change, so the tree stays green |

## Risks / Trade-offs

- [Every consumer with a cookie chain gets a construction error on upgrade] → The message names both options, and the CHANGELOG entry under **Breaking** shows the one-line fix. It fails at construction, never at runtime.

## Migration Plan

Add `EnableSecurityHeaders()` (recommended), or `WithoutSecurityHeaders()` when a proxy sets the headers.

## References

### Researched (accessed 2026-12-02)

- **D1, which headers a browser application needs.** [ASVS 5.0.0 V3 Web Frontend Security](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x12-V3-Web-Frontend-Security.md):
  - 3.4.1 (HSTS);
  - 3.4.3 (CSP);
  - 3.4.4 (`nosniff`);
  - 3.4.5 (Referrer-Policy);
  - 3.4.6 (`frame-ancestors`; X-Frame-Options is described as obsolete).
- **D1, the 4.0.3 equivalents.** [ASVS 4.0.3 V14.4](https://github.com/OWASP/ASVS/blob/v4.0.3/4.0/en/0x22-V14-Config.md). Mapping them onto 5.0 is our inference.
- **D1, recommended values.** [OWASP HTTP Headers Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html).
- **D1, established practice is headers on by default.**
  - [Spring Security, default headers](https://docs.spring.io/spring-security/reference/servlet/exploits/headers.html);
  - [Django security middleware (5.1)](https://docs.djangoproject.com/en/5.1/ref/middleware/);
  - [helmet](http://helmet.js.org/);
  - [Rails configuration](https://guides.rubyonrails.org/configuring.html).

  None refuses to start without headers. scrty's refusal is stricter, which follows from keeping the layer off by default (Non-Goals).

### Primary documentation

- **D1, the trigger and shape.** Reasoned from scrty's own settled specs (`csrf-protection` "Cookie authentication cannot be enabled without CSRF protection", `security-headers`).
