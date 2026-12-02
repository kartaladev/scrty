# Design

## Context

- **The headers layer.** `EnableSecurityHeaders` (`httpsec/headers.go:190`) is off by default, as the settled requirement "Security headers are off until enabled" states. Once enabled, its default document profile sends:
  - a nonce-based CSP that includes `frame-ancestors 'none'`;
  - `X-Content-Type-Options: nosniff`;
  - `Referrer-Policy`;
  - `Cross-Origin-Opener-Policy`;
  - HSTS on secure requests.
- **The CSRF precedent.** A chain that registers a `CookieAuthenticator` and makes no CSRF decision already fails construction (`refuseCookiesWithoutCSRF`, `httpsec/csrf.go:628`, called from `config.validate()` at `httpsec/options.go:540`). The trigger is `hasCookieAuthenticator(c)`, and the explicit opt-out is `WithoutCSRFProtection`.
- **The framing precedent.** `EnableOIDCProvider` already refuses a chain whose security headers do not forbid framing (`checkFrameAncestors`, `httpsec/oidc_provider.go:1303-1318`), through `securityHeaders.forbidsFraming()` (`httpsec/headers.go:405`). That check reads the document profile's enforced CSP and accepts only a `frame-ancestors` of `'none'`, `'self'` and named https origins. A removed CSP, a report-only CSP (which browsers do not enforce for `frame-ancestors`), a missing directive or a wildcard source all fail it. Its waiver is `WithOIDCPagesCarryFrameAncestors`.
- **Who triggers it.** The built-in cookie authenticator is `sessionCookie` (`EnableSessionCookie`), which declares `AuthenticatesByCookie()` (`httpsec/session_cookie.go:90`). A consumer's interceptor declares the same. Flow cookies that authenticate no request (magic-link, passkey and OIDC login state, OIDC authorize and end-session) do not declare it, exactly as for the CSRF rule.
- **What a cookie chain without the layer exposes.** Its documents can be framed by any site (clickjacking), sniffed as another type, and referred with full URLs. This is the ASVS 5.0 V3.4 set. Clickjacking (3.4.6) is the part that matters with an ambient cookie. `SameSite=Lax` already keeps the cookie off cross-site subframes in current browsers. The headers are defence in depth, hence the Low severity.

## Goals / Non-Goals

**Goals:**
- No cookie chain builds unless its pages forbid framing, or the consumer states that something else does.
- Same trigger and same shape as the CSRF rule, and the same framing test as the OIDC provider, so there is one rule to learn and one check.

**Non-Goals:**
- **Turning the layer on by default.** The settled requirement "Security headers are off until enabled" stands, unmodified: `WithoutSecurityHeaders` enables nothing. The layer's nonce CSP with `strict-dynamic` can break an existing page that uses inline scripts without the nonce, so enabling it silently would degrade pages in ways the consumer did not choose. Forcing a decision is the safe default (`library-design.md` rule 1) without that surprise. A consumer who cannot adopt the nonce CSP yet enables the layer with a framing-only policy (D2), which breaks nothing.
- **Requiring the other headers' content.** Only framing is checked, because it is the one header whose absence lets another site act through the user's ambient cookie (clickjacking). `nosniff`, HSTS and Referrer-Policy are on in every profile the layer builds unless the consumer removes them, which is the consumer's stated choice.
- **Widening the trigger to flow cookies.** They authenticate no request, the CSRF rule draws the same boundary, and widening it would split one rule into two. Accepted (see Failure modes).
- **Checking which headers a proxy sets.** The opt-out is the consumer's statement. The library cannot verify it.

## Decisions

### D1. Refuse a cookie chain whose pages may be framed

- **Mechanism.**
  - A new `config` field `headersOptOut` (in `httpsec/options.go`, beside the other construction fields), set by `WithoutSecurityHeaders()`.
  - A new check, `refuseCookiesWithoutFramingProtection`, in `httpsec/headers.go`, called from `config.validate()` right after `refuseCookiesWithoutCSRF`, so it runs after all options are applied and the order of options does not matter:
    - the layer and the opt-out both given → `ErrConfig`, "give one or the other", whatever the chain authenticates with;
    - `hasCookieAuthenticator(c)`, no opt-out, and either no layer or a layer whose `forbidsFraming()` is false → `ErrConfig`, naming the risk, the framing-only policy of D2, and the opt-out.
  - The layer is found with `findInterceptor[*securityHeaders](c)`, as `checkFrameAncestors` does.
- **Order of errors.** The checks run in this order, and the first error is returned:
  1. option-level checks inside `c.enabled`, including the OIDC provider's `checkFrameAncestors`;
  2. `refuseCookiesWithoutCSRF`;
  3. `refuseCookiesWithoutFramingProtection`.
- **OIDC provider chains.** The two waivers are independent. `WithoutSecurityHeaders` does not satisfy the OIDC provider's own framing check: an OIDC-provider chain that opts out of the layer must also give `WithOIDCPagesCarryFrameAncestors`, and the OIDC error, which comes first, says so.
- **Default:** a cookie chain must enable the layer with a document profile that forbids framing, or opt out. A chain with no cookie authenticator is unaffected, and may give the opt-out harmlessly.
- **Override:** `WithoutSecurityHeaders()`. Its godoc states:
  - that the chain then sends no security headers;
  - that the deployment must set `frame-ancestors` (or `X-Frame-Options: DENY`), `nosniff`, HSTS and a Referrer-Policy elsewhere;
  - that the library cannot check this.
- **Rejected:**
  - **A WARN at construction** (audit option B): a log nobody reads leaves the gap unhandled, and `defensive-coding.md` counts that as silent.
  - **Triggering only on `EnableSessionCookie`**: it would miss a consumer's own cookie authenticator, which has the same exposure, and it would split one rule into two.
  - **Checking only that the layer is registered:** a consumer could remove the CSP, switch it to report-only, or omit `frame-ancestors`, and the rule would pass while clickjacking stayed open. That would accept a configuration and quietly degrade the guarantee the rule exists for (`library-design.md` rule 4). Decided by the owner, 2026-12-02.

### D2. Two ways in, named in every message and document

- **Full protection:** `EnableSecurityHeaders()` with its default profile, which includes `frame-ancestors 'none'`.
- **Framing only, for pages not ready for the nonce CSP:** `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`. It sends `nosniff`, Referrer-Policy, COOP and HSTS as the layer does, and a CSP that restricts nothing but framing, so no inline script breaks. A page that must be framed by its own origin uses `'self'`.
- **Godoc:**
  - `EnableSessionCookie` and `CookieAuthenticator` name both construction rules, CSRF and framing.
  - `EnableSecurityHeaders` states the requirement and shows the framing-only form.
  - `WithoutSecurityHeaders` states what it gives up, and that an OIDC-provider chain also needs `WithOIDCPagesCarryFrameAncestors`.
- **`httpsec/doc.go`**, in the browser-session section.
- **The README:** the cookie example adds `EnableSecurityHeaders()`, and a "Security headers" paragraph beside the CSRF one shows both forms.
- **The CHANGELOG** gets `### Security` (F4) and `### BREAKING` entries, each naming both ways in and the opt-out.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Cookie chain with neither option | Handled, tested (1.1) | `ErrConfig` from `New`, naming the framing-only policy and the opt-out |
| Cookie chain with the layer but the CSP removed, report-only, without `frame-ancestors`, or with a wildcard source | Handled, tested (1.1) | The same `ErrConfig`: `forbidsFraming()` is false |
| Cookie chain with the framing-only policy | Handled, tested (1.1) | Builds; responses carry `frame-ancestors 'none'` and the layer's other headers |
| Cookie chain whose framing is forbidden only in a route-matched profile | Handled, tested (1.1) | `ErrConfig`: the document profile must forbid framing on its own; only the document profile is visible at construction, as for the OIDC check |
| Cookie chain with a route-matched profile that does not forbid framing (its CSP removed, report-only, without `frame-ancestors`, or with a wildcard source) | Handled, tested (whole-branch review, reproduced) | `ErrConfig` naming the profile: every profile a cookie chain can serve must forbid framing. `APIHeaders()` and a profile built with `WithCSP(StrictCSP())` already do; `NewHeaderProfile()` with no editor sends no header and is refused |
| CSP directive separated by non-ASCII whitespace (`frame-ancestors\u00a0'none'`), or named under Unicode case folding (`frame-ance\u017ftors`) | Handled, tested (whole-branch review, reproduced) | Refused: the policy is split on ASCII whitespace only and names compare in ASCII case only, as CSP parsing does, so the directive is unknown to a browser and to the check alike |
| A `frame-ancestors` directive holding a non-ASCII character (an un-encoded internationalised origin, `https://bücher.example`) | Handled, tested (re-review, reproduced) | A browser drops a non-ASCII directive (CSP3 §2.2.1), so the check skips it too and a later directive decides; with nothing else, the chain is refused. A typed policy is judged on its rendered text, so both paths agree. Use the punycode form |
| An empty `frame-ancestors` (no sources) | Accepted | Refused, although a browser treats it as `'none'`: the safe direction, and the error names `'none'` |
| A typed `WithCSP` source holding whitespace (`"https://a.example http://b.example"`) | Handled, tested (whole-branch review, reproduced) | Each source is split and judged, so the hidden http origin is refused |
| Route profiles on an OIDC-provider chain that is not a cookie chain | Accepted (D1) | Only the document profile is checked, as for the provider's framing check before this change; route profiles are checked when the chain is a cookie chain |
| CSP value joining several policies with commas | Handled, tested (whole-branch review, reproduced) | Each policy is judged; framing is forbidden when any enforced policy forbids it, because a browser enforces every policy |
| OIDC-provider chain with `WithOIDCPagesCarryFrameAncestors` and a layer whose CSP has no `frame-ancestors` | Accepted, documented (D2) | `ErrConfig`: the waiver covers the provider's own pages, not the chain's other pages. Add `frame-ancestors` to the layer's policy, or opt out of the layer entirely |
| A handler sets its own `Content-Security-Policy` without `frame-ancestors` | Accepted, documented (D2) | The handler's header wins, as the settled `security-headers` requirement says, so that page can be framed. Construction cannot see handler headers |
| Consumer cookie authenticator with neither option | Handled, tested (1.1) | The same `ErrConfig` |
| Both options given | Handled, tested (1.1) | `ErrConfig`, "give one or the other" |
| `WithoutSecurityHeaders()` before or after the cookie option | Handled, tested (1.1) | The same result either way: the check runs after all options |
| Bearer-only chain with neither option | Handled, tested (1.1) | Builds, unchanged |
| Bearer-only chain with the opt-out | Handled, tested (1.1) | Builds; the opt-out is harmless |
| CSRF and framing both missing | Handled, tested (1.1) | The CSRF error, which is checked first |
| OIDC-provider cookie chain with the opt-out and without `WithOIDCPagesCarryFrameAncestors` | Handled, tested (1.1) | The OIDC framing error, which is checked first and names its own waiver |
| Flow cookies (magic link, passkey, OIDC login state, authorize, end-session) on a chain with no cookie authenticator | Accepted, same boundary as the CSRF rule | No refusal. Those cookies authenticate no request; the doc says headers are still recommended |
| The opt-out is used but the proxy sets nothing | Accepted, documented (D1) | No headers. The opt-out's godoc names what must be set elsewhere |
| A consumer interceptor ahead of the layer writes a response | Accepted (existing, settled `security-headers` requirement) | That response carries no headers. The godoc already says so |
| Existing tests, examples or kits building a cookie chain | Handled (1.2) | Updated in the same change, so the tree stays green. The set is listed in task 1.2 |

## Risks / Trade-offs

- [Every consumer with a cookie chain and no framing protection gets a construction error on upgrade] → The message names the framing-only policy and the opt-out, and the CHANGELOG entry under **BREAKING** shows the one-line fix. It fails at construction, never at runtime.
- [A consumer whose existing layer omits `frame-ancestors` is refused too] → Intended: that chain was open to framing. The message says which directive to add.

## Migration Plan

- Pages ready for the nonce CSP: add `EnableSecurityHeaders()`.
- Pages not ready for it: add `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`, then move to the full policy later.
- An existing layer with a custom CSP: add `frame-ancestors 'none'` (or `'self'`, or named https origins) to it.
- A proxy or CDN that sets the headers: `WithoutSecurityHeaders()`.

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

- **D1, the trigger and shape, and the framing test.** Reasoned from scrty's own settled specs (`csrf-protection` "Cookie authentication cannot be enabled without CSRF protection", `security-headers`, and the OIDC provider's existing framing check).
- **D1, report-only does not enforce `frame-ancestors`.** [CSP Level 3, §6.4.2 frame-ancestors](https://www.w3.org/TR/CSP3/#directive-frame-ancestors): the directive is not supported in a report-only policy.
