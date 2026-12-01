# Proposal

## Why

When a request carries the session cookie twice, the chain refuses it, which is correct and deliberate. But it also **expires the cookie** with `Path=/` and the configured Domain. The duplicate reaches the "malformed reference" path: `presentedCookie` returns `("", claimed=true)`, and the empty value fails `ValidIdentifier`. So it is judged and expired, and charged to the source, as if one bad value had been sent.

In shared-domain mode (`__Secure-` with `WithSessionCookieDomain`), a subdomain that can set cookies can exploit this:
1. It plants its own session identifier with a narrower path, such as `Path=/account`.
2. The victim's next request carries both cookies. It is refused, and the response deletes the victim's `Path=/` cookie.
3. From then on `/account/*` runs as the attacker's session, which is a session swap. At minimum the attacker gets a repeatable forced logout.

This change removes the server's part in that swap: the server no longer deletes the victim's cookie for the attacker. It does not close cookie tossing in shared-domain mode, which the `WithSessionCookieDomain` godoc already accepts. A sibling host can still overwrite a same-path cookie. Once the victim's own cookie is gone (her logout, a browser restart for the default non-persistent cookie, or idle expiry), a planted cookie authenticates on its path. The cost is a lockout in place of the swap: while a planted twin is present, requests on its path, logout included, are refused (design, Failure modes).

**REPRODUCED** in a disposable v0.7.0 export by `TestSessionCookie_DuplicateKeepsVictimCookie` (`__Secure-app`, `WithSessionCookieDomain("example.com")`).
- The duplicate request was refused and emitted `Set-Cookie: __Secure-app=; Path=/; Domain=example.com; Max-Age=0; …`.
- A following request carrying only the planted cookie ran the handler as the attacker.

The existing test `TestSessionCookie_RefusalExpires` pins the expiry for this case, so it changes too.

## What Changes

- A request carrying the session cookie more than once is refused with the authentication-required error, identifiable as `ErrDuplicateSessionCookie`, **without expiring the cookie and without charging the source**. It never reached a judgement of a reference, so nothing about it was refused as a guess.
- The refusal is logged through the chain's sampled refusal log and reported as a new security event, `event.SessionCookieConflict` (`scrty_session_cookie_conflict`). The event carries the client address, never a cookie value.
- **Unchanged:**
  - a single malformed, unknown, expired or reused value is still expired and charged;
  - the default `__Host-` cookie, whose path cannot vary, is unaffected in practice;
  - the cookie-plus-`Authorization` refusal.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `browser-session`:
  - the "refused cookie is expired" requirement lists a duplicated cookie among the refusals that leave the cookie in place;
  - a new requirement covers the duplicate refusal, its event and the fact that it is not charged;
  - the "judged by the same rules" requirement's "Two session cookies" scenario states that the cookie is left in place and nothing is counted.
- `security-events`: a new requirement names the session-cookie-conflict event.

## Impact

- **Code:**
  - `httpsec/session_cookie.go`: the duplicate branch, before the reference pipeline;
  - `httpsec/errors.go`: the sentinel and its status;
  - `event`: one event name, with `httpsec/events_emitted_test.go` listing it.
- **Tests:**
  - `httpsec/session_cookie_test.go`: `TestSessionCookie_RefusalExpires` loses its duplicate row, and a new duplicate test is added;
  - `test/httpsecconformance/session_cookie_scenarios.go` gains a duplicate scenario across net/http, gin and fiber.
- **Consumers:** additive, and a security fix. Recorded under **Security** in `CHANGELOG.md`.
- **Dependencies:** no behavioural dependency. Shared files need a rebase in whichever order the changes land:
  - `httpsec/errors.go` and `errors_test.go` with `password-verification-limits`, `session-bearer-confinement` and `password-reset`;
  - `httpsec/session_cookie_test.go` with `session-bearer-confinement`;
  - `event/*` and `httpsec/events_emitted_test.go` with `admin-groups-organizations`.
