# Design

## Context

See proposal.md for the motivation. The current code path:

- `presentedCookie` (`httpsec/session_cookie.go:408`) returns `("", true)` when the cookie name appears twice.
- `resolve` (`httpsec/session_reference.go:102-106`) treats the empty value as malformed. It charges the source and returns `rejected=true`.
- `Intercept` then calls `s.expire(ex)` (`session_cookie.go:199-200`). That expires `Path=/` with the configured Domain.

The godoc already explains why a duplicate is refused: taking either value would let whoever planted the other choose the session. The expiry and the charge are side effects of reusing the malformed path, not a decision.

## Goals / Non-Goals

**Goals:** a duplicate is refused without destroying the legitimate cookie, without charging the source, and visibly.

**Non-Goals:**

- **Clearing the planted cookie.** The library cannot know its path or domain. A blind expiry removes only the cookie whose attributes match, which is the victim's.
- **Changing cookie-tossing exposure in shared-domain mode.** It is already documented in the `WithSessionCookieDomain` godoc; `__Host-` stays the default.

## Decisions

### D1. Detect the duplicate before the reference pipeline, and refuse unjudged

**Choice.**

- `presentedCookie` returns a distinct `duplicate bool`, so the duplicate never reaches the pipeline.
- `Intercept` returns `ErrDuplicateSessionCookie`, declared as `fmt.Errorf("httpsec: session cookie presented more than once: %w", ErrAuthenticationRequired)`, so it maps to 401 on its own. It is registered in the status table and in `errors_test.go`.
- No `expire`, no `recordSourceFailure`.

```
  Cookie: __Secure-app=<victim>; __Secure-app=<attacker>
     |
  presentedCookie -> duplicate=true
     |                               before: ("", claimed) -> resolve -> malformed
     v                                       -> charge source -> expire Path=/  (victim's)
  refuse ErrDuplicateSessionCookie (401)
     no Set-Cookie, no charge, sampled log, event scrty_session_cookie_conflict
```

**Precedence.** Two earlier refusals run first, and for them no conflict event is emitted:

- CSRF protection (`OrderCSRF`) refuses a cross-site unsafe duplicate request first, on the browser's signals. A same-origin unsafe request's token can only be checked once a session is loaded, so a same-origin duplicate reaches the duplicate refusal (decided at implementation, 2026-12-02);
- the cookie-plus-`Authorization` guard (`OrderSessionCookieGuard`) refuses a duplicate that carries `Authorization`.

**`claimed` semantics.** `presentedCookie` reports `claimed = true` whenever the name appears at least once, duplicates included. Its other callers, `logout.go` and `session_cookie_guard.go`, keep refusing on `claimed`; they change only for the new third result.

**Alternatives considered:**

- **Keep expiring and add the event.** Rejected: the expiry is the harm.
- **Also refuse sign-in while a duplicate is present.** Rejected: sign-in sets a fresh cookie with the same attributes, which replaces the victim's and leaves the planted path-scoped one. That adds nothing, and it blocks a legitimate re-login.

### D2. The event

**Choice.**

- `event.SessionCookieConflict` (`scrty_session_cookie_conflict`) is emitted through the chain's event sink, with `ClientIP` set and no cookie value.
- It is added to `event.Names()`, to the `event` package doc's list (which `TestSecurityEvents_Documented` checks) and as a row of `TestSecurityEvents_Emitted`.
- **One event per refusal, unsampled**, like every chain event. Only the refusal log is sampled, through `logSampled` under its own reason key, `duplicate_session_cookie`. A source that floods duplicates floods the sink. Under the sink contract, absorbing that is the consumer's job (Accepted, below).
- **Why a `scrty_` name.** The nearest OWASP vocabulary names are `input_validation_fail` and `malicious_extraneous`. They describe generic bad input, and operators could not tell a cookie-tossing signal apart from ordinary validation noise. A duplicated session cookie means a second party wrote the session cookie, and the library-specific name keeps that distinct, as `scrty_identifier_conflict` does for its case.

**Override:** the consumer's event sink decides what to do with it, as for every chain event.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Two cookies of the session name (planted twin) | Handled, tested | 401 `ErrDuplicateSessionCookie`; no `Set-Cookie`; no charge; event |
| A flood of duplicates from one source | Handled, tested | Every one refused; never throttled. The source guard only counts judged references |
| The same flood reaching the event sink | Accepted: under the sink contract, rate and volume are the consumer's | One event per refusal; only the refusal log is sampled |
| A duplicate on a cross-site unsafe request, or beside `Authorization` | Handled, tested (existing refusals) | Refused by CSRF or by the cookie guard first; no conflict event, no expiry |
| A duplicate on a same-origin unsafe request without a token | Handled, tested | Refused as a duplicate (401), reported as a conflict, no expiry, no charge |
| A duplicate beside a caller another authenticator already published (an API key, a client certificate) | Accepted, documented, tested (review fix): the cookie guard's refusal keeps its precedence | 401 from the guard, no conflict event, no expiry |
| Logout receiving a duplicate (only if it ever ran before the cookie session's refusal) | Handled, tested (review fix): logout expires the cookie only when it is present exactly once | No expiry of the victim's cookie |
| Logout while a planted twin covers the logout path | Accepted: the cookie session (order 500) refuses before logout (700). Expiring on a duplicate would re-open the server-assisted swap | Logout answers 401 until the planted cookie expires or the user clears cookies. Sign-in still answers, but the next request is refused again |
| A planted twin with `Path=/` under a broader `Domain` | Accepted, documented | Requests to the whole app are refused while it lives: a lockout the attacker can keep up for the cookie's `Max-Age`. This was already possible with a planted junk value, which was never expired because the expiry matches only the configured Domain |
| Swap after the victim's own cookie is gone (her logout, browser restart, idle expiry) | Accepted: cookie tossing in shared-domain mode, documented in `WithSessionCookieDomain` | The planted cookie authenticates on its path. The default `__Host-` cookie avoids this |
| The consumer changes `WithSessionCookieDomain` while persistent cookies exist | Accepted, documented: the godoc advises renaming the cookie when changing its domain | Browsers send both cookies, and every request is refused until the old cookie expires |
| A single malformed value | Handled, tested (unchanged) | 401; cookie expired; charged |
| An attacker-planted cookie stays in the victim's browser | Accepted, documented | Requests on its path keep failing as duplicates until the victim clears cookies or the planted cookie expires. The event lets operators see it |
| Event sink fails | Handled (existing rule) | Logged; the refusal is unchanged |

### D3. No `Clear-Site-Data` on a duplicate refusal (owner decision, 2026-12-02)

**Choice.** A duplicate refusal never sends `Clear-Site-Data`, even when the consumer enabled it for logout.

**Why.**

- It would clear every cookie of the site.
- Whoever plants a twin could trigger it at will.
- The lockout a planted twin causes is accepted and documented instead (Failure modes).

## Risks / Trade-offs

- **[A broken client that duplicates the cookie is no longer self-healed by expiry]** → a correct client never sends the same cookie twice. The event names the problem.

## Migration Plan

Release in the next patch or minor under **Security**. No consumer action is needed.

## References

### Researched (accessed 2026-12-02)

- **D1: cookies of one name with different paths and domains, and their order.** [RFC 6265bis (draft-ietf-httpbis-rfc6265bis-22), §5.8.3 and §8.6](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/):
  - cookies with the same name but different paths or domains can coexist;
  - the `Cookie` header lists longer paths first;
  - a server cannot tell which cookie was set by whom.

### Primary documentation

- **D1: the existing refusal and expiry rules.** Reasoned from scrty's own settled specs (`browser-session`: two session cookies are refused before any lookup; a refused cookie is expired; `security-events`: names outside the OWASP vocabulary carry the `scrty_` prefix) and from the `WithSessionCookieDomain` godoc on cookie tossing.
