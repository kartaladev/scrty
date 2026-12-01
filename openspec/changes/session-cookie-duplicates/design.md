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

**Alternatives considered:**

- **Keep expiring and add the event.** Rejected: the expiry is the harm.
- **Also refuse sign-in while a duplicate is present.** Rejected: sign-in sets a fresh cookie with the same attributes, which replaces the victim's and leaves the planted path-scoped one. That adds nothing, and it blocks a legitimate re-login.

### D2. The event

**Choice.**

- `event.SessionCookieConflict` (`scrty_session_cookie_conflict`) is emitted through the chain's event sink with the client address and the request path's first segment only, never a cookie value.
- It is added to `event.Names()` and to `httpsec/events_emitted_test.go`.

**Override:** the consumer's event sink decides what to do with it, as for every chain event.

## Failure modes

| Failure | State | What the caller sees |
|---|---|---|
| Two cookies of the session name (planted twin) | Handled, tested | 401 `ErrDuplicateSessionCookie`; no `Set-Cookie`; no charge; event |
| A flood of duplicates from one source | Handled, tested | Every one refused; never throttled. The source guard only counts judged references; the event is sampled |
| A single malformed value | Handled, tested (unchanged) | 401; cookie expired; charged |
| An attacker-planted cookie stays in the victim's browser | Accepted, documented | Requests on its path keep failing as duplicates until the victim clears cookies or the planted cookie expires. The event lets operators see it |
| Event sink fails | Handled (existing rule) | Logged; the refusal is unchanged |

## Risks / Trade-offs

- **[A broken client that duplicates the cookie is no longer self-healed by expiry]** → a correct client never sends the same cookie twice. The event names the problem.

## Migration Plan

Release in the next patch or minor under **Security**. No consumer action is needed.

## References

### Researched (accessed 2026-12-02)

- **D1: cookies of one name with different paths and domains, and their order.** [RFC 6265bis (draft-ietf-httpbis-rfc6265bis), §5.7.3 and §8.6](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/):
  - cookies with the same name but different paths or domains can coexist;
  - the `Cookie` header lists longer paths first;
  - a server cannot tell which cookie was set by whom.

### Primary documentation

- **D1: the existing refusal and expiry rules.** Reasoned from scrty's own settled specs (`browser-session`: a duplicated cookie is refused; refused cookies are expired) and from the `WithSessionCookieDomain` godoc on cookie tossing.
