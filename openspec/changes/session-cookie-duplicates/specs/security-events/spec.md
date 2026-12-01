# Spec Delta

## ADDED Requirements

### Requirement: A duplicated session cookie is reported as a session-cookie conflict
When the chain refuses a request because it carries the session cookie more than once, the sink SHALL receive the documented `scrty_session_cookie_conflict` event, carrying the client address and no cookie value, once per refusal. The event SHALL be in the documented list of library-specific names.

#### Scenario: Conflict reported
- **WHEN** the chain refuses a request carrying two session cookies
- **THEN** the sink receives `scrty_session_cookie_conflict` with the client address and no cookie value

#### Scenario: Earlier refusal reports its own event
- **WHEN** an unsafe request carrying two session cookies and no CSRF token is refused by CSRF protection
- **THEN** the sink receives `malicious_csrf` and no session-cookie-conflict event
