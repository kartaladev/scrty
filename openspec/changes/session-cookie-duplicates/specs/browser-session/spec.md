# Spec Delta

## MODIFIED Requirements

### Requirement: A session cookie is judged by the same rules as a session reference
A request carrying the session cookie SHALL be judged exactly as a session reference in the `Authorization` header: the shape check before any lookup, the load by digest, the refusal of a missing or expired session, reuse detection, the user reload, the per-request policy, the throttling of refused references, and the split between a refusal and a dependency failure. A cookie SHALL be read as the session cookie only when its name equals the configured name after trimming space and tab alone.

#### Scenario: Unknown cookie value
- **WHEN** a request carries a well-formed session cookie that names no session
- **THEN** it is refused with the authentication-required error, and the refusal counts against the request's source

#### Scenario: Malformed cookie value
- **WHEN** a request carries a session cookie that is not a well-formed session identifier
- **THEN** it is refused with the authentication-required error before any store lookup

#### Scenario: Two session cookies
- **WHEN** a request carries two cookies with the session cookie's name
- **THEN** it is refused with the authentication-required error before any store lookup, the cookie is left in place, and nothing is counted against the source

#### Scenario: Name padded with Unicode whitespace
- **WHEN** a request carries a cookie named `__Host-scrty-session` preceded by U+2000, and no other session cookie
- **THEN** it is judged as carrying no session cookie, and no session is loaded

#### Scenario: Padded twin beside the real cookie
- **WHEN** a request carries the real session cookie and a cookie of the same name preceded by U+00A0
- **THEN** the real cookie authenticates the request

#### Scenario: Name with space padding
- **WHEN** a request's Cookie header carries ` __Host-scrty-session =<id>` with spaces around the name
- **THEN** the cookie is read as the session cookie

#### Scenario: Superseded identifier after its window
- **WHEN** a request presents, in the cookie, an identifier superseded by a rotation whose grace window has ended
- **THEN** it is refused with an error identifiable as both the authentication-required error and the reused-session error, and the session's family is revoked

#### Scenario: Disabled user
- **WHEN** a request carries the cookie of a session whose user has since been disabled
- **THEN** it is refused with the authentication-required error

#### Scenario: Session store outage
- **WHEN** the session store fails while a request's cookie is loaded
- **THEN** the request fails as a dependency failure, not as a refusal

### Requirement: A refused cookie is expired, an unreadable store keeps it
When the session cookie is refused because its value is malformed or its session is missing, expired, unreadable or reused, the response SHALL expire the cookie. When the session cannot be loaded because a store failed, or the request is refused before its session is judged (its source is over its allowance, the source limiter cannot answer, an unsafe request fails CSRF protection, or the cookie is present more than once), the response SHALL leave the cookie in place.

#### Scenario: Expired session
- **WHEN** a request carries the cookie of an expired session
- **THEN** it is refused with the authentication-required error, and the response expires the cookie

#### Scenario: Store outage
- **WHEN** the session store fails while a request's cookie is loaded
- **THEN** the request fails as a dependency failure, and the response does not touch the cookie

#### Scenario: Source over its allowance
- **WHEN** a request carries a valid session cookie from a source that is over its allowance of refused references
- **THEN** it is refused with the authentication-required error, and the response does not touch the cookie

#### Scenario: Cross-site request
- **WHEN** an unsafe request carries a valid session cookie and no valid CSRF token
- **THEN** it is refused as a cross-site request, the response does not touch the cookie, and nothing is counted against the source

#### Scenario: Cookie present twice
- **WHEN** a request carries the session cookie twice, each with a live session identifier
- **THEN** it is refused with the authentication-required error, and the response carries no `Set-Cookie` for the session cookie

## ADDED Requirements

### Requirement: A duplicated session cookie is refused unjudged and reported
A request that reaches the session cookie's judgement carrying the cookie more than once SHALL be refused, before any lookup, with an error matching both the authentication-required error and a duplicated session cookie. Earlier refusals take precedence: CSRF protection's refusal of a cross-site unsafe request, and the cookie-beside-`Authorization` refusal. The refusal SHALL NOT expire any cookie or count against the source, SHALL be logged through the sampled refusal log without cookie values, and SHALL be reported once as a session-cookie conflict.

#### Scenario: Planted narrower-path cookie
- **WHEN** a chain with a shared cookie domain receives a request carrying the victim's session cookie and an attacker's session cookie of the same name
- **THEN** the request is refused, no cookie is expired, and the victim's next request carrying only her own cookie is authenticated as her

#### Scenario: Not charged
- **WHEN** one source sends 500 requests each carrying the session cookie twice
- **THEN** every request is refused as a duplicated cookie and none is refused as throttled

#### Scenario: Event without values
- **WHEN** a duplicated cookie is refused
- **THEN** one session-cookie-conflict event is reported naming the client address and carrying no cookie value

#### Scenario: Single malformed value still expired
- **WHEN** a request carries the session cookie once with a malformed value
- **THEN** it is refused, the cookie is expired and the source is charged, as before

#### Scenario: Same behaviour across adapters
- **WHEN** a request carrying the session cookie twice reaches the chain through net/http, gin or fiber
- **THEN** each answers with the same refusal and no `Set-Cookie` for the session cookie
