# Spec Delta

## MODIFIED Requirements

### Requirement: A refused cookie is expired, an unreadable store keeps it
When the session cookie is refused because its session is missing, expired, unreadable or reused, the response SHALL expire the cookie. When the session cannot be loaded because a store failed, or the request is refused before its session is judged (its source is over its allowance, the source limiter cannot answer, an unsafe request fails CSRF protection, or the cookie is present more than once), the response SHALL leave the cookie in place.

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
A request carrying the session cookie more than once SHALL be refused with an error identifiable both as the authentication-required error and as a duplicated session cookie, before any session lookup. The refusal SHALL NOT expire any cookie, SHALL NOT be counted against the source, SHALL be logged through the sampled refusal log without any cookie value, and SHALL be reported as a session-cookie-conflict security event carrying the client address.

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
