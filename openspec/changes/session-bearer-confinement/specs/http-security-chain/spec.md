# Spec Delta

## MODIFIED Requirements

### Requirement: Unknown session references are throttled per source
The session-reference bearer SHALL, by default, refuse a request before any store lookup when its source has recorded too many refused references within the window, and SHALL record a failure for the source whenever it refuses a presented reference: malformed, unknown, expired, unreadable, reused, or whose user is gone, is not the user the session records, or is not active. A policy refusal of a valid session SHALL NOT be recorded. A load that fails as a dependency failure, such as a session store, cipher or user store outage, and a load the request's own context ended, SHALL NOT be recorded, because no refusal was reached. A reference refused because the request is outside the requests confinement accepts SHALL NOT be recorded, since no reference was judged. The default SHALL be 100 failures per source per minute, in its own limiter namespace.

#### Scenario: Flood of unknown references
- **WHEN** one source presents 100 well-formed unknown references within a minute, and then a live one
- **THEN** the 101st request is refused without a store lookup

#### Scenario: Valid sessions spend nothing
- **WHEN** one source makes 1,000 requests with a live reference
- **THEN** none is refused by the guard

#### Scenario: An outage spends nothing
- **WHEN** one source presents a live reference 101 times within a minute while the session store fails every load with an error that is not a refusal
- **THEN** each request fails as a dependency failure, and none is refused by the guard

#### Scenario: Confinement refusals spend nothing
- **WHEN** confinement is configured and one source sends 500 session references to requests outside the accepted ones within one minute
- **THEN** every request is refused as outside the accepted requests, and none is refused by the guard

## ADDED Requirements

### Requirement: Session references authenticate on every request unless the consumer confines them
By default a session reference SHALL authenticate on any request. A consumer SHALL be able to confine session references by giving a request matcher: a reference SHALL then authenticate only on a request the chain answers, matched by the endpoint's listed path and one of its listed methods, and on a request the matcher matches. A missing matcher SHALL fail construction with a configuration error.

#### Scenario: Default
- **WHEN** confinement is not configured and a live session reference is sent to the consumer route `GET /api/v1/vessels`
- **THEN** the request is authenticated

#### Scenario: Confined to the chain's own endpoints
- **WHEN** the consumer confines with a matcher that matches nothing, and a live session reference is sent to the resume endpoint and to `GET /api/v1/vessels`
- **THEN** the resume is authenticated and the consumer route is refused as outside the accepted requests

#### Scenario: Consumer admits its API
- **WHEN** the consumer confines with a matcher for the path prefix `/api/v1`, and a live session reference is sent to `/api/v1/vessels` and to `/internal/jobs`
- **THEN** the request to `/api/v1/vessels` is authenticated and the request to `/internal/jobs` is refused as outside the accepted requests

#### Scenario: Missing matcher
- **WHEN** a chain is built with session-reference authentication and a nil confinement matcher
- **THEN** construction fails with an error identifiable as a configuration error

### Requirement: Confinement matches the chain's endpoints by path and method
Under confinement, a request SHALL count as one the chain answers only when its path equals an endpoint's listed path, with each path parameter matching one non-empty segment and subtree endpoints matching beneath their path, and its method is one the endpoint lists, a `GET` endpoint also accepting `HEAD`. Paths SHALL be compared as the chain's endpoints compare them, resolved under the base path. An endpoint the chain does not enable SHALL NOT count.

#### Scenario: Path parameter
- **WHEN** confinement is configured and `DELETE /oauth2/consents/web-app` carries a live session reference
- **THEN** the request is authenticated

#### Scenario: Other method on a built-in path
- **WHEN** confinement is configured, form login answers `POST /sign-in/password`, and a live session reference is sent with `GET /sign-in/password` to the consumer's page at that path
- **THEN** the request is refused as outside the accepted requests

#### Scenario: Base path
- **WHEN** confinement is configured with base path `/api/v1/auth`, and a live session reference is sent to `GET /api/v1/auth/sessions` and to `GET /sessions`
- **THEN** the first is authenticated and the second is refused as outside the accepted requests

#### Scenario: Disabled endpoint
- **WHEN** confinement is configured, session management is not enabled, and a live session reference is sent to `GET /sessions`
- **THEN** the request is refused as outside the accepted requests

#### Scenario: HEAD on a GET endpoint
- **WHEN** confinement is configured and `HEAD /session/signals` carries a live session reference
- **THEN** the request is not refused as outside the accepted requests

### Requirement: A confined reference outside the accepted requests is refused without lookup
Under confinement, a request carrying a session reference outside the accepted requests SHALL be refused with an error identifiable both as the authentication-required error and as a session reference not accepted on that request, before any session or user store call and before any sender-constraint proof is checked. Live, unknown and malformed references SHALL receive the same answer. The refusal SHALL be logged through the chain's sampled refusal log without the reference.

#### Scenario: No store call
- **WHEN** a live session reference is sent outside the accepted requests
- **THEN** the response is 401 and neither the session store nor the user store is called

#### Scenario: Live and unknown look alike
- **WHEN** a live session reference and an unknown well-formed identifier are each sent outside the accepted requests
- **THEN** both receive the same status, headers and body

#### Scenario: Sender-bound reference
- **WHEN** DPoP is enabled and a session reference with a valid DPoP proof is sent outside the accepted requests
- **THEN** it is refused as outside the accepted requests without checking the proof

#### Scenario: Other credentials unaffected
- **WHEN** confinement is configured and a request to `/api/v1/vessels` carries an access token the chain's resource server accepts, or carries no credential
- **THEN** the request is handled as without confinement

### Requirement: The session cookie mode is not confined
Confinement SHALL apply to session references presented as bearer values only. A session presented as the chain's session cookie SHALL be judged as before, on every request.

#### Scenario: Cookie on a consumer route
- **WHEN** a chain delivers sessions as cookies and a request to the consumer route `/account` carries a live session cookie
- **THEN** the request is authenticated as before
