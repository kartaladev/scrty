# Spec Delta

## MODIFIED Requirements

### Requirement: Session-reference bearers authenticate against a live session and a live user
When enabled, session-reference authentication SHALL handle requests whose `Authorization` header uses the configured scheme, `Bearer` by default, matched without regard to case, and SHALL treat the presented value as a session identifier with no signed token. On a request where session references are accepted, it SHALL refuse a malformed value before any store lookup, load the session, reload its user by the user reference the session records, never by username, then publish and evaluate exactly as signed bearer tokens are.

#### Scenario: Live session reference
- **WHEN** a request to an endpoint the chain answers carries `Authorization: Bearer <session identifier>` for a live session of a live user
- **THEN** the handler runs with the principal and session in the context

#### Scenario: Malformed reference refused without lookup
- **WHEN** a request carries a bearer value that is not a well-formed session identifier
- **THEN** it is refused with the authentication-required error and the session store is not called

#### Scenario: User reloaded by reference
- **WHEN** a session's user has been renamed since the session was created, and its old username now belongs to another user
- **THEN** the request authenticates as the session's own user

#### Scenario: Reused reference
- **WHEN** a request presents a session identifier superseded by a renewal whose window has ended
- **THEN** it is refused with an error identifiable as both the authentication-required and the reused-session error

#### Scenario: Consumer scheme
- **WHEN** the consumer sets the scheme to `Session` and a request to an endpoint the chain answers carries `Authorization: session <live identifier>`
- **THEN** the request is authenticated

## ADDED Requirements

### Requirement: Session references authenticate only on the chain's own endpoints by default
By default, a session reference SHALL authenticate only on a request whose path is that of an endpoint the chain lists as answering, at its resolved path and with its match kind and path parameters honoured, for any method. On every other request a presented session reference SHALL NOT authenticate. Requests that carry no session reference SHALL be unaffected.

#### Scenario: Resume accepts the reference
- **WHEN** the OpenID Provider is enabled and the login page posts a parked request's handle to the resume endpoint with `Authorization: Bearer <live session identifier>`
- **THEN** the resume is authenticated as the session's user

#### Scenario: Consumer route refuses the reference
- **WHEN** a request to the consumer's own route `/api/v1/vessels` carries `Authorization: Bearer <live session identifier>`
- **THEN** the request is not authenticated by the reference

#### Scenario: Path parameters and subtrees are honoured
- **WHEN** a request `DELETE /oauth2/consents/web-app` carries a live session reference
- **THEN** the request is authenticated, because the consent revocation endpoint is listed with a client path parameter

#### Scenario: The default follows the base path
- **WHEN** the chain is built with base path `/api/v1/auth` and a live session reference is sent to `/api/v1/auth/sessions` and to `/sessions`
- **THEN** the request to `/api/v1/auth/sessions` is authenticated and the request to `/sessions` is not authenticated by the reference

#### Scenario: Other credentials are unaffected
- **WHEN** a request to the consumer's route `/api/v1/vessels` carries an access token the chain's resource server accepts
- **THEN** the request is authenticated by that token as before

#### Scenario: Endpoints disabled in the chain are not covered
- **WHEN** the chain is built without session management and a live session reference is sent to `/sessions`
- **THEN** the request is not authenticated by the reference

### Requirement: A session reference outside the accepted requests is refused without lookup
A request that carries a session reference where references are not accepted SHALL be refused with the authentication-required error, identifiable as a session reference presented outside the requests that accept it, before any session or user store call. The refusal SHALL NOT be charged to the per-source guard and SHALL NOT reveal whether the reference names a live session.

#### Scenario: No store call
- **WHEN** a live session reference is sent to a consumer route outside the accepted requests
- **THEN** the response is the authentication-required refusal and neither the session store nor the user store is called

#### Scenario: Not charged to the source
- **WHEN** one source sends 500 session references to consumer routes outside the accepted requests within one minute
- **THEN** every request is refused as outside the accepted requests, and none is refused as throttled

#### Scenario: Live and unknown references look alike
- **WHEN** a live session reference and an unknown well-formed identifier are each sent to a consumer route outside the accepted requests
- **THEN** both receive the same refusal with the same status, headers and body

#### Scenario: Sender-bound reference
- **WHEN** DPoP is enabled and a request to a consumer route outside the accepted requests carries a session reference with a valid DPoP proof
- **THEN** the request is refused as outside the accepted requests, without checking the proof

### Requirement: The consumer names further requests on which session references authenticate
A consumer SHALL be able to give session-reference authentication a request matcher naming further requests on which a session reference authenticates. The chain's own endpoints SHALL remain accepted whatever the matcher answers. A missing matcher SHALL fail construction with a configuration error.

#### Scenario: Consumer widens to its API
- **WHEN** the consumer gives a matcher for the path prefix `/api/v1` and a live session reference is sent to `/api/v1/vessels` and to `/internal/jobs`
- **THEN** the request to `/api/v1/vessels` is authenticated and the request to `/internal/jobs` is refused as outside the accepted requests

#### Scenario: Previous behaviour restored
- **WHEN** the consumer gives a matcher that matches every request
- **THEN** a live session reference authenticates on every path, as before this change

#### Scenario: Built-in endpoints stay accepted
- **WHEN** the consumer gives a matcher that matches nothing the chain answers, and a live session reference is sent to the session renewal endpoint
- **THEN** the renewal is authenticated

#### Scenario: Missing matcher
- **WHEN** a chain is built with session-reference authentication and a nil request matcher
- **THEN** construction fails with an error identifiable as a configuration error

### Requirement: The session cookie mode is not confined
Confinement SHALL apply to session references presented as bearer values only. A session presented as the chain's session cookie SHALL be judged as before, on every request.

#### Scenario: Cookie on a consumer route
- **WHEN** a chain delivers sessions as cookies and a request to the consumer route `/account` carries a live session cookie
- **THEN** the request is authenticated as before
