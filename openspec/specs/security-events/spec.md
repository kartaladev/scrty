# security-events Specification

## Purpose
Tells the consuming application about every security-relevant outcome scrty decides, as typed events with standard names, so the application can record, alert on and investigate them without parsing logs.

## Requirements

### Requirement: Security events go to an optional consumer sink
The library SHALL emit nothing until the consumer supplies an event sink. Every component that decides a security outcome on a request SHALL accept the sink, and the chain SHALL pass its own sink to the components it builds; a component the consumer also calls outside a chain SHALL take a sink of its own, used only when no chain delivers events for the request, so one outcome is reported once. The sink SHALL be called synchronously on the deciding request, with a context from which the request's cancellation has been removed, and SHALL NOT be able to change the outcome: an error it returns SHALL be ignored, and a panic in it SHALL be recovered and logged without the event's contents. A sink that blocks is the consumer's responsibility, and the documentation SHALL say so.

#### Scenario: No sink
- **WHEN** no sink is configured and a login fails
- **THEN** no event is emitted and the login behaves as before

#### Scenario: Sink sees a failed login
- **WHEN** a sink is configured and a login fails for a wrong password
- **THEN** the sink receives one `authn_login_fail` event for that request

#### Scenario: Panicking sink
- **WHEN** the sink panics on a successful login's event
- **THEN** the login still succeeds, and the panic is logged

#### Scenario: Client already gone
- **WHEN** a login's request context is cancelled after the outcome is decided
- **THEN** the sink still receives the event, with a context that is not cancelled

### Requirement: Events use the OWASP Logging Vocabulary names
Each event SHALL carry a name from the OWASP Logging Vocabulary where one applies, at least:
- `authn_login_success`, `authn_login_successafterfail`, `authn_login_fail`, `authn_login_fail_max`, `authn_login_lock`;
- `authn_password_change`, `authn_password_change_fail`;
- `authn_token_created`, `authn_token_revoked`, `authn_token_reuse`;
- `session_created`, `session_renewed`, `session_expired`, `session_use_after_expire`, `session_logout`;
- `authz_fail`;
- `excess_rate_limit_exceeded`, for a rate-limit refusal;
- `malicious_csrf`, for a CSRF refusal.

Outcomes the vocabulary does not name SHALL use names under a `scrty_` prefix, documented in one list, including second-factor verification, enrolment and removal, passkey binding and removal, recovery start, completion and refusal, re-authentication, a sign-in ended through session management, host refusal, DPoP refusal, certificate-binding refusal, automation-challenge refusal, access-token refusal by a resource server and signing-key rotation.

#### Scenario: Lockout
- **WHEN** an identifier reaches its lockout threshold
- **THEN** the sink receives `authn_login_fail_max` for that request

#### Scenario: Library-specific event
- **WHEN** the chain refuses a request for its host
- **THEN** the sink receives an event named with the `scrty_` prefix that the documented list names for host refusals

#### Scenario: Recovery start for an unknown username
- **WHEN** a recovery start is posted for a username no account has
- **THEN** the sink receives the documented recovery-start event, without a user reference, as it would for a known username

#### Scenario: Component outside a chain
- **WHEN** a consumer resets a user's second factor through the MFA component with a sink of its own, outside any chain
- **THEN** that sink receives the documented second-factor removal event

#### Scenario: CSRF refusal
- **WHEN** a CSRF check refuses a request
- **THEN** the sink receives `malicious_csrf`

#### Scenario: Access token refused
- **WHEN** a resource server refuses an expired access token
- **THEN** the sink receives the documented access-token refusal event, naming the resource server's identifier and the source, and carrying no token

#### Scenario: Refused tokens throttled
- **WHEN** a resource server throttles an address after repeated refused tokens
- **THEN** the sink receives `excess_rate_limit_exceeded`

### Requirement: An event reports what happened, not what was attempted
A creation event, `session_created`, `session_renewed` or `authn_token_created`, SHALL be emitted only after the session it names was stored and its credential handed out. A credential that was issued and then discarded, because its session could not be stored, a racing redemption won, or a rotation's step outlived its window, SHALL produce no creation event. A request whose own context ended before a verdict SHALL produce no failure event. A dependency failure SHALL produce no refusal event.

#### Scenario: Lost redemption race
- **WHEN** two requests redeem one magic link at once and one loses the atomic consume after issuing its credential
- **THEN** the sink receives one `authn_token_created`, for the winner

#### Scenario: Commit fails
- **WHEN** a login's credential is issued and storing its session then fails
- **THEN** the sink receives no `session_created` and no `authn_token_created`

#### Scenario: Store outage at verification
- **WHEN** a bearer request fails because the session store is unavailable
- **THEN** the sink receives no `authn_login_fail` and no `authz_fail`

### Requirement: Events carry context and never a secret
Every event SHALL carry its name, the time from the component's time source, the outcome, the user reference when one is known, the resolved client address, the first-factor kind where relevant, and the session's identifier digest, never the session identifier itself. No event SHALL carry a password, token, code, link secret, key, DPoP proof, certificate, CSRF token or stored hash.

#### Scenario: Token issued
- **WHEN** a login issues an access token
- **THEN** the `authn_token_created` event carries the user reference and no part of the token

#### Scenario: Behind a trusted proxy
- **WHEN** a login from client 203.0.113.7 through trusted proxy 10.20.0.2 fails
- **THEN** the event carries client address 203.0.113.7

### Requirement: The existing observers are delivered as events
The lockout observer's report and the session-reuse observer's report SHALL also be delivered to the sink, as `authn_login_lock` (once per lock, alongside `authn_login_fail_max`) and `authn_token_reuse`, so a consumer needs one sink for every security event. The existing observer options SHALL keep working.

#### Scenario: Session reuse
- **WHEN** a superseded session identifier is presented and its family is revoked
- **THEN** the sink receives `authn_token_reuse`, and a configured reuse observer is still called

### Requirement: The provider reports its security outcomes as events
When a sink is configured, the provider SHALL emit an event for each of these outcomes:
- a grant created;
- consent given, denied or revoked;
- a refused client authentication;
- a replayed authorization code;
- a refresh token reused after its grace window;
- a grant revoked, with its cause;
- a failed back-channel logout delivery;
- a device authorization issued, claimed, approved, denied or exchanged;
- a replayed device code;
- a user-code entry refused by the throttle.

Each event SHALL name the client and the user when known. It SHALL NOT carry a code, handle, token, assertion or secret.

#### Scenario: Refresh-token reuse
- **WHEN** a refresh token is reused after its grace window
- **THEN** one event reports the reuse with the client and user, and one reports the grant revoked for reuse, and neither carries the token

#### Scenario: Reuse of a grant already revoked
- **WHEN** a refresh token is reused after its grace window, on a grant something else has already revoked
- **THEN** one event reports the reuse, and no second revocation is reported

#### Scenario: No sink
- **WHEN** no sink is configured and a code is replayed
- **THEN** no event is emitted, and the replay is still refused and still revokes the grant

#### Scenario: A replayed device code
- **WHEN** a client presents a device code it already exchanged
- **THEN** one event reports the device-code replay with the client and user, and one reports the grant revoked, and neither carries the device code or user code

### Requirement: Administration changes are reported under OWASP names
Administration services SHALL report each committed change to the event sink, using the OWASP Logging Vocabulary where it has a name: `user_created`, `user_updated`, `user_archived` for deactivation, `user_deleted`, `authn_password_change` for an administrator's password reset, `privilege_permissions_changed` for a grant change, `authz_change` for an assignment change, and `authz_admin` for a role's creation, update or deletion. Reactivation and import SHALL use names under the `scrty_` prefix.

#### Scenario: Deactivation
- **WHEN** an administrator deactivates `ada`
- **THEN** the sink receives one `user_archived` event naming `ada`'s identifier

#### Scenario: Import that changed nothing
- **WHEN** an import of `ada` with equal values completes
- **THEN** the sink receives no event

### Requirement: An administration event names its actor, target and changed fields
An administration event SHALL carry the actor's reference, or the system actor's name, the target user's reference or the role name, and the names of the changed fields. It SHALL NOT carry a field's value. Events of other components SHALL leave these empty, except the role-switch event.

#### Scenario: Grant change
- **WHEN** an administrator replaces role `sales`'s grants on `crm/lead`
- **THEN** the `privilege_permissions_changed` event names the administrator as actor, `sales` as target, and `crm/lead` as the changed field

### Requirement: Role switches and identifier conflicts are reported
A successful active-role switch SHALL be reported under a `scrty_`-prefixed name with the user and the role switched to, and SHALL carry the user as actor, the role now active as target, and `active_role` as the changed field. An email login refused because the identifier names two users SHALL be reported under a `scrty_`-prefixed name with no user and no identifier.

#### Scenario: Switch
- **WHEN** `ada` switches her active role to `audit`
- **THEN** the sink receives one role-switch event naming `ada` as user and actor, `audit` as target, and `active_role` as the changed field

#### Scenario: Conflict
- **WHEN** an email login is refused because the identifier names two users
- **THEN** the sink receives one identifier-conflict event that names no user and does not contain the identifier

### Requirement: An access-token event names a local user only when there is one
An event about an access-token caller SHALL carry a user reference only when the caller is a local user: a provider token's user, a linked user, or a mapper's caller not declared external. A claims-only caller, or a mapper's caller declared external, SHALL be reported without a user reference, and never with the external subject in its place.

#### Scenario: Claims-only caller refused at a scope rule
- **WHEN** a claims-only caller is refused by an authorization rule
- **THEN** the sink receives `authz_fail` with no user reference

### Requirement: A duplicated session cookie is reported as a session-cookie conflict
When the chain refuses a request because it carries the session cookie more than once, the sink SHALL receive the documented `scrty_session_cookie_conflict` event, carrying the client address and no cookie value, once per refusal. The event SHALL be in the documented list of library-specific names.

#### Scenario: Conflict reported
- **WHEN** the chain refuses a request carrying two session cookies
- **THEN** the sink receives `scrty_session_cookie_conflict` with the client address and no cookie value

#### Scenario: Earlier refusal reports its own event
- **WHEN** a cross-site unsafe request carrying two session cookies is refused by CSRF protection
- **THEN** the sink receives `malicious_csrf` and no session-cookie-conflict event
