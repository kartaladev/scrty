# http-error-propagation Specification

## Purpose

Defines how scrty's HTTP layer reports a refusal: as a typed error handed to the consumer's own error handling, mapped to a status by one public table, and answered by default with nothing but a status code, so no internal detail reaches a client unless the consumer chooses to render it.

## Requirements

### Requirement: Refusals propagate as errors, unrendered
Interceptors and guards SHALL report every refusal by returning an error. The library SHALL NOT write a response body for a refusal. The error reaching the consumer's error handling SHALL be the refusal error itself, or an error wrapping it, so the consumer can identify the refusal by error identity or type. The core module SHALL NOT include a problem-details or other body renderer. The one renderer the library offers SHALL be the opt-in integration module the problem-details-rendering capability defines, which the core does not depend on. The one exception SHALL be the OpenID Provider's protocol endpoints: authorization, resume, token, revocation, introspection, UserInfo, end-session and its confirmation. They SHALL answer protocol errors in the form their standards fix, as the `oidc-provider-*` capabilities state. They SHALL report through the chain's error handling only the failures the protocol does not let them answer themselves: an invalid client or redirect URI at the authorization endpoint, a refused `id_token_hint` at the end-session endpoint, and dependency failures.

#### Scenario: Consumer identifies the refusal
- **WHEN** a request is refused because the account is locked
- **THEN** the error reaching the consumer's error handler is identifiable as the account-locked refusal

#### Scenario: No body from the library
- **WHEN** any refusal occurs and the consumer's error handler writes nothing
- **THEN** no bytes written by the library appear in the response body

#### Scenario: Provider token endpoint error
- **WHEN** a token request presents an expired authorization code and no error handler is configured
- **THEN** the response is 400 with the JSON body `{"error":"invalid_grant"}` and `Cache-Control: no-store`

#### Scenario: Unredirectable authorization error
- **WHEN** an authorization request names an unregistered redirect URI and the consumer's error handler renders a page
- **THEN** the consumer's error handler receives the refusal, and the library writes no body of its own

#### Scenario: The core renders nothing with prblm absent
- **WHEN** a consumer's module requires only the core and a request is refused with no error handler configured
- **THEN** the response has an empty body, and `github.com/kartaladev/prblm` is not in the consumer's module graph

### Requirement: Refusal errors are a stable public contract
The library SHALL expose distinguishable public refusal errors for at least these cases:
- authentication required;
- a password verification refused because every verification slot stayed busy;
- malformed login;
- request too large;
- an unknown MFA method named in a second-factor path;
- an MFA method the session's user may not use;
- a request to the MFA method-listing endpoint from a session that owes no MFA challenge;
- a refused account recovery, whatever the cause: an unknown user, a disabled user, a wrong or spent proof, or an unknown, spent or cancelled completion token;
- a malformed recovery: the wrong number or kinds of proofs, a proof kind that is not enabled, or a reported loss the user does not hold;
- a held recovery presented for completion before its hold ends;
- a request refused during a recovery cool-down;
- a saved-code regeneration from a session whose latest authentication is outside the freshness window;
- a passkey assertion refused as a suspected clone;
- a passkey assertion from a suspended credential;
- a passkey assertion from a credential that is still pending;
- a passkey registration refused by the attestation policy;
- a passkey registration beyond the user's passkey limit;
- a passkey registration or removal from a session below the account's assurance or outside the freshness window;
- a passkey identifier that names no passkey of the session's user;
- a session renewal that lost a concurrent renewal of the same session;
- a session renewal refused because its family has renewed too often;
- a session identifier presented after its supersession window, which SHALL also be identifiable as the session-expired refusal of the session capability;
- a cross-site request refused by CSRF protection, whatever layer refused it: Fetch Metadata, Origin or token;
- a request whose resolved host is not an allowed host;
- a missing or invalid DPoP proof, a bound token presented without a proof from its key, or a proof without a required server nonce, the last also identifiable as its own nonce-required refusal;
- a certificate-bound token presented without its certificate;
- a request refused by the automation-challenge verifier;
- a new password refused by the password policy, which SHALL name the rule that refused it;
- a session handle that names no live sign-in of the requesting user;
- an access token a resource server refused;
- insufficient user authentication of an access-token caller (its sign-in too old for a recency guard, an unmet MFA requirement, or a per-request challenge it cannot hold), which SHALL also be identifiable as the reauthentication-required refusal and SHALL carry a window only in the recency case;
- a password login for an inactive account, which by default SHALL reach the chain only beneath the authentication-failed refusal.

The password-reused refusal of the password-policy capability SHALL be identifiable both as itself and as the password-policy refusal.

A refused recovery SHALL be identifiable as the authentication-failed refusal, so it reads to the client like a failed login. A refused passkey ceremony (an invalid, spent or mismatched challenge, a missing ceremony cookie, an unknown credential, a user-handle mismatch or a signature that does not verify) SHALL be identifiable as the authentication-failed refusal without a sentinel of its own. As a second factor it SHALL be the invalid second-factor code refusal.

A refusal a core already names SHALL be reported as that core's own error rather than restated under a second name. In particular, a policy that denies without giving a reason SHALL be reported as the security-policy capability's reasonless-deny error, because the policy engine already substitutes it: a second sentinel for the same condition would be unreachable, and a consumer matching one identity would miss the other. Where this capability's own refusal and a core's name the same condition, the chain SHALL wrap the core's with its own so that either identity matches.

It SHALL also expose one challenge error type, whose kinds include account recovery, and SHALL map the refusal errors that the authentication, authorization, session, security-policy, second-factor and passkey cores define. A challenge error SHALL carry its challenge kind, the pending session when one exists, and the access token issued with it when one was issued, together with that token's type (`Bearer`, or `DPoP` for a session bound to a proof key). It SHALL carry no token type when it carries no token. A challenge error of the second-factor kind SHALL also carry the session user's usable MFA methods, each with its name, its channel and whether it has a begin step, computed by the one function the security policies use to decide usability; when that computation fails, the request SHALL be refused with the failure instead of the challenge, and SHALL NEVER carry an empty or partial list. No refusal error's text SHALL contain an access token, a session handle, a submitted credential, a method name, a challenge, a credential ID, a user handle, a DPoP proof, a certificate, a CSRF token, a candidate password or a forwarded host. A refusal caused by a consumer-supplied dependency SHALL carry fixed library text, with the dependency's error reachable by identity and type, as the diagnostic-redaction capability requires; this SHALL NOT change the status it maps to.

#### Scenario: Challenge error contents
- **WHEN** form login is challenged for a second factor
- **THEN** the challenge error carries the second-factor kind, the pending session, the token and the token type `Bearer`

#### Scenario: Challenge carries the usable methods
- **WHEN** TOTP and a challenge method named `passkey` are configured, `u-1` is enrolled on both, and `u-1`'s password login is challenged for a second factor
- **THEN** the challenge error lists `totp` on the authenticator-app channel without a begin step, then `passkey` with a begin step

#### Scenario: Challenge omits methods the user cannot use
- **WHEN** `u-1` is enrolled on TOTP only and a session of `u-1` with the challenge pending requests `/invoices`
- **THEN** the challenge error lists `totp` only

#### Scenario: A failed lookup never yields an empty list
- **WHEN** a session with the challenge pending requests `/invoices` and a method's enrolment lookup fails
- **THEN** the request is refused with that failure and no challenge error is returned

#### Scenario: Challenge text carries no secret
- **WHEN** a challenge error carrying a token is converted to text
- **THEN** the text names the challenge kind and contains neither the token, the session handle nor any method name

#### Scenario: Challenge raised on a later request
- **WHEN** the password-change gate refuses a session
- **THEN** the challenge error carries the session and no token

#### Scenario: Dependency text stays out of the refusal
- **WHEN** a login is refused because the attempt store failed with an error quoting `alice@example.com`
- **THEN** the refusal's text does not contain `alice@example.com`, and it still maps to the status it mapped to before

#### Scenario: Recovery refusal reveals no cause
- **WHEN** one recovery is refused for an unknown username and another for a wrong saved code
- **THEN** both errors are the same recovery-refused refusal, and neither's text contains a username or a code

#### Scenario: Reuse refusal is distinguishable
- **WHEN** a request presenting a superseded session identifier after its window is refused
- **THEN** the refusal is identifiable as the reused-session refusal, and also as the authentication-required and session-expired refusals
- **AND** its text contains no session identifier

#### Scenario: Recency refusal carries its window
- **WHEN** a recency guard with a 5-minute window refuses a stale session
- **THEN** the refusal is identifiable as the reauthentication-required refusal, reports the 5-minute window, and its text contains no session handle

#### Scenario: Passkey refusal reveals no credential
- **WHEN** one passwordless finish is refused for an unknown credential and another for a bad signature
- **THEN** both errors are the authentication-failed refusal, and neither's text contains a credential ID or a challenge

#### Scenario: Password-policy refusal names its rule
- **WHEN** a password change is refused by the policy because the candidate is breached
- **THEN** the refusal is identifiable as the password-policy refusal, names the breached rule, and its text contains neither the candidate nor the user reference

#### Scenario: Reused password is both refusals
- **WHEN** a password change is refused by the policy's reuse rule
- **THEN** the refusal is identifiable both as the password-reused refusal and as the password-policy refusal

#### Scenario: Host refusal does not echo the host
- **WHEN** a request is refused because a trusted proxy forwarded the host `evil.example`
- **THEN** the refusal's text does not contain `evil.example`

#### Scenario: Challenge on a DPoP-bound login
- **WHEN** a login with a DPoP proof is challenged for a second factor
- **THEN** the challenge error carries the token and the token type `DPoP`

#### Scenario: Invalid access token is its own refusal
- **WHEN** a resource server refuses an expired access token
- **THEN** the refusal is identifiable as the invalid-token refusal and as the authentication-failed refusal, and its text contains no token

### Requirement: One public table maps refusals to a status
The library SHALL provide a public status-only mapping from an error to an HTTP status code. Every library default response and helper SHALL use it, and it SHALL recognise wrapped and joined errors:

| Refusal | Status |
|---|---|
| authentication required (this capability's, and the authorization capability's own), authentication failed (including a refused account recovery and a refused passkey ceremony), refused magic-link redemption, session idle, throttled source, throttled saved-code presentation, the user store unavailable to a password login, a Basic authentication, a recovery's password proof or an API key owner check (the authentication capability's unavailable error) | 401 |
| challenge of kind password change, challenge of kind second-factor enrolment, challenge of kind account recovery | 403 |
| challenge of any other kind | 401 |
| invalid second-factor code, throttled second-factor verification or enrolment, throttled passkey registration begin | 401 |
| missing or invalid DPoP proof, bound token without a proof from its key, DPoP proof without a required server nonce, certificate-bound token without its certificate | 401 |
| access token refused by a resource server; insufficient user authentication of an access-token caller, whether its sign-in is older than a recency guard allows, does not meet the MFA requirement, or a per-request challenge was raised for it (judged before the reauthentication-required row) | 401 |
| cross-site request refused by CSRF protection, request refused by the automation-challenge verifier | 403 |
| access denied, refused by policy without a reason (the security-policy capability's own error), second factor required or unsatisfiable, second-factor enrolment required, second factor on the same channel as the first, already enrolled, MFA method not usable by the session's user, no MFA challenge pending, request refused during a recovery cool-down, reauthentication required for a saved-code regeneration, reauthentication required for a passkey registration or removal, passkey suspected to be a clone, passkey suspended, passkey still pending, passkey refused by the attestation policy, passkey limit reached | 403 |
| malformed login, malformed recovery, invalid federated logout token, resolved host not allowed | 400 |
| unknown identity provider named in a federated login or logout path, unknown MFA method named in a second-factor path, passkey not found, API key not found, session handle naming no live sign-in of the requesting user | 404 |
| request too large | 413 |
| new password refused by the password policy, for any rule (too short, too long, common, context word, breached or reused), the password-reused refusal included | 422 |
| inactive account, when inactive-account disclosure is enabled and the refusal is that alone | 403 |
| account locked, too many sessions, session renewal throttled for its family, one-time issuance limit reached | 429 |
| held recovery presented before its hold ends | 409 |
| session renewal that lost a concurrent renewal | 409 |
| API key rotation refused (the key is revoked or expired, or a concurrent rotation won) | 409 |
| password verification busy (the authentication capability's busy error) | 503 |
| any other error | 500 |

A failure to read or record password history is a dependency failure, not a refusal of the caller's input, and SHALL map to 500 like any other unrecognised error. So SHALL a failure of the DPoP replay store, of the breach lookup when the consumer chose that failures refuse, of the automation-challenge verifier, and of the session store while listing or ending sign-ins: each carries fixed library text with the dependency's error reachable, and none is charged to any throttle. A request whose own context ended while one of them ran SHALL fail with an error matching the context's error, as the http-security-chain capability defines for verification and resolution.

A DPoP refusal SHALL be answered by the default responder with a `WWW-Authenticate: DPoP` challenge as the sender-constrained-tokens capability defines.

Federated login refusals that are authentication failures (an invalid flow, an invalid ID token, an unlinked identity, a refused provisioning, an invalid handoff code) SHALL be identifiable as the authentication-failed refusal and SHALL therefore map to 401 without rows of their own. An invalid, expired or voided emailed enrolment code, an absent, unknown, expired, spent or mismatched pending MFA challenge, and an invalid, expired or voided emailed passkey confirmation code, SHALL be identifiable as the invalid second-factor code refusal.

#### Scenario: Renewal conflict
- **WHEN** an error wraps the renewal-conflict refusal
- **THEN** the mapping returns 409

#### Scenario: Renewal throttled
- **WHEN** an error wraps the renewal-throttled refusal
- **THEN** the mapping returns 429

#### Scenario: Reused session
- **WHEN** an error is the reused-session refusal joined with the authentication-required refusal
- **THEN** the mapping returns 401

#### Scenario: Wrapped sentinel
- **WHEN** an error wraps the access-denied refusal with extra context
- **THEN** the mapping returns 403

#### Scenario: User store unavailable
- **WHEN** an error wraps the authentication capability's unavailable error, because the user store returned a connection error during a password login
- **THEN** the mapping returns 401, as for a wrong password, and not 503 or 500

#### Scenario: Joined verification failure
- **WHEN** an error joins the authentication failure refusal with a token-parsing cause
- **THEN** the mapping returns 401

#### Scenario: Second-factor challenge
- **WHEN** the error is a challenge of kind second factor
- **THEN** the mapping returns 401

#### Scenario: Password-change challenge
- **WHEN** the error is a challenge of kind password change
- **THEN** the mapping returns 403

#### Scenario: Enrolment challenge
- **WHEN** the error is a challenge of kind second-factor enrolment
- **THEN** the mapping returns 403

#### Scenario: Invalid second-factor code
- **WHEN** the error is the invalid second-factor code refusal returned by the verify endpoint
- **THEN** the mapping returns 401

#### Scenario: Spent pending challenge
- **WHEN** the error is the refusal of a pending MFA challenge that was already spent
- **THEN** the mapping returns 401

#### Scenario: Expired emailed code
- **WHEN** the error is the refusal of an expired emailed enrolment code
- **THEN** the mapping returns 401

#### Scenario: Throttled enrolment
- **WHEN** the error is the throttled refusal of an enrolment begin
- **THEN** the mapping returns 401

#### Scenario: Already enrolled
- **WHEN** the error is the already-enrolled refusal
- **THEN** the mapping returns 403

#### Scenario: Unknown MFA method
- **WHEN** the error is the unknown-MFA-method refusal of a verify path
- **THEN** the mapping returns 404

#### Scenario: MFA method not usable
- **WHEN** the error is the refusal of an MFA method the session's user is not enrolled on
- **THEN** the mapping returns 403

#### Scenario: No MFA challenge pending
- **WHEN** the error is the refusal of the method-listing endpoint for a fully authenticated session
- **THEN** the mapping returns 403

#### Scenario: No MFA challenge pending at verify
- **WHEN** the error is the refusal of the verify endpoint for a fully authenticated session
- **THEN** the mapping returns 403

#### Scenario: Unrecognised error
- **WHEN** the error is a database connection failure that wraps no refusal
- **THEN** the mapping returns 500

#### Scenario: Either identity matches a wrapped core refusal
- **WHEN** an unauthenticated request matches a rule requiring authentication
- **THEN** the refusal matches both this capability's authentication-required error and the authorization capability's own, and maps to 401

#### Scenario: Unknown identity provider
- **WHEN** the error is the unknown-provider refusal of a federated login path
- **THEN** the mapping returns 404

#### Scenario: Invalid logout token
- **WHEN** the error is the invalid-logout-token refusal
- **THEN** the mapping returns 400

#### Scenario: Federated authentication failure
- **WHEN** the error is the invalid-handoff refusal
- **THEN** the mapping returns 401

#### Scenario: Consumer refines the mapping
- **WHEN** the consumer's error handler maps its own error type to 409 and falls back to the library mapping for everything else
- **THEN** the consumer's error returns 409 and a library refusal keeps its library status

#### Scenario: Reused password
- **WHEN** a consumer's password-change function returns the password-policy's password-reused refusal, wrapped with extra context
- **THEN** the mapping returns 422

#### Scenario: Breached password
- **WHEN** a consumer's password-change function returns the password-policy refusal for a breached candidate
- **THEN** the mapping returns 422

#### Scenario: Breach lookup outage with failures refusing
- **WHEN** the breach lookup times out, the consumer chose that failures refuse, and the policy returns its lookup-unavailable error
- **THEN** the mapping returns 500, not 422

#### Scenario: Password history unavailable
- **WHEN** the error is the history-unavailable error wrapping a database connection failure
- **THEN** the mapping returns 500

#### Scenario: Recovery challenge
- **WHEN** the error is a challenge of kind account recovery
- **THEN** the mapping returns 403

#### Scenario: Refused recovery
- **WHEN** the error is the recovery-refused refusal
- **THEN** the mapping returns 401

#### Scenario: Malformed recovery
- **WHEN** the error is the malformed-recovery refusal
- **THEN** the mapping returns 400

#### Scenario: Recovery not yet completable
- **WHEN** the error is the refusal of a held recovery presented before its hold ends
- **THEN** the mapping returns 409

#### Scenario: Cool-down
- **WHEN** the error is the cool-down refusal
- **THEN** the mapping returns 403

#### Scenario: Reauthentication required
- **WHEN** the error is the reauthentication-required refusal of a saved-code regeneration
- **THEN** the mapping returns 403

#### Scenario: Suspected clone
- **WHEN** the error is the clone-suspected refusal of a passkey assertion
- **THEN** the mapping returns 403

#### Scenario: Pending passkey
- **WHEN** the error is the pending-passkey refusal
- **THEN** the mapping returns 403

#### Scenario: Attestation refused
- **WHEN** the error is the attestation-refused refusal of a passkey registration
- **THEN** the mapping returns 403

#### Scenario: Passkey not found
- **WHEN** the error is the passkey-not-found refusal of a removal
- **THEN** the mapping returns 404

#### Scenario: Refused passkey ceremony
- **WHEN** the error is the refusal of a passwordless finish whose signature does not verify
- **THEN** the mapping returns 401

#### Scenario: Disclosed account lock
- **WHEN** the error is the account-locked refusal alone
- **THEN** the mapping returns 429

#### Scenario: Concealed account lock
- **WHEN** the error joins the authentication failure refusal with the account-locked refusal
- **THEN** the mapping returns 401

#### Scenario: Refused magic-link redemption
- **WHEN** a magic-link redemption is refused, for an invalid token or a throttled source
- **THEN** the mapping returns 401

#### Scenario: Issuance limit reached
- **WHEN** an error wraps the one-time issuance-limit-reached refusal
- **THEN** the mapping returns 429

#### Scenario: Rotation refused
- **WHEN** an error wraps the API key rotation-refused refusal
- **THEN** the mapping returns 409

#### Scenario: Unknown API key
- **WHEN** an error wraps the API key not-found refusal
- **THEN** the mapping returns 404

#### Scenario: Recency guard refusal
- **WHEN** the error is the reauthentication-required refusal of a recency guard for a session
- **THEN** the mapping returns 403

#### Scenario: Stale access token at a recency guard
- **WHEN** the error is the insufficient-user-authentication refusal of a recency guard for an access-token caller
- **THEN** the mapping returns 401, although the error is also identifiable as the reauthentication-required refusal

#### Scenario: Invalid access token
- **WHEN** the error wraps the invalid-token refusal
- **THEN** the mapping returns 401

#### Scenario: Disclosed inactive account
- **WHEN** the error is the inactive-account refusal alone
- **THEN** the mapping returns 403

#### Scenario: Concealed inactive account
- **WHEN** the error joins the authentication failure refusal with the inactive-account refusal
- **THEN** the mapping returns 401

#### Scenario: Re-proof method not usable
- **WHEN** the error is the refusal of a password re-proof from a user who holds a usable second factor
- **THEN** the mapping returns 403

#### Scenario: CSRF refusal
- **WHEN** an error wraps the cross-site-request refusal
- **THEN** the mapping returns 403

#### Scenario: Host not allowed
- **WHEN** an error is the host-not-allowed refusal
- **THEN** the mapping returns 400

#### Scenario: Invalid proof
- **WHEN** an error wraps the invalid-DPoP-proof refusal
- **THEN** the mapping returns 401

#### Scenario: Nonce required
- **WHEN** an error is the DPoP nonce-required refusal
- **THEN** the mapping returns 401, and it is also identifiable as the invalid-DPoP-proof refusal

#### Scenario: Certificate binding
- **WHEN** an error wraps the certificate-binding refusal
- **THEN** the mapping returns 401

#### Scenario: Challenge refused
- **WHEN** an error wraps the automation-challenge-required refusal
- **THEN** the mapping returns 403

#### Scenario: Unknown session handle
- **WHEN** an error wraps the session-handle-not-found refusal
- **THEN** the mapping returns 404

#### Scenario: Replay store outage
- **WHEN** the DPoP replay store fails with a connection error that wraps no refusal
- **THEN** the mapping returns 500, not 401

#### Scenario: Challenge verifier outage
- **WHEN** the automation-challenge verifier fails with a connection error
- **THEN** the mapping returns 500, not 403

#### Scenario: Verification busy
- **WHEN** an error wraps the authentication capability's busy error
- **THEN** the mapping returns 503

### Requirement: A challenge takes precedence over a sentinel
When an error is, or wraps, a challenge error, the mapping SHALL use the challenge's status even if the error also wraps a refusal sentinel.

#### Scenario: Challenge wrapping a sentinel
- **WHEN** a challenge of kind second factor wraps the access-denied refusal
- **THEN** the mapping returns 401

### Requirement: A policy deny without a reason never passes as success
When a policy denies a request in any phase without giving a reason, the chain SHALL refuse the request with the refused-by-policy error. It SHALL map to 403, never to an authentication failure and never to a successful response. The refusal SHALL NOT be counted as a failed credential.

#### Scenario: Reasonless deny at login
- **WHEN** a consumer's post-authentication policy denies with no reason during form login
- **THEN** the request is refused with 403, no session is created and no failed attempt is recorded

#### Scenario: Reasonless deny per request
- **WHEN** a consumer's per-request policy denies with no reason for a bearer token request
- **THEN** the request is refused with 403 and the handler does not run

### Requirement: The default response is a bare status and fails closed
With no error handler configured, a refused request on the net/http chain SHALL receive the mapped status code with an empty body. It SHALL carry no error text and SHALL NOT reach the downstream handler. Headers set by an interceptor before refusing, such as a `WWW-Authenticate` challenge, SHALL be kept.

#### Scenario: Default refusal
- **WHEN** an unauthenticated request is refused and no error handler is configured
- **THEN** the response is 401 with an empty body and the handler did not run

#### Scenario: Internal error text withheld
- **WHEN** a lookup fails with the message `connection refused to db-primary:5432` and no error handler is configured
- **THEN** the response is 500 with an empty body

#### Scenario: Challenge header kept
- **WHEN** Basic authentication fails with no error handler configured
- **THEN** the response is 401 with a `WWW-Authenticate` header and an empty body

### Requirement: A consumer error handler replaces the default
The consumer SHALL be able to supply an error handler for the net/http chain. The handler SHALL receive the response writer, the request and the propagated error for every refusal, and the default response SHALL NOT be written. The net/http per-endpoint guards SHALL accept the same kind of handler. With none given, guards SHALL answer with the status from the public mapping and an empty body.

#### Scenario: Consumer renders a body
- **WHEN** the consumer supplies an error handler that writes a JSON body using the library status mapping, and a request is refused as access denied
- **THEN** the response is 403 with the consumer's JSON body

#### Scenario: Consumer handler for guards
- **WHEN** a net/http guard refuses and the consumer supplied an error handler for guards
- **THEN** the consumer's handler receives the guard's refusal error

#### Scenario: Guard default agrees with the table
- **WHEN** a net/http guard with no error handler refuses because its authorization attributes are invalid
- **THEN** the response carries the same status the public mapping gives that error, with an empty body

### Requirement: The provider's request refusals are public errors mapped to 400
The library SHALL expose distinguishable public refusal errors, each mapped to 400 in the public status table, for:
- an invalid client or redirect URI at the authorization endpoint;
- an unknown, expired, spent or unbound pending-request handle;
- a consent answer that grants scopes not requested.

#### Scenario: Unknown handle
- **WHEN** a resume presents an unknown handle and no error handler is configured
- **THEN** the response is 400 with an empty body

### Requirement: The provider's other refusals are public errors with their own statuses
The library SHALL expose a public refusal error for a resume whose sign-in is not fresh enough for `prompt` or `max_age`, mapped to 401 as a re-authentication challenge. It SHALL expose one for a consent revocation or listing for a user other than the signed-in one, mapped to 404. A provider dependency failure SHALL map to 500 with no error text in the body.

#### Scenario: Re-authentication needed
- **WHEN** a resume's sign-in authenticated before the request's `max_age` allows
- **THEN** the error reaching the consumer's error handler is identifiable as the provider's re-authentication refusal, and maps to 401

### Requirement: A 401 at the resume and consent endpoints carries a challenge
Every 401 at the provider's resume, consent listing and consent revocation endpoints SHALL carry one `WWW-Authenticate` challenge per scheme, whichever part of the chain refused the request. With DPoP off, a `Bearer` token a built-in bearer refused SHALL get `error="invalid_token"`, and any other 401 no error code. With DPoP on, the challenge SHALL name the `DPoP` scheme. A 401 elsewhere SHALL follow the requirement on chains with a built-in bearer.

#### Scenario: Unknown bearer token at the resume endpoint
- **WHEN** a resume presents a `Bearer` token the chain refuses, with DPoP off
- **THEN** the response is 401 with `WWW-Authenticate: Bearer error="invalid_token"`, once

#### Scenario: A custom bearer scheme
- **WHEN** a chain's bearer reads a scheme of the consumer's, and a resume presents a token that scheme refuses
- **THEN** the response is 401 with a `Bearer` challenge carrying no error code

#### Scenario: An invalid DPoP proof at the consent listing
- **WHEN** a consent listing presents an invalid DPoP proof
- **THEN** the response is 401 with one `DPoP` challenge naming `invalid_dpop_proof`, and no other challenge

#### Scenario: No credential at the consent listing
- **WHEN** a consent listing presents no credential, with DPoP off
- **THEN** the response is 401 with a `Bearer` challenge carrying no error code

#### Scenario: Unknown bearer token at a consumer's route
- **WHEN** a request presents a `Bearer` token the chain refuses, at a path that is not one of those endpoints, with DPoP off
- **THEN** the response is 401 with `WWW-Authenticate: Bearer error="invalid_token"`, once

### Requirement: A status lookup tells a recognised error from an unknown one
The library SHALL provide a public lookup that returns the status the public mapping gives an error, together with whether the library recognises it. It recognises a refusal the table names, a challenge, and a dependency failure the library reported, whatever status that is. An error it does not recognise SHALL be reported as unrecognised with status 500. For every error, the lookup's status SHALL equal the public mapping's.

#### Scenario: Recognised refusal
- **WHEN** the error wraps the access-denied refusal
- **THEN** the lookup reports 403 and recognised

#### Scenario: Recognised dependency failure
- **WHEN** the error is the automation-challenge verifier's unavailable error wrapping a connection error
- **THEN** the lookup reports 500 and recognised

#### Scenario: Dependency failure reported with fixed text
- **WHEN** a login's session creation fails and the chain returns the store's failure under fixed library text
- **THEN** the lookup reports the status the public mapping gives it, and recognised

#### Scenario: Unknown error
- **WHEN** the error is a consumer handler's own error that wraps nothing the library defines
- **THEN** the lookup reports 500 and unrecognised

#### Scenario: Agreement with the mapping
- **WHEN** every refusal of the status table, every challenge kind and an unknown error are each looked up
- **THEN** each status equals the public mapping's status for the same error

### Requirement: A refusal that carries a credential is never cacheable
Whenever the chain refuses with a challenge error that carries an access token, it SHALL set `Cache-Control: no-store` on the response before the refusal propagates, replacing any `Cache-Control` value already set, so that no renderer sends the credential in a cacheable response. A challenge error that carries no token SHALL leave `Cache-Control` as it was.

#### Scenario: Upstream middleware set a cacheable policy
- **WHEN** a consumer middleware sets `Cache-Control: public, max-age=300` before the chain, and a password login is challenged for a second factor over a bearer-token chain
- **THEN** the response the error handler receives carries `Cache-Control: no-store` only

#### Scenario: Challenge without a token
- **WHEN** a consumer middleware sets `Cache-Control: public, max-age=300` before the chain, and a refusal carries a challenge error with no token
- **THEN** the response keeps `Cache-Control: public, max-age=300`

### Requirement: Classifying an error never hangs, crashes or panics
The status lookup and the problem-details mapper SHALL classify an error with one walk, in `errors.Is` order. The walk SHALL skip a nil-pointer link without calling its methods, stop after examining 1,000 entries (repeats and nils included), and recover a panic from a link's `Unwrap`, `Is` or `As` method. A walk that stops for its budget or a panic SHALL give status 500, unrecognised.

#### Scenario: Cyclic chain
- **WHEN** an error's chain contains itself, through `Unwrap() error` or through `Unwrap() []error`
- **THEN** the lookup returns 500 and unrecognised, without hanging or overflowing the stack, and one error record with reason `budget` is logged

#### Scenario: Fan-out chain
- **WHEN** an error is 25 levels of an error joined with itself, with no cycle
- **THEN** the lookup returns 500 and unrecognised promptly, and one error record with reason `budget` is logged

#### Scenario: A link's method panics
- **WHEN** a link in the chain has an `Is` or `As` method that panics
- **THEN** the lookup returns 500 and unrecognised, the panic does not escape, and one error record with reason `panic` is logged

#### Scenario: Typed nil ahead of a refusal
- **WHEN** a nil `*password.RejectedError` is joined ahead of the access-denied refusal
- **THEN** the lookup returns 403 and recognised, without panicking

#### Scenario: A consumer store returns a cyclic error
- **WHEN** the consumer's session store returns an error whose chain contains itself while a bearer request is resolved
- **THEN** the request is refused with 500 without hanging, and one error record with reason `budget` is logged

#### Scenario: Challenge offered through an As method behind a typed nil
- **WHEN** a nil `*ChallengeError` is joined ahead of an error whose own `As` method presents a challenge
- **THEN** the lookup returns that challenge's status

### Requirement: An aborted classification is logged
When classifying an error stops for its budget or for a panic, the library SHALL log one error record for that error. The record SHALL carry the reason (`budget` or `panic`) and SHALL NOT carry the error's text. It SHALL go to the chain's logger where the caller holds one, and otherwise to the process default logger.

#### Scenario: One record per aborted error
- **WHEN** a cyclic error is classified once
- **THEN** exactly one error record with reason `budget` is logged, and it does not contain the error's text

#### Scenario: Consumer chooses the logger
- **WHEN** a chain configured with the consumer's own logger classifies a cyclic error during its error dispatch
- **THEN** the error record is written to the consumer's logger, not to the process default

### Requirement: A consumer dependency's error is walked once where it enters the library
Where the library reads an error returned by a consumer-supplied dependency, it SHALL first walk that error's chain once, under the same bounds as classification. A dependency is a store, limiter, loader, sender, authenticator, hook, refusal check or write function. Reading covers branching on the error, wrapping it, returning it and logging it. An error only compared with nil and then dropped is not read. When the walk completes, the error SHALL pass on unchanged, as the same value.

#### Scenario: Walkable error passes unchanged
- **WHEN** a consumer's magic-link refusal check returns its own `terms-not-accepted` error
- **THEN** redemption returns that same error value

### Requirement: An unwalkable dependency error is answered as that dependency's failure
When the walk of a consumer dependency's error stops for its budget or a panic, the library SHALL replace the error with a fixed library error and answer it exactly as that dependency failing outright. The fixed error SHALL match the dependency's own unavailable error where the call site tests for one, and no library refusal otherwise. The original error SHALL NOT travel further. One record with the reason SHALL be logged, to the component's logger if it has one.

#### Scenario: Cyclic store error answered as an outage
- **WHEN** the consumer's lockout attempt store returns an error whose chain contains itself during a form login
- **THEN** the response is byte for byte the response to a plain failure of that store
- **AND** one error record with reason `budget` is logged to the lockout policy's logger

#### Scenario: A cycle claiming not-found is not a not-found
- **WHEN** a consumer's user loader returns a cyclic error whose `Is` method matches the user-not-found error, during a recovery start
- **THEN** the start is answered and logged as for a loader outage, never as for an unknown user

#### Scenario: Unwalkable refusal check
- **WHEN** a consumer's magic-link refusal check returns an error whose `Unwrap` method panics
- **THEN** redemption returns the library's fixed error, which matches neither the invalid-link error nor any library refusal

### Requirement: A load that answers neither a record nor an error is a dependency failure
Where the OpenID Provider loads a record or a user from a consumer's store or user loader, an answer with neither a record nor an error SHALL be treated as that dependency failing outright. It SHALL never be read as a missing record or a missing user, and it SHALL revoke and delete nothing. A user loader reports a missing user with the user-not-found error, so this answer breaks its contract.

#### Scenario: A user loader answers nothing during a refresh
- **WHEN** the consumer's user loader answers neither a user nor an error while a refresh token is redeemed
- **THEN** the refresh is answered `server_error`, the grant is not revoked, and its refresh tokens still work once the loader answers again

#### Scenario: A grant store answers nothing during revocation
- **WHEN** the consumer's grant store answers neither a grant nor an error while a refresh token is revoked
- **THEN** the revocation is answered as a dependency failure, never 200, and the process does not panic
- **AND** the link stays redeemable, and one error record with reason `panic` is logged

### Requirement: A generator that answers the nil identifier is a failing dependency
Wherever the library asks an identifier generator for a new identifier, an answer of the nil identifier with no error SHALL be treated as that generator failing. Nothing SHALL be stored under the nil identifier, and the operation SHALL answer as it does when the generator returns an error. A nil generator given to any component's identifier-generator option SHALL fail that component's construction with its configuration error.

#### Scenario: The provider's generator answers the nil identifier
- **WHEN** the OpenID Provider's identifier generator answers the nil identifier with no error while an authorization code is issued
- **THEN** the authorization request is answered `server_error`, and no code or grant is stored

#### Scenario: A store backend's generator answers the nil identifier
- **WHEN** a SQL store backend's identifier generator answers the nil identifier with no error while a row is inserted
- **THEN** the store returns an error, and no row is written

#### Scenario: Nil generator option
- **WHEN** a consumer passes a nil generator to a component's identifier-generator option
- **THEN** the component's constructor returns its configuration error naming the option

### Requirement: Consumer code that panics on a library goroutine does not take the process down
Where the library runs consumer code on a goroutine it started itself, a panic in that code SHALL be recovered where the code is called. The operation SHALL answer as it does when that dependency fails, one error record SHALL be written without the panic value's text, and a loop or scheduler SHALL go on running.

#### Scenario: The metadata fetch panics
- **WHEN** the consumer's WebAuthn metadata fetch panics while a registration is verified
- **THEN** the registration is refused as it is when the metadata is unavailable, one error record is written, and the process keeps running

#### Scenario: A key store panics during rotation
- **WHEN** the consumer's signing-key store panics during a scheduled rotation
- **THEN** the rotation is reported as failed, one error record is written, and the next rotation still runs

### Requirement: A component's records go where the consumer configured
Every log record a library component writes SHALL go to that component's own logger when the consumer configured one. Otherwise it SHALL go to the logger of the chain handling the request, when that chain has a logger of its own or runs inside a chain that has one. Otherwise it SHALL go to the process default logger as it stands when the record is written. Whether a record is written SHALL follow the level of the logger it goes to.

#### Scenario: Chain logger reaches a component without its own
- **WHEN** a passkey sign-in fails at its credential store inside a chain configured with the consumer's logger, and the passkey component was built without a logger
- **THEN** the component's failure record is written to the chain's logger and not to the process default

#### Scenario: The component's own logger wins
- **WHEN** the same component was built with its own logger
- **THEN** the record is written to the component's logger and not to the chain's

#### Scenario: Outside a chain
- **WHEN** the component writes a record while running outside any chain
- **THEN** the record is written to the process default logger

#### Scenario: Default replaced after wiring
- **WHEN** the consumer replaces the process default logger after building the component, and the component then writes a record outside any chain
- **THEN** the record is written to the new default logger at its own level

#### Scenario: Nested chains
- **WHEN** a chain without a logger runs inside a chain configured with the consumer's logger, and a component without a logger writes a record during the request
- **THEN** the record is written to the outer chain's logger

### Requirement: A nil logger option is a configuration error
A nil logger given to any component's logger option SHALL fail that component's construction with its configuration error, naming the option. Leaving the option out SHALL be the only way to ask for the default routing.

#### Scenario: Nil logger option
- **WHEN** a consumer passes a nil logger to a component's logger option
- **THEN** the component's constructor returns its configuration error naming the option

### Requirement: A 401 on a chain with a built-in bearer carries a challenge
On a chain with a built-in bearer, every 401 the chain answers outside the provider's endpoints SHALL carry one `Bearer` challenge; with DPoP required, one `DPoP` challenge instead; and with DPoP optional, one of each. With DPoP off, a `Bearer` token a built-in bearer refused SHALL get `error="invalid_token"`, and any other 401 no error code. A consumer MAY turn this off. A resource server SHALL count as a built-in bearer. A token a resource server refused as an invalid token SHALL get `error="invalid_token"`, under `DPoP` with the accepted algorithms when the token came under `DPoP` or its source requires DPoP binding, and under `Bearer` otherwise, whether or not DPoP is on; such a refusal, and every other refusal of an access-token caller (insufficient scope, insufficient user authentication), SHALL carry its one challenge alone, even with DPoP optional. A chain with no built-in bearer SHALL be unaffected.

#### Scenario: Expired token at a consumer's route
- **WHEN** a request presents an expired `Bearer` token at a consumer's protected route, with DPoP off
- **THEN** the response is 401 with `WWW-Authenticate: Bearer error="invalid_token"`, once

#### Scenario: No credential at a consumer's route
- **WHEN** a request presents no credential at a consumer's protected route, with DPoP off
- **THEN** the response is 401 with a `Bearer` challenge carrying no error code

#### Scenario: Consumer turns the challenge off
- **WHEN** the consumer turned the challenge off, and a request presents an expired `Bearer` token at a consumer's route
- **THEN** the response is 401 with no challenge

#### Scenario: Chain without a bearer
- **WHEN** a chain with session cookies and no built-in bearer refuses a request with 401
- **THEN** the response carries no challenge from the library

#### Scenario: Consumer's own challenge kept
- **WHEN** the consumer's error handler sets its own `WWW-Authenticate` on a 401
- **THEN** the library adds no second challenge for the same scheme

#### Scenario: Resource-server refusal under DPoP
- **WHEN** a resource server refuses a token presented under `DPoP` on a chain accepting ES256
- **THEN** the response carries one `WWW-Authenticate: DPoP error="invalid_token", algs="ES256"`

#### Scenario: API-only chain without DPoP
- **WHEN** a chain whose only credential mode is a resource server with a source accepting unbound tokens refuses an expired token under `Bearer`
- **THEN** the response carries `WWW-Authenticate: Bearer error="invalid_token"`, once

#### Scenario: Resource-server refusal with DPoP optional
- **WHEN** DPoP is optional and a resource server refuses an expired token presented under `Bearer` from a source that accepts unbound tokens
- **THEN** the response carries exactly one `WWW-Authenticate: Bearer error="invalid_token"`

### Requirement: An invalid access token is a public refusal mapped to 401
The library SHALL expose a public invalid-token refusal for an access token a resource server refuses for any reason other than a failed binding, which keeps the refusals the sender-constrained-tokens capability defines, or an insufficient user authentication, which has its own refusal. It SHALL also be identifiable as the uniform authentication failure, and the status mapping SHALL answer it 401. Only a resource server's refusal SHALL be it.

#### Scenario: Status and identity
- **WHEN** the invalid-token refusal is mapped to a status
- **THEN** the status is 401, and the error is identifiable both as the invalid-token refusal and as the authentication failure

#### Scenario: Session tokens keep their refusal
- **WHEN** signed bearer tokens refuse a session token their verifier rejects
- **THEN** the refusal is the authentication failure and is not identifiable as the invalid-token refusal

### Requirement: A missing scope is answered with an insufficient_scope challenge
When a chain rule or a guard refuses an access-token caller because a scope requirement is not met, the response SHALL be 403 with a `WWW-Authenticate` challenge naming `error="insufficient_scope"` and a `scope` parameter listing the scopes the first refusing scope requirement names, under the scheme the token came under, with the accepted algorithms under `DPoP`. A refusal of any other caller, or for any other reason, SHALL be answered as before.

#### Scenario: Chain rule
- **WHEN** a chain rule requires any of `orders:write` and an access-token caller holding `orders:read` calls the route under `DPoP` on a chain accepting ES256
- **THEN** the response is 403 with `WWW-Authenticate: DPoP error="insufficient_scope", scope="orders:write", algs="ES256"`

#### Scenario: Guard
- **WHEN** a guard requires all of `orders:read orders:export` and an access-token caller holding `orders:read` calls the route under `Bearer`
- **THEN** the response is 403 with `WWW-Authenticate: Bearer error="insufficient_scope", scope="orders:read orders:export"`

#### Scenario: API key caller
- **WHEN** an API-key caller lacking a scope is refused by the same rule
- **THEN** the response is 403 with no challenge, as before

### Requirement: A stale access token is answered with an insufficient_user_authentication challenge
When a recency guard refuses an access-token caller, the response SHALL be 401 with a `WWW-Authenticate` challenge naming `error="insufficient_user_authentication"` and a `max_age` parameter holding the guard's window in whole seconds, under the scheme the token came under, so that the client can obtain a token from a fresher sign-in. A session caller's recency refusal SHALL be answered as before.

#### Scenario: Stale token
- **WHEN** a route guarded with a 5-minute window is called with an access token whose authentication time is 20 minutes old, under `Bearer`
- **THEN** the response is 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=300`

#### Scenario: Stale session unchanged
- **WHEN** a stale session calls the same route
- **THEN** the response is 403 with no body, as before

### Requirement: The insufficient-user-authentication refusal carries its window
A recency guard's refusal of an access-token caller SHALL be the insufficient-user-authentication refusal, carrying the window the route required, and SHALL also be identifiable as the reauthentication-required refusal, so that existing handling keeps matching it.

#### Scenario: Both identities
- **WHEN** a route guarded with a 5-minute window refuses a stale access token
- **THEN** the refusal is identifiable as the insufficient-user-authentication refusal and as the reauthentication-required refusal, and reports a window of 5 minutes

### Requirement: An inactive-account refusal is a public error, disclosed only by choice
The library SHALL expose a public inactive-account refusal. By default it SHALL reach the chain only beneath the uniform authentication failure, indistinguishable from a wrong password in status, headers, problem type and timing. With disclosure enabled, a form login or HTTP Basic login for an inactive account SHALL be refused with the inactive-account refusal alone, answered 403; a disclosed Basic refusal SHALL carry no challenge, as for a disclosed lock.

#### Scenario: Default is concealed
- **WHEN** an inactive account signs in by form login with its correct password on a chain with default options
- **THEN** the response is 401, as for a wrong password
- **AND** a consumer's error handler finds the inactive-account refusal beneath the error

#### Scenario: Concealed in the problem type
- **WHEN** the problem-details integration renders the same refusal
- **THEN** its problem type is the one a wrong password gets

#### Scenario: Disclosed
- **WHEN** inactive-account disclosure is enabled and an inactive account signs in with its correct password
- **THEN** the response is 403, and the error is the inactive-account refusal, not identifiable as the uniform authentication failure

#### Scenario: Disclosed over Basic
- **WHEN** inactive-account disclosure is enabled and an inactive account authenticates by HTTP Basic with its correct password
- **THEN** the response is 403 with no `WWW-Authenticate` header

#### Scenario: Disclosure needs the password
- **WHEN** inactive-account disclosure is enabled and an inactive account is presented with a wrong password
- **THEN** the response is 401, the uniform authentication failure, and nothing identifies the account as inactive

### Requirement: Administration refusals map to their own statuses
The public status table SHALL map administration refusals as follows: not found 404, escalation 403, last holder, still assigned and already exists 409, stale update 412, a missing write precondition 428, invalid input and a refused field 422, no actor 401, and sessions not revoked 500. A storage failure SHALL keep its existing status.

#### Scenario: Stale update
- **WHEN** the status of an error wrapping the administration stale-update reason is looked up
- **THEN** the status is 412 and the lookup reports it recognised

#### Scenario: Last holder
- **WHEN** the status of an error wrapping the last-holder reason is looked up
- **THEN** the status is 409

#### Scenario: Escalation
- **WHEN** the status of an error wrapping the escalation reason is looked up
- **THEN** the status is 403

### Requirement: Administration request-form refusals map to their own statuses
The public status table SHALL map a malformed administration body or precondition to 400, an oversized administration body to 413, an administration body that is not JSON to 415, and a spent administration list budget to 429, recognised before the general throttling refusal.

#### Scenario: List budget is not an authentication refusal
- **WHEN** the status of the administration list-budget refusal is looked up
- **THEN** the status is 429, not the 401 of the general throttling refusal

#### Scenario: Consumer handler still decides rendering
- **WHEN** the consumer installed an error handler and an administration write is refused as stale
- **THEN** the handler receives the error and the default 412 is not written

### Requirement: A consumer error handler sees the chain's request values
When the chain refuses or fails a request, the consumer's error handler SHALL receive the request with the values the chain had resolved by then: the resolved client, the request logger and the content-security-policy nonce. The request SHALL carry the run's values, never the run's cancellation or deadline. A refusal at chain entry, before anything is resolved, SHALL carry what exists. Every adapter SHALL hand its error path the same values.

#### Scenario: Refusal behind a trusted proxy
- **WHEN** a trusted proxy at 10.20.0.2 forwards a request from client 203.0.113.7, and the chain refuses it
- **THEN** the consumer's error handler reads client 203.0.113.7 from the request's context

#### Scenario: Nonce available to an error page
- **WHEN** the strict header profile sets a nonce, and a refused request reaches the consumer's error handler
- **THEN** the handler reads the same nonce that the response's policy names

#### Scenario: Handler outlives the run's cancellation
- **WHEN** the chain's run context is cancelled after a refusal and before the error handler finishes writing
- **THEN** the handler's request context is not cancelled by it
