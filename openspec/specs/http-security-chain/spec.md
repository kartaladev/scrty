# http-security-chain Specification

## Purpose

Puts scrty's authentication, session, policy and authorization decisions in front of an HTTP handler as one ordered, extensible interceptor chain that fails closed, reports wiring mistakes before traffic, and hands the handler everything it resolved.

## Requirements

### Requirement: Interceptors run in slot order around the handler
The chain SHALL run interceptors in ascending slot order, the lowest slot outermost and the downstream handler innermost. Interceptors registered at the same slot SHALL run in registration order. The library SHALL publish named slots for its built-in interceptors and for the interceptors other capabilities add, spaced so that the slots immediately before and after each named slot are free.

#### Scenario: Slot order
- **WHEN** interceptors are registered at slots 500, 100 and 300, in that order
- **THEN** a request passes through the slot 100 interceptor, then 300, then 500, then the handler

#### Scenario: Equal slots keep registration order
- **WHEN** two interceptors are registered at the same slot
- **THEN** the one registered first runs first

#### Scenario: Adjacent slots
- **WHEN** one interceptor is registered immediately before the bearer token slot and another immediately after it
- **THEN** the first runs before bearer token authentication and the second runs after it and before the next named slot

### Requirement: An interceptor continues, stops or acts after the handler
Each interceptor SHALL decide whether the request continues to the next interceptor. An interceptor that does not continue SHALL stop the request, and neither later interceptors nor the handler SHALL run. An interceptor that continues SHALL be able to act after everything inside it, including the handler, has returned. An error returned by any interceptor or later stage SHALL propagate outwards unchanged through every enclosing interceptor that does not handle it.

#### Scenario: Short-circuit
- **WHEN** an interceptor returns without continuing
- **THEN** no later interceptor runs and the handler is not called

#### Scenario: After the handler
- **WHEN** an interceptor continues and the handler then writes a response
- **THEN** the interceptor's post-handler step runs after the handler returns

#### Scenario: Error passes through
- **WHEN** an interceptor at slot 900 returns an error and the interceptors at lower slots do not handle it
- **THEN** the chain's caller receives that same error

### Requirement: Consumers register their own interceptors
A consumer SHALL be able to register any number of their own interceptors at any slot, including slots relative to a named slot. A consumer interceptor SHALL be able to do everything a built-in one can: read the request, add to the request context, write a response, stop the request and return an error.

#### Scenario: Consumer interceptor after authentication
- **WHEN** a consumer registers an audit interceptor immediately after the bearer token slot, and a request carries a valid bearer token
- **THEN** the audit interceptor observes the authenticated principal in the request context

#### Scenario: Consumer interceptor refuses
- **WHEN** a consumer interceptor returns its own error
- **THEN** the handler is not called and the error propagates to the error handling like any built-in refusal

### Requirement: Wiring mistakes fail at construction
Building a chain SHALL return a configuration error, and no usable chain, when the configuration cannot take effect. This SHALL include at least:
- an absent interceptor;
- an enabled built-in interceptor missing a dependency it needs, including a dependency that is present but holds a nil value;
- an absent rate-limiter factory, when the option is given;
- an absent refusal log reporter;
- a login body limit of zero or less;
- form login or HTTP Basic authentication enabled more than once;
- MFA enabled more than once;
- account recovery enabled more than once.

The error SHALL name the option and the dependency at fault. Every public option SHALL either take effect or be refused at construction.

#### Scenario: Missing dependency
- **WHEN** form login is enabled without a session manager
- **THEN** construction fails with an error naming form login and the missing session manager

#### Scenario: Nil value behind an interface
- **WHEN** bearer token authentication is given a user loader that is a nil pointer of a concrete type
- **THEN** construction fails instead of the first request panicking

#### Scenario: Absent interceptor
- **WHEN** a consumer registers an absent interceptor at any slot
- **THEN** construction fails

#### Scenario: Form login enabled twice
- **WHEN** a consumer enables form login twice, on two paths, each with its own limiter
- **THEN** construction fails with an error naming form login, because one chain has one form login and its password-login flow names one endpoint

#### Scenario: MFA enabled twice
- **WHEN** a consumer enables MFA twice on one chain, on two prefixes, each with its own methods
- **THEN** construction fails with an error naming MFA, because one chain offers one set of second-factor methods, and every method belongs in a single MFA configuration

#### Scenario: Account recovery enabled twice
- **WHEN** a consumer enables account recovery twice on one chain
- **THEN** construction fails with an error naming account recovery, because one chain has one account recovery

#### Scenario: Absent factory
- **WHEN** the chain is given a rate-limiter factory option holding a nil value
- **THEN** construction fails with an error naming the rate-limiter factory

### Requirement: The request context is derived, never replaced
The chain SHALL start from the incoming request's context, so values and cancellation set before the chain survive. Security state an interceptor adds SHALL be visible to every later interceptor and to the handler through the request context. That state is the authentication result, principal, session and authorizer. Calls an interceptor makes to scrty's cores SHALL receive the request's context.

#### Scenario: Principal reaches the handler
- **WHEN** a request authenticates with a valid bearer token
- **THEN** the handler reads the authenticated principal and its session from the request context

#### Scenario: Upstream value survives
- **WHEN** middleware before the chain stores a request identifier in the context
- **THEN** the handler still reads that request identifier

#### Scenario: Cancellation propagates inward
- **WHEN** the client cancels the request while an interceptor is waiting on a session lookup
- **THEN** the lookup observes the cancellation

### Requirement: Form login authenticates, applies policy and opens a session
When enabled, form login SHALL answer POST requests on its login path, by default `/sign-in/password`. Every other request SHALL pass through untouched. It SHALL:
1. read the username and password from form fields, `username` and `password` by default, or from a JSON object when the form yields neither and the request declares a JSON content type;
2. check the request's source against the password-login guard, and refuse a throttled or unattributable source;
3. evaluate the pre-authentication policy phase before checking credentials, and refuse on a deny;
4. authenticate, recording a failed attempt on an authentication failure and clearing attempts on success, where a failure of that bookkeeping is logged and does not change the outcome;
5. evaluate the post-authentication policy phase, and refuse on a deny;
6. build a session recording the password first factor;
7. when the post-authentication phase challenged, mark the challenge pending on that session;
8. issue an access token for the session;
9. store the session, with any pending challenge, in one write, and only then hand out the token.

A failure to issue the token SHALL store no session, and SHALL fail the request as a dependency failure, not as a refusal. A challenge SHALL refuse with a challenge error carrying the kind, the pending session and the token. A success SHALL write the success response and SHALL NOT call the handler. By default the success response is a JSON document carrying the access token, an empty refresh token field and the session's idle expiry. The consumer SHALL be able to replace the success response writer, the login path and the field names.

#### Scenario: Successful login
- **WHEN** a user with no pending challenge posts correct credentials to the login path
- **THEN** a session is created, the response is a JSON document carrying an access token and the session's idle expiry, and the handler is not called

#### Scenario: Wrong password
- **WHEN** a user posts an incorrect password
- **THEN** the request is refused with the authentication failure error and a failed attempt is recorded

#### Scenario: Locked account is not probed
- **WHEN** the pre-authentication phase denies a locked account
- **THEN** the request is refused, its error identifiable as both the authentication failure and the account-locked refusal, and the account's password is never checked

#### Scenario: Login raises a challenge
- **WHEN** the post-authentication phase challenges for a second factor
- **THEN** the session is stored as pending before the token is handed out, and the request is refused with a challenge error carrying the second-factor kind, the session and the token

#### Scenario: Token cannot be issued
- **WHEN** a user posts correct credentials and the key source fails when the token is issued
- **THEN** the request fails with an error that matches neither the authentication failure error nor the authentication-required error
- **AND** no session is stored

#### Scenario: Consumer success response and field names
- **WHEN** the consumer sets the field names to `email` and `secret` and supplies their own success response writer
- **THEN** a login posting `email` and `secret` succeeds and writes the consumer's response

#### Scenario: Other methods pass through
- **WHEN** a GET request arrives on the login path
- **THEN** form login does not handle it and the request continues

### Requirement: Login request bodies are bounded and malformed logins are client errors
Form login SHALL read at most a bounded number of request body bytes, 64 KiB by default. A body over the limit SHALL be refused with the request-too-large error without being parsed. A login with no credentials, or with a JSON body that cannot be decoded, SHALL be refused with the malformed-login error, and no authentication SHALL be attempted. The consumer SHALL be able to change the limit.

#### Scenario: Oversized body
- **WHEN** a JSON login body of 1 MiB arrives with the default limit
- **THEN** the request is refused with the request-too-large error and no authentication is attempted

#### Scenario: Missing credentials
- **WHEN** a login request carries neither form fields nor a JSON body
- **THEN** it is refused with the malformed-login error

#### Scenario: Raised limit
- **WHEN** the consumer sets the limit to 256 KiB and a 100 KiB login body arrives
- **THEN** the body is parsed normally

### Requirement: HTTP Basic authentication is stateless
When enabled, Basic authentication SHALL handle requests whose `Authorization` header names the `Basic` scheme, matched case-insensitively and followed by one or more spaces and a credential, as RFC 9110 §11.1 and §11.4 define it, and SHALL pass other requests through unchanged. It SHALL:
1. refuse a header whose value is not valid base64 or has no `:` separator with the authentication failure error;
2. check the request's source against the password-login guard, and refuse a throttled or unattributable source;
3. evaluate the pre-authentication phase before checking credentials;
4. on a failed authentication, record a failed attempt, set a `WWW-Authenticate` Basic challenge header naming the realm (default `Restricted`), and refuse with the authentication failure error;
5. when the authenticator returns no error and either no authentication or an authentication with no principal, fail with a server-side failure identifiable as the token error for no subject, write a sampled ERROR record of fixed text, and clear nothing;
6. on success, clear the username's failures through its attempt store, as form login does, logging a failure to clear without changing the outcome; then evaluate the stateless-authentication policy phase, and continue with the principal in the context.

Every refusal answered 401 SHALL carry the `WWW-Authenticate` challenge header. It SHALL NOT create a session or issue a token. A challenge from the stateless-authentication phase SHALL refuse with a challenge error carrying no session and no token. The consumer SHALL be able to set the realm.

#### Scenario: Valid credentials
- **WHEN** a request carries correct Basic credentials
- **THEN** the handler runs with the principal in the context and no session is created

#### Scenario: Scheme in another letter case
- **WHEN** a request carries correct credentials under the scheme spelled `BASIC`
- **THEN** the handler runs with the principal in the context

#### Scenario: More than one space after the scheme
- **WHEN** a request carries correct credentials separated from `Basic` by two spaces
- **THEN** the handler runs with the principal in the context

#### Scenario: Invalid credentials
- **WHEN** a request carries an incorrect Basic password
- **THEN** it is refused with the authentication failure error and the response carries a `WWW-Authenticate` header for the realm

#### Scenario: Consumer realm
- **WHEN** the consumer sets the realm to `internal-api` and credentials are refused
- **THEN** the `WWW-Authenticate` header names `internal-api`

#### Scenario: Stateless request needing a second factor
- **WHEN** the stateless-authentication phase requires a second factor for the user
- **THEN** the request is refused with that phase's reason, or with a challenge error carrying no session and no token

#### Scenario: Throttled source still challenged
- **WHEN** a Basic request arrives from a source the password-login guard throttles
- **THEN** it is refused with the throttled error and the response carries a `WWW-Authenticate` header for the realm

#### Scenario: Success clears failures
- **WHEN** `ada` has four failures in the window, and a Basic request with `ada`'s correct password succeeds
- **THEN** `ada` has no failures in the window

#### Scenario: Failure to clear does not refuse
- **WHEN** a Basic request with correct credentials succeeds, and the attempt store fails to clear the username's failures
- **THEN** the handler runs with the principal in the context, and one error record names the failed clearing

#### Scenario: Provider returning no authentication to Basic
- **WHEN** a consumer's authentication provider, given directly to Basic authentication, returns no error and either no authentication or an authentication with no principal, and `ada` has four failures in the window
- **THEN** the request fails with status 500, the error is identifiable as the token error for no subject, and an ERROR record of fixed text is written
- **AND** it does not panic, the handler does not run, the response carries no challenge header, and `ada` still has four failures in the window

### Requirement: Bearer tokens authenticate against a live session and a live user
When enabled, bearer token authentication SHALL handle requests whose `Authorization` header uses the configured scheme, `Bearer` by default, matched without regard to case. When the consumer opts in, it SHALL also accept a bare token with no scheme. Other requests SHALL pass through unchanged.

For each handled request it SHALL:
1. verify the token, refusing a token the verifier rejects as invalid with the authentication failure error and keeping the cause available for logging. A failure to obtain the verification keys from the key source is a dependency failure, not a refusal: it SHALL fail the request with fixed library text that keeps the key source's error reachable, and SHALL NOT be answered with the authentication failure error;
2. load the session the token names, refusing with the authentication-required error when the session is missing, expired or cannot be decrypted, and, when the session manager reports reuse of a superseded identifier, with a refusal that is identifiable both as the authentication-required error and as the reused-session error. Any other failure to load the session, such as a session store or cipher outage, is a dependency failure, not a refusal: it SHALL fail the request with fixed library text that keeps the session manager's error reachable, and SHALL NOT be answered with the authentication-required error;
3. reload the session's user, so roles are current: by default by the user reference the session records, refusing with the authentication-required error before any reload when the token's subject is not that reference; when configured to use usernames, by the username the token names. In either mode it SHALL refuse with the authentication-required error, before any reload, a token with no subject, and it SHALL refuse with the authentication-required error when the user no longer exists. The subject SHALL be judged after the session has loaded and its key binding has been checked, and before any proof is recorded, so a refused subject consumes no proof, and SHALL be judged the same way for a session only a late renewal may recover. A subject refusal SHALL NOT revoke the session or record activity on it, and the per-request phase SHALL NOT run. Any other failure to reload the user, such as a user store outage, is a dependency failure: it SHALL fail the request with fixed library text that keeps the loader's error reachable, and SHALL NOT be answered with the authentication-required error;
4. add the principal, authentication result and session to the context;
5. evaluate the per-request policy phase, telling it whether the session has satisfied its second factor.

When the request's own context ends while the token is being verified, the session is loading or the user is reloading, the request SHALL fail with an error that matches that context's error. An error that matches the cause the context was cancelled with is that context's error too. It SHALL NOT be answered with the authentication failure error or the authentication-required error, and SHALL NOT be logged as a dependency failure, as a verification-key failure or as an undecryptable session.

An undecryptable session SHALL also be logged at ERROR. A dependency failure while loading the session SHALL NOT be logged as an undecryptable session. A deny from the per-request phase SHALL refuse. A challenge from it SHALL mark the challenge pending on the session and continue, so the gate for that challenge enforces it. When the challenge is for enrolment and the session is not already enrolment-pending, the bearer SHALL save the marked session itself before continuing, because the enrolment gate refuses the request before the session-touch step runs; a failed save SHALL refuse the request. A challenge of a consumer kind declared with an enforcer SHALL be recorded on the exchange for that enforcer, and the request SHALL continue.

The subject mode SHALL default to the user identifier, matching the token generator's default, and the consumer SHALL be able to configure usernames instead. Building a chain with signed bearer tokens SHALL fail with a configuration error when any token generator the chain is given reports a subject mode other than the bearer's, including a generator given as the bearer's own verifier, and when two signed bearers on one chain disagree on the subject mode. A login SHALL fail, storing no session and handing out no credential, when its principal has no user identifier, in every subject mode and with session references.

#### Scenario: Valid token
- **WHEN** a request carries a valid bearer token for a live session
- **THEN** the handler runs with the principal and session in the context

#### Scenario: Default token reloads the session's user
- **WHEN** a default chain receives a valid token with subject `u-1` for a live session whose user reference is `u-1`, and that user's username is `alice`
- **THEN** the user is reloaded by the identifier `u-1`, not by username
- **AND** the handler runs with a principal whose user identifier is `u-1` and whose username is `alice`

#### Scenario: Subject is not the session's user
- **WHEN** a default chain receives a valid token with subject `u-2` naming a live session whose user reference is `u-1`
- **THEN** it is refused with the authentication-required error, no user is reloaded, and the handler does not run

#### Scenario: Consumer reads the subject as a username
- **WHEN** a chain configured to use usernames receives a valid token with subject `alice` for a live session of user `u-1`, whose username is `alice`
- **THEN** the user is reloaded by the username `alice`, and the handler runs with a principal whose user identifier is `u-1`

#### Scenario: Session's user no longer exists
- **WHEN** a default chain receives a valid token with subject `u-1` for a live session of `u-1`, and the loader reports "user not found" for that reference
- **THEN** it is refused with the authentication-required error, and the session is not revoked

#### Scenario: Named username no longer exists
- **WHEN** a chain configured to use usernames receives a valid token with subject `alice` for a live session, and the loader reports "user not found" for that username
- **THEN** it is refused with the authentication-required error, and the session is not revoked

#### Scenario: Token with no subject
- **WHEN** a request carries a verified token with no subject naming a live session, in either subject mode
- **THEN** it is refused with the authentication-required error, no user is reloaded, and the handler does not run

#### Scenario: Subject refusal consumes no proof
- **WHEN** a DPoP-bound token with a valid proof has subject `u-2` and names a live session of `u-1` with the same binding
- **THEN** it is refused with the authentication-required error, and the proof's `jti` is not recorded

#### Scenario: Subject refusal under usernames consumes no proof
- **WHEN** a chain configured to use usernames receives a DPoP-bound token with a valid proof whose subject is a username belonging to another user than the session's
- **THEN** it is refused with the authentication-required error, and the proof's `jti` is not recorded

#### Scenario: Binding judged before the subject
- **WHEN** a token with subject `u-2` names a live session of `u-1` whose key binding differs from the token's `cnf`, by DPoP key or by certificate
- **THEN** it is refused with the binding refusal, and no user is reloaded

#### Scenario: Session load precedes the subject check
- **WHEN** a token with subject `u-2` names a session whose load fails with a store outage
- **THEN** the request fails as a dependency failure, not with the authentication-required error

#### Scenario: Subject refusal keeps the session
- **WHEN** a token is refused because its subject is not the session's user reference
- **THEN** the session stays stored and its activity is not recorded, and the per-request phase does not run

#### Scenario: Generator and bearer disagree on the subject
- **WHEN** a chain with signed bearer tokens in the default mode is built with a login token generator configured to use usernames
- **THEN** building the chain fails with a configuration error

#### Scenario: Every entry point is checked
- **WHEN** a chain with signed bearer tokens in the default mode is built with a generator configured to use usernames, given in turn to form login, session renewal, magic link, passkey login, MFA, re-authentication, recovery and the OIDC handoff
- **THEN** each build fails with a configuration error, whatever the order of the chain's options

#### Scenario: Generator given as the bearer's verifier
- **WHEN** a chain with signed bearer tokens in the default mode is given, as its verifier, a generator configured to use usernames
- **THEN** building the chain fails with a configuration error

#### Scenario: Two bearers that disagree
- **WHEN** a chain enables signed bearer tokens twice, once in the default mode and once configured to use usernames
- **THEN** building the chain fails with a configuration error

#### Scenario: Username bearer with a default generator
- **WHEN** a chain whose signed bearer is configured to use usernames is built with a default login token generator
- **THEN** building the chain fails with a configuration error

#### Scenario: Generator and bearer agree on usernames
- **WHEN** a chain whose signed bearer is configured to use usernames is built with login and renewal generators configured to use usernames
- **THEN** the chain builds

#### Scenario: Verify-only chain
- **WHEN** a chain with signed bearer tokens and no token generator is built, in either subject mode
- **THEN** the chain builds

#### Scenario: Generator reporting the zero subject mode
- **WHEN** a consumer's generator reports the zero subject mode
- **THEN** it builds with a default bearer, and building fails with a configuration error under a bearer configured to use usernames

#### Scenario: No generator with a callback success handler
- **WHEN** the OIDC login is given no token generator and a callback success handler, on a chain whose bearer is configured to use usernames
- **THEN** the chain builds

#### Scenario: Generators on a chain with no signed bearer
- **WHEN** a chain with no signed bearer is given a login generator configured to use usernames
- **THEN** the chain builds

#### Scenario: Every issued token authenticates on a default chain
- **WHEN** a token issued by login, magic link, passkey login, MFA verification, re-authentication, recovery, the OIDC handoff or renewal is presented to the same default chain
- **THEN** the request is authenticated

#### Scenario: Login with a principal that has no identifier
- **WHEN** a consumer's authentication provider returns a principal with a username and no identifier, on a default chain, on a chain configured to use usernames, or with session references
- **THEN** the login fails, no session is stored and no credential is handed out
- **AND** an ERROR record of fixed text is written, where the login tail is what refuses it

#### Scenario: Provider returning no authentication
- **WHEN** a consumer's authentication provider returns no authentication and no error
- **THEN** the login fails as for a principal with no identifier, and does not panic
- **AND** the username's recorded failures are not cleared

#### Scenario: Expired session
- **WHEN** a request carries a correctly signed token whose session has expired
- **THEN** it is refused with the authentication-required error

#### Scenario: Superseded identifier presented after its window
- **WHEN** a request carries a valid token naming a session superseded by a renewal whose window has ended
- **THEN** it is refused with an error identifiable as both the authentication-required and the reused-session error
- **AND** the session's family is revoked

#### Scenario: Session sealed under a retired key
- **WHEN** a token names a session that exists but cannot be decrypted
- **THEN** the request is refused with the authentication-required error and an ERROR record is written

#### Scenario: Tampered token
- **WHEN** a request carries a token whose signature does not verify
- **THEN** it is refused with the authentication failure error

#### Scenario: Password ages out mid-session
- **WHEN** the per-request phase challenges for a password change on a live session
- **THEN** the session is marked with a pending password-change challenge and the request continues to the next interceptor

#### Scenario: Consumer scheme
- **WHEN** the consumer sets the scheme to `Token` and a request carries `Authorization: token <valid>`
- **THEN** the request is authenticated

#### Scenario: Satisfied second factor per request
- **WHEN** a required user whose session has satisfied its second factor sends a request with a valid token
- **THEN** the per-request phase is told the second factor is satisfied, and the handler runs

#### Scenario: Enrolment marked mid-session
- **WHEN** the per-request phase challenges a live session for enrolment
- **THEN** the session is saved in the enrolment-pending state with its lowered deadline before the enrolment gate refuses the request

#### Scenario: Enrolment mark cannot be saved
- **WHEN** the per-request phase challenges for enrolment and saving the session fails
- **THEN** the request is refused

#### Scenario: Key source outage during verification
- **WHEN** a request carries a correctly signed token, and the key source fails to supply the verification keys
- **THEN** the request fails with an error from which the key source's error is reachable, which the default status mapping answers with 500
- **AND** the error matches neither the authentication failure error nor the authentication-required error

#### Scenario: Session store outage
- **WHEN** a request carries a valid bearer token and the session store fails to load the session with an error that is not a refusal
- **THEN** the request fails with an error from which the store's error is reachable, whose text is fixed library text, and which the default status mapping answers with 500
- **AND** the error does not match the authentication-required error
- **AND** no undecryptable-session ERROR record is written

#### Scenario: User store outage
- **WHEN** a request carries a valid bearer token for a live session, and the user loader fails with an error that is not identifiable as "user not found"
- **THEN** the request fails with an error from which the loader's error is reachable, whose text is fixed library text, and which the default status mapping answers with 500
- **AND** the error does not match the authentication-required error

#### Scenario: Session-reference bearer during a store outage
- **WHEN** session-reference authentication is enabled, a request carries a well-formed session identifier, and the session store fails to load it with an error that is not a refusal
- **THEN** the request fails with an error from which the store's error is reachable, and not with the authentication-required error

#### Scenario: Client leaves while the session loads
- **WHEN** a request carries a valid bearer token, its context is cancelled, and the session load fails with that cancellation
- **THEN** the request fails with an error matching the context's cancellation
- **AND** the error does not match the authentication-required error
- **AND** no undecryptable-session or dependency-failure record is written at ERROR

#### Scenario: Client leaves while the token is verified
- **WHEN** a request carries a correctly signed bearer token, its context is cancelled, and verification fails with that cancellation
- **THEN** the request fails with an error matching the context's cancellation
- **AND** the error matches neither the authentication failure error nor the authentication-required error, and its text does not report the verification keys as unavailable
- **AND** no verification-key or dependency-failure record is written at ERROR

#### Scenario: Client leaves with a cause
- **WHEN** a request's context is cancelled with a cause of the server's own, and the session load, the user reload or verification fails with that cause
- **THEN** the request fails as a client that left: with the error of the context's ending, not as a dependency failure, and no dependency-failure, verification-key or undecryptable-session record is written at ERROR

### Requirement: A pending password change blocks requests until resolved
When the password-change gate is enabled, every request that reaches it whose session carries a pending password-change challenge SHALL be refused, except the logout endpoint, wherever it is placed in the chain relative to the gate. The refusal SHALL be a password-change challenge error carrying the session, and the handler SHALL NOT run. A session with a pending password change SHALL always be able to log out, and logging out SHALL end that session. The consumer SHALL be able to register a resolve endpoint: a POST path together with the consumer's own function that performs the change. Requests to that endpoint SHALL pass the gate, and SHALL follow these rules:
- **No session:** a request without a session SHALL be refused with the authentication-required error.
- **Consumer function fails:** its error SHALL be the refusal.
- **Consumer function succeeds:** the pending marker SHALL be cleared and the session saved, and the consumer's function owns the response.

Without a resolve endpoint, only a new login clears the challenge.

#### Scenario: Pending password change
- **WHEN** a request carries a token for a session with a pending password-change challenge
- **THEN** it is refused with a password-change challenge error and the handler is not called

#### Scenario: Pending password change logs out
- **WHEN** a session with a pending password-change challenge posts to the logout endpoint
- **THEN** no password-change challenge error is returned
- **AND** the session is deleted, and its handle no longer loads

#### Scenario: Consumer logout path
- **WHEN** logout is configured with path `/auth/sign-out` and a session with a pending password-change challenge posts there
- **THEN** the session is deleted

#### Scenario: Consumer resolve endpoint
- **WHEN** the consumer registers `POST /account/password` with a function that changes the password successfully, and a session with the pending challenge calls it
- **THEN** the consumer's function runs, the marker is cleared and saved, and the next request on that session passes the gate

#### Scenario: Resolve without a session
- **WHEN** an unauthenticated request posts to the resolve endpoint
- **THEN** it is refused with the authentication-required error and the consumer's function does not run

### Requirement: Logout ends the session
When enabled, logout SHALL answer POST requests on its path, by default `/sign-out`. It SHALL refuse with the authentication-required error a request with no authentication result, and, on a path a resource server covers, a request authenticated by an access token, which it cannot end: such a client ends its access through token revocation and the provider's end-session endpoint. Off every covered path, the resource server's off-prefix refusal applies first. When the request carries a session, logout SHALL delete it, and a session that is already gone SHALL NOT be an error. A stateless authenticated request SHALL be answered without deleting anything. Logout SHALL NOT call the handler. The consumer SHALL be able to change the path.

Logout SHALL accept an optional end-session step. When one is configured and the deleted session records an identity provider, logout SHALL call it after the delete, with the deleted session and the request's optional `state` form value. When the step returns a URL, logout SHALL answer 200 with a JSON body carrying it as `end_session_url` and with `Cache-Control: no-store`. Otherwise logout SHALL answer 200 with an empty body. A failure of the step SHALL be logged and SHALL NOT fail the logout, because the session has already been deleted. With no step configured, logout SHALL behave exactly as it does without federated login.

#### Scenario: Logout
- **WHEN** an authenticated request posts to the logout path
- **THEN** its session is deleted, the response is 200 with an empty body, and a later request with the same token is refused

#### Scenario: Session already deleted
- **WHEN** two logout requests for the same session race and the second finds the session gone
- **THEN** the second is also answered 200

#### Scenario: Anonymous logout
- **WHEN** a request with no authentication posts to the logout path
- **THEN** it is refused with the authentication-required error

#### Scenario: Consumer path
- **WHEN** the consumer sets the logout path to `/session/end`
- **THEN** logout answers there and a POST to `/sign-out` passes through

#### Scenario: Federated session with an end-session step
- **WHEN** an end-session step is configured and a session that records provider `corp` is logged out, and the step returns `https://idp.example/logout?id_token_hint=...`
- **THEN** the session is deleted before the step is called
- **AND** the response is 200 with `end_session_url` equal to that URL and `Cache-Control: no-store`

#### Scenario: Password session with an end-session step
- **WHEN** an end-session step is configured and a session established by a password is logged out
- **THEN** the step is not called and the response is 200 with an empty body

#### Scenario: End-session step fails
- **WHEN** an end-session step is configured and returns an error for a federated session
- **THEN** the session is deleted, the error is logged, and the response is 200 with an empty body

#### Scenario: Access-token caller
- **WHEN** a client holding only an access token posts to the logout path
- **THEN** it is refused with the authentication-required error, and no session or grant is ended

### Requirement: Session activity is recorded after the handler
For every request that carries a session, the chain SHALL record the session's activity through the session manager after the handler and every inner interceptor have returned, including when an inner stage refused the request, so the idle deadline advances as the manager's activity interval allows. A failure to record activity SHALL NOT change the response or the error the chain returns.

#### Scenario: Activity recorded
- **WHEN** a request with a live session completes
- **THEN** the session's idle deadline has been advanced

#### Scenario: Store failure after the response
- **WHEN** advancing the deadline fails after the handler wrote 200
- **THEN** the client receives 200 and the chain returns no error

#### Scenario: Refused request still counts as activity
- **WHEN** a request with a live session is refused by a guard
- **THEN** the session's idle deadline is still advanced

#### Scenario: Consumer activity interval coalesces writes
- **WHEN** the chain's session manager has a 1-minute activity interval and two requests on one session complete 10 seconds apart, the first a minute after the last recorded access
- **THEN** the session's activity is persisted once

### Requirement: The public key set is served
When enabled, the chain SHALL answer GET requests on the key set path, by default `/.well-known/jwks.json`, under the base path when one is set. It SHALL respond 200 with a JSON content type and the current public verification keys as a JSON Web Key Set, and SHALL NOT call the handler. The response SHALL never contain private key material. The key set SHALL be obtained with the request's context. A failure to obtain the key set SHALL propagate as a dependency failure, with fixed library text that keeps the cause reachable. The consumer SHALL be able to change the path.

#### Scenario: Key set served
- **WHEN** a client requests the key set path
- **THEN** the response is 200 with a JSON Web Key Set of the current public keys and no private members

#### Scenario: The key set is obtained with the request's context
- **WHEN** a client requests the key set path under a request context carrying a value
- **THEN** the key set provider is asked with a context carrying that value

#### Scenario: Key set outage
- **WHEN** a client requests the key set path and the key set cannot be obtained
- **THEN** the request fails with an error from which the cause is reachable, which the default status mapping answers with 500

#### Scenario: Consumer path
- **WHEN** the consumer sets the path to `/keys`
- **THEN** the key set is served at `/keys` and `/.well-known/jwks.json` passes through

#### Scenario: Under a base path
- **WHEN** the base path is `/auth` and the provider is enabled with issuer `https://id.example.com/auth`
- **THEN** the key set is served at `/auth/.well-known/jwks.json` and the metadata's `jwks_uri` is `https://id.example.com/auth/.well-known/jwks.json`

### Requirement: Centralized authorization rules are enforced in the chain
The authorization stage SHALL always run, and SHALL add the authorizer to the request context so per-endpoint guards can use it. When the consumer configures rules, the first rule whose matcher accepts the request SHALL decide, using the `authorization` capability's requirements. A request that matches no rule SHALL be refused with the access-denied error. When no rules are configured, the stage SHALL NOT enforce anything centrally, and authorization is left to per-endpoint guards.

#### Scenario: First matching rule decides
- **WHEN** the rules are "`/admin/**` requires role ADMIN" then "any request is permitted", and a principal without ADMIN requests `/admin/users`
- **THEN** the request is refused with the access-denied error

#### Scenario: Unmatched request
- **WHEN** the only rule covers `/api/**` and a request arrives for `/other`
- **THEN** it is refused with the access-denied error

#### Scenario: Anonymous request to a protected rule
- **WHEN** an unauthenticated request matches a rule requiring authentication
- **THEN** it is refused with the authentication-required error

#### Scenario: Guards only
- **WHEN** the consumer configures no rules
- **THEN** every request reaches its route, and guards on that route can read the authorizer

### Requirement: Per-endpoint guards fail closed
Per-endpoint guards SHALL be able to require an authenticated principal, a set of resource privileges (any of, or all of) or ownership of a resource. They SHALL be enforced in addition to any centralized rule. A guard SHALL refuse without calling the route when any of these holds:
- no principal is present, refused with the authentication-required error;
- no authorizer is available, refused with the access-denied error;
- the resource identifier cannot be extracted, refused with the extractor's error;
- the authorizer refuses, refused with the authorizer's error.

A guard SHALL use the authorizer from the request context, falling back to the one it was built with. Guards SHALL be built either with an authorizer, or with an explicit option declaring that they rely on the chain's authorizer alone. Building guards with neither, including an interface holding a nil value, SHALL fail with a configuration error. An interface holding a nil value given together with that option SHALL be treated as no authorizer, never called.

#### Scenario: Missing privilege
- **WHEN** a route guarded by "any of read on admin/user" is called by a principal without that privilege
- **THEN** the route is not called and the request is refused with the access-denied error

#### Scenario: Guard on top of a permissive rule
- **WHEN** a centralized rule permits the request but the route's guard refuses it
- **THEN** the route is not called

#### Scenario: Identifier extraction fails
- **WHEN** an ownership guard's identifier extractor returns an error
- **THEN** the route is not called and the extractor's error is the refusal

#### Scenario: Guards built with no authorizer
- **WHEN** guards are built with a nil authorizer and without the option declaring reliance on the chain's authorizer
- **THEN** building them fails with a configuration error

#### Scenario: Consumer relies on the chain's authorizer
- **WHEN** guards are built with the option declaring reliance on the chain's authorizer, and a guarded route is called through a chain with authorization enabled by a principal holding the privilege
- **THEN** the guard judges with the chain's authorizer and the route is called

#### Scenario: Typed-nil authorizer beside the declared reliance
- **WHEN** guards are built with an interface holding a nil authorizer and the option declaring reliance on the chain's authorizer, and a guarded route is called where no authorizer is in the request context
- **THEN** the route is not called, the request is refused with the access-denied error, and nothing panics

#### Scenario: Declared reliance with no chain authorizer
- **WHEN** guards are built with the option declaring reliance on the chain's authorizer, and a guarded route is called where no authorizer is in the request context
- **THEN** the route is not called and the request is refused with the access-denied error

### Requirement: The net/http chain attributes requests to the transport peer
The net/http integration SHALL attribute a request to the host part of its transport peer address by default, and SHALL NOT read any forwarding header unless the consumer configures trusted proxies, in which case attribution SHALL follow the `trusted-proxies` capability. A peer address that is not in host and port form SHALL yield no client address. No framework's own proxy configuration SHALL change the chain's attribution.

#### Scenario: Spoofed header ignored
- **WHEN** no trusted proxies are configured and a client connecting from 198.51.100.7 sends `X-Forwarded-For: 203.0.113.9`
- **THEN** the request is attributed to 198.51.100.7

#### Scenario: Peer without a port
- **WHEN** a request arrives over a transport whose peer address has no port
- **THEN** the request has no client address

#### Scenario: Trusted proxy
- **WHEN** 10.20.0.2 is a trusted proxy for `X-Forwarded-For` and a request from it carries `X-Forwarded-For: 203.0.113.9`
- **THEN** the request is attributed to 203.0.113.9

### Requirement: An unattributable client address is refused, never pooled
A throttled flow SHALL refuse a request before its guarded work runs when the request's client address is any of:
- empty;
- not a single IP address;
- unspecified (`0.0.0.0`, `::`, or `::ffff:0.0.0.0`).

The refusal SHALL be the authentication failure error, so it reads to the client like any other failed attempt, and SHALL be logged at ERROR, naming the reason. Such requests SHALL never share a rate-limit bucket. A limiter that fails SHALL also refuse. A failed attempt SHALL be recorded even when the client disconnects before the response.

#### Scenario: Unix socket peer
- **WHEN** a request to a throttled flow arrives with client address `0.0.0.0`
- **THEN** it is refused with the authentication failure error, the guarded work does not run, and an ERROR record says the address is unspecified

#### Scenario: List-valued address
- **WHEN** an integration reports the client address `203.0.113.9, 198.51.100.7`
- **THEN** the request is refused and no bucket is keyed on that value

#### Scenario: Limiter failure
- **WHEN** the limiter returns an error while checking a source
- **THEN** the request is refused

#### Scenario: Client disconnects after guessing
- **WHEN** a client submits a wrong credential to a throttled flow and cancels the request before the response
- **THEN** the failure is still counted against its source

### Requirement: Chain refusal logs are sampled and summarised
The chain's own refusal log records SHALL be sampled per key per window, one minute by default. These are the throttled-source warning, the limiter failure and the unattributable-address errors. The keys SHALL be:
- the flow and canonical source for the throttled-source warning, so that addresses grouped into one source share one key;
- the flow alone for a limiter failure;
- the flow and reason for an unattributable address.

A throttled attempt SHALL produce one throttled-source record, not one from the guard and another from the chain. A written record SHALL carry the count suppressed before it when that count is non-zero. The sampler SHALL always have a reporter. By default the reporter writes one summary record naming the key and the suppressed count. The consumer SHALL be able to:
- change the interval, with zero or less disabling sampling;
- replace the reporter;
- flush pending counts, for example at shutdown.

Flushing the chain's refusal logs SHALL report the pending counts of every log sampler the chain holds, not only its own:
- the samplers of the interceptors it built, including the second-factor verification throttle, the enrolment path and every per-flow source guard (the chain builds each guard itself; a consumer supplies at most the limiter behind it);
- the samplers of every component it was given that can flush its refusal logs: the policies registered on its policy engine, the authenticators of form login and basic authentication, and the OIDC manager and handoff manager.

A component the consumer holds but never gave the chain is not reached, and the chain's documentation SHALL say so and name the components that flush otherwise.

The interval SHALL govern only the chain's own records. It SHALL NOT change which requests are refused, or how any other component samples its logs. A request that ended before the rate-limit check SHALL be logged at DEBUG, unsampled.

#### Scenario: Flood from one source
- **WHEN** one source is throttled 50 times within a minute
- **THEN** one warning is written for that source in that window

#### Scenario: Rotating within one IPv6 source
- **WHEN** 50 different addresses inside one throttled IPv6 /64 are refused within a minute
- **THEN** one throttled-source warning is written for that /64 in that window

#### Scenario: Sources do not suppress each other
- **WHEN** two sources are throttled in the same window
- **THEN** a warning is written for each

#### Scenario: Summary for a key that goes quiet
- **WHEN** a source is throttled 5 times in one window and not again
- **THEN** once its count ages out, the default reporter writes a summary record naming that source's key with a count of 4

#### Scenario: Consumer reporter and flush
- **WHEN** the consumer supplies a reporter that increments a metric, 3 records are suppressed, and the chain's refusal logs are flushed
- **THEN** the consumer's reporter receives the pending count of 3

#### Scenario: Sampling disabled
- **WHEN** the interval is set to zero and a source is throttled 5 times
- **THEN** five warnings are written

#### Scenario: One flush reaches the components
- **WHEN** a chain with form login, the second-factor verify endpoint, a magic-link source guard and OIDC login holds suppressed counts in the password authenticator, the verification throttle, the guard and the OIDC manager, and the chain's refusal logs are flushed
- **THEN** each of those components' reporters receives its pending count

#### Scenario: Registered policy flushed
- **WHEN** a second-factor policy registered on the chain's engine has suppressed refusals and the chain's refusal logs are flushed
- **THEN** the policy's reporter receives its pending count

### Requirement: Redemption flows plug into named seams
The chain SHALL provide the seams that interceptors from other capabilities use, without those interceptors being part of this capability:
- named slots for federated login, one-time link redemption, API keys, client certificates, second-factor enrolment and second-factor challenges, the enrolment slot immediately before the second-factor challenge slot;
- a login completion step;
- a source throttle step.

The login completion step SHALL be the one form login uses. It SHALL require the principal, first factor, submitted username and password change time as inputs, and SHALL accept additional session attributes that its caller wants recorded in the write that creates the session, such as a federated login's provider session. It SHALL behave identically for every first factor that uses it:
1. evaluate the post-authentication phase;
2. on a deny, refuse with the policy's reason;
3. build the session with its first factor and the caller's additional attributes;
4. mark any pending challenge on it, including, for an enrolment challenge, the enrolment-pending state and its lowered deadlines;
5. issue the credential for the session;
6. when the caller spends a single-use credential, such as a one-time link or a handoff code, spend it only after the credential has been issued;
7. store the session, with any pending challenge and the caller's additional attributes, in one write, and only then hand out the credential;
8. publish the authentication onto the request context;
9. refuse with a challenge error when a challenge is pending.

A failure to issue the credential SHALL store no session, SHALL leave unspent anything the caller would have spent, and SHALL fail the request as a dependency failure, not as a refusal. A credential SHALL never be handed out for a session that was not stored.

The source throttle step SHALL expose the check before guarded work and the failure recording after it, using the chain's client address, refusal rules and sampled logs.

#### Scenario: Another first factor reuses login completion
- **WHEN** a redemption interceptor added by another capability authenticates a user and hands the principal to the login completion step, and policy requires a password change
- **THEN** the request is refused with a password-change challenge error carrying a pending session, exactly as form login would refuse it

#### Scenario: Enrolment challenge at login completion
- **WHEN** a magic-link redemption hands the login completion step a required, unenrolled user, and the enrolment path is on
- **THEN** the request is refused with an enrolment challenge error carrying a session in the enrolment-pending state and a token
- **AND** the session was stored in that state before the token was handed out

#### Scenario: Credential cannot be issued at login completion
- **WHEN** a first factor hands the login completion step a principal, and the key source fails when the credential is issued
- **THEN** the request fails as a dependency failure, not as a refusal
- **AND** no session is stored, and anything the first factor would have spent stays unspent

#### Scenario: Federated attributes land in the creating write
- **WHEN** a federated login hands the login completion step a principal together with its provider, issuer and provider session id
- **THEN** the created session records them from its first write
- **AND** no later save of the session was needed to record them

#### Scenario: Plugin slot order
- **WHEN** an interceptor is registered at the one-time link slot
- **THEN** it runs after form login and before Basic authentication

#### Scenario: Enrolment gate runs before the second-factor gate
- **WHEN** an enrolment-only session requests the second-factor verify path
- **THEN** it is refused by the enrolment gate before the second-factor challenge interceptor runs

### Requirement: Every challenge a policy can raise has an enforcer
Chain assembly SHALL fail with a configuration error when a registered policy declares that it can raise a challenge kind and nothing registered in the chain enforces that kind. The built-in kinds SHALL be enforced as follows:
- a second-factor challenge, by the second-factor challenge interceptor;
- a password-change challenge, by the password-change gate;
- a second-factor enrolment challenge, by the enrolment interceptor.

A consumer that registers its own challenging policy and its own gate SHALL be able to declare, by an option, that the chain enforces a kind of its own. A policy that declares nothing SHALL be read as raising no challenge. There SHALL be no option that turns the check off. The error SHALL name the challenge kind and the missing enforcer.

A built-in kind SHALL count as enforced only when its own built-in interceptor is registered; another interceptor at the same slot SHALL NOT count. A challenge raised at runtime whose kind has no enforcer in the chain, such as one declared by a policy added to the engine after the chain was built, SHALL refuse the request with a configuration error; it SHALL NOT mark the session and let the request through. This SHALL hold in every phase that can raise a challenge and mark a session or let a request through, including pre-authentication, and a redemption flow SHALL refuse before its one-time credential is spent. A stateless request (basic) that raises a challenge after its credential is checked is refused with that challenge, as before, whatever the kind: nothing is marked and nothing gets through. A consumer kind raised in the per-request phase SHALL be recorded on the exchange for the consumer's declared gate.

#### Scenario: Another interceptor at the enrolment slot is not an enforcer
- **WHEN** the enrolment path is on in the policy, the chain has no enrolment interceptor, and a consumer interceptor is registered at `Before(OrderMFAChallenge)`
- **THEN** chain assembly fails naming the enrolment challenge

#### Scenario: Policy added after the chain was built
- **WHEN** a policy that raises the password-change challenge is added to the engine after the chain was built without the password-change gate, and a request triggers it
- **THEN** the request is refused with a configuration error and the handler does not run

#### Scenario: Password-age policy without its gate
- **WHEN** a chain registers the password-age policy and does not enable the password-change gate
- **THEN** assembly fails with a configuration error naming the password-change challenge

#### Scenario: Second factor without its interceptor
- **WHEN** a chain registers the second-factor challenge policy and does not enable the second-factor challenge interceptor
- **THEN** assembly fails with a configuration error naming the second-factor challenge

#### Scenario: Consumer kind declared
- **WHEN** a consumer registers a policy declaring a `terms-acceptance` challenge, registers its own gate, and declares that the chain enforces `terms-acceptance`
- **THEN** assembly succeeds

#### Scenario: Consumer kind undeclared
- **WHEN** a consumer registers a policy declaring a `terms-acceptance` challenge and declares no enforcer for it
- **THEN** assembly fails with a configuration error naming `terms-acceptance`

#### Scenario: Policy declaring nothing
- **WHEN** a consumer registers a policy that does not declare its challenge kinds
- **THEN** assembly does not fail on its account

### Requirement: A reused password at the resolve endpoint leaves the change owed
When the consumer's password-change function refuses a new password with the password-reused error, the resolve endpoint SHALL refuse the request with that error, SHALL NOT clear the pending password-change marker, and SHALL keep gating the session. The library SHALL NOT read the new password from the request itself. The reuse check runs only where the consumer's function calls the reuse guard.

#### Scenario: Reused password keeps the challenge pending
- **WHEN** a session with a pending password-change challenge posts to the consumer's resolve endpoint, and the consumer's function refuses the new password as reused through the reuse guard
- **THEN** the request is refused with the password-reused error, mapped to 422
- **AND** the next request on that session is still refused with a password-change challenge error

#### Scenario: Endpoint without a reuse guard
- **WHEN** the consumer's resolve function changes the password without calling a reuse guard, and the caller submits their current password as the new one
- **THEN** the change succeeds and the marker is cleared, because reuse checking is off unless the consumer enables it

### Requirement: An opt-in endpoint lists the methods a pending session can use
The chain SHALL offer an endpoint that lists the MFA methods the session's user can use. It SHALL be off by default, and SHALL exist only when the consumer enables it on the MFA slot. It SHALL answer GET requests to its path, `/mfa/methods` by default, and SHALL NOT read the URL query. It SHALL answer only a session whose MFA challenge is pending:
- a request with no session SHALL be refused as authentication required;
- a session that owes no MFA challenge, including a fully authenticated one, SHALL be refused as no MFA challenge pending;
- an enrolment-only session SHALL be refused by the enrolment gate like any other route.

The list SHALL come from the one function the security policies use to decide usability, so it can never disagree with the MFA challenge or the policies. A failed lookup SHALL be a refusal, never an empty list. By default the endpoint SHALL answer with a documented JSON body naming each method's name, channel and whether it has a begin step; a consumer SHALL be able to replace the response through a responder. The endpoint's path and responder SHALL be settable only inside the option that enables it, and an explicitly given empty path or absent responder SHALL be refused rather than read as the default. Chain assembly SHALL fail with a configuration error when the endpoint's path collides with another endpoint the chain answers, as the chain-wide collision requirement judges.

#### Scenario: Off by default
- **WHEN** the MFA slot is enabled without the listing option and a pending session sends GET `/mfa/methods`
- **THEN** no listing is produced by the library

#### Scenario: Pending session lists its methods
- **WHEN** the listing is enabled, TOTP and `email-code` are configured, `u-1` is enrolled on TOTP only, and `u-1`'s pending session sends GET `/mfa/methods`
- **THEN** the response is the default JSON body listing `totp` only

#### Scenario: A full session is refused
- **WHEN** the listing is enabled and a session whose second factor is satisfied sends GET `/mfa/methods`
- **THEN** it is refused as no MFA challenge pending

#### Scenario: No session
- **WHEN** the listing is enabled and a request without a session sends GET `/mfa/methods`
- **THEN** it is refused as authentication required

#### Scenario: Lookup failure
- **WHEN** the listing is enabled and a method's enrolment lookup fails for a pending session
- **THEN** the request is refused with that failure and no list is written

#### Scenario: Consumer path and responder
- **WHEN** the listing is enabled with path `/account/mfa/methods` and a responder that writes its own document, and a pending session sends GET there
- **THEN** the consumer's responder writes the response with the same list

#### Scenario: Explicit empty path
- **WHEN** the listing is enabled with an explicitly empty path
- **THEN** construction fails with a configuration error

#### Scenario: Path collides with a verify path
- **WHEN** the listing path is set to the MFA verify prefix `/mfa/verify`
- **THEN** chain assembly fails with a configuration error naming the listing and the MFA verify prefix

#### Scenario: Listing beside the verify endpoints
- **WHEN** the listing path is set to `/mfa/verify/totp`, under the MFA verify prefix
- **THEN** the chain is built: the listing answers GET there and verification answers POST, so no request reaches both

### Requirement: A recovery-pending session reaches only the binding endpoints and logout
When recovery is enabled, a request whose session is in the recovery-pending state SHALL be refused with a challenge error of the account-recovery kind carrying that session. The refusal SHALL come before the password-change gate, the enrolment gate, the MFA challenge gate and any interceptor after them run, whatever the request's method or path. These requests are exempt:
- a POST under an MFA enrolment prefix, when the enrolment path is enabled;
- a POST to the passkey registration begin, finish, saved-code confirm and emailed-code confirm paths, when passkey registration is enabled and the passkey MFA method is on the MFA slot, so a registered passkey can resolve the challenge the binding raises;
- a POST to the password-change resolve endpoint, when one is registered;
- the logout endpoint, wherever it is placed in the chain relative to the gate.

There SHALL be no option that lets further routes through. A capability that adds another way to bind an authenticator SHALL add its endpoint to this list in its own change. A recovery-pending session SHALL always be able to log out, and logging out SHALL end it.

The per-request policy phase SHALL still be evaluated for a recovery-pending session, and a deny SHALL refuse the request. A challenge it raises SHALL NOT be marked on the session: marking one would take the session out of the recovery-pending state without a binding.

#### Scenario: Protected route
- **WHEN** a recovery-pending session requests `/invoices`
- **THEN** it is refused with an account-recovery challenge error carrying the session, and the handler does not run

#### Scenario: Enrolment reachable
- **WHEN** the enrolment path is enabled and a recovery-pending session posts to `/mfa/enrol/begin/totp`
- **THEN** a pending enrolment is begun

#### Scenario: Passkey registration reachable
- **WHEN** passkey registration is enabled and a recovery-pending session posts to `/passkeys/register/begin`
- **THEN** a registration challenge is issued

#### Scenario: Passkey registration without the passkey method
- **WHEN** passkey registration is enabled, the passkey MFA method is not on the MFA slot, and a recovery-pending session posts to `/passkeys/register/begin`
- **THEN** it is refused with an account-recovery challenge error, and no registration challenge is issued

#### Scenario: Passkey listing not reachable
- **WHEN** a recovery-pending session sends a GET to `/passkeys`
- **THEN** it is refused with an account-recovery challenge error

#### Scenario: Verify path is not reachable
- **WHEN** a recovery-pending session posts a code to `/mfa/verify/totp`
- **THEN** it is refused with an account-recovery challenge error and no code is verified

#### Scenario: Password change reachable
- **WHEN** the consumer registered `POST /account/password` as the resolve endpoint and a recovery-pending session posts there
- **THEN** the consumer's function runs

#### Scenario: Logout
- **WHEN** a recovery-pending session posts to the logout endpoint
- **THEN** the session is deleted, and its handle no longer loads

#### Scenario: Per-request challenge not marked
- **WHEN** a recovery-pending session of a user required to use MFA, whose enrolments were removed by the recovery, requests `/invoices`
- **THEN** the request is refused with an account-recovery challenge error
- **AND** the session is still in the recovery-pending state

### Requirement: A password change resolved on a recovery-pending session completes the recovery
When the consumer's function at the password-change resolve endpoint succeeds for a recovery-pending session, the chain SHALL restore the session's deadlines as the `sessions` capability defines, set its second-factor state to none, clear any pending password-change marker, and save it. The consumer's function SHALL own the response, as for any resolution. The session SHALL NOT be rotated, because it was created by the recovery for this caller and has no earlier holder. The documentation SHALL state this. The security policies SHALL then decide on the next request what the session owes, such as an MFA challenge or an enrolment. A failure of the consumer's function SHALL leave the session recovery-pending.

#### Scenario: Password route
- **WHEN** a recovery-pending session resolves a password change successfully, and then requests `/invoices`
- **THEN** the request reaches the handler, provided no policy challenges it

#### Scenario: Password route for a required user
- **WHEN** the same happens for a user required to use MFA with no usable enrolment, and the enrolment path is on
- **THEN** the next request is refused with an enrolment challenge

#### Scenario: Function fails
- **WHEN** the consumer's function fails for a recovery-pending session
- **THEN** its error is the refusal and the session stays recovery-pending

### Requirement: Recovery endpoints plug into the chain
Enabling recovery on the chain SHALL register the endpoints the `account-recovery` capability defines, each answering POST on its own path, except the code listing, which also answers GET:
- start: `/recovery/start`, only when issued codes are enabled;
- complete: `/recovery/complete`;
- finish: `/recovery/finish` and cancel: `/recovery/cancel`, only when a hold is configured;
- saved codes: `/recovery/codes`, only when saved codes are enabled.

Each path SHALL be replaceable by an option. The start and complete endpoints SHALL be guarded by the chain's source throttle step, each under a flow of its own, using the chain's client address, refusal rules and sampled logs, so an unattributable address is refused as for every throttled flow. Flushing the chain's refusal logs SHALL flush the recovery endpoints' samplers too. When a hold is configured, the chain's login completion step SHALL cancel the user's held recovery after the first factor succeeds and before the session is created, and a failure to cancel SHALL refuse the login.

#### Scenario: Consumer path
- **WHEN** the complete path is set to `/account/recover` and two valid proofs are posted there
- **THEN** the recovery succeeds

#### Scenario: Unattributable source
- **WHEN** a recovery is posted from client address `0.0.0.0`
- **THEN** it is refused with the authentication failure error and no proof is checked

#### Scenario: Magic-link login cancels a held recovery
- **WHEN** a recovery of `u-1` is held and `u-1` then signs in by magic link
- **THEN** the held recovery is cancelled

### Requirement: The cool-down guard runs after authentication
When the recovery cool-down is enabled, the chain SHALL register its guard after bearer authentication, so it sees the session's user. It SHALL act only on the requests the consumer marked, each marked by method and path. A request SHALL match a marked route when its method is the marked method, treating `HEAD` as `GET`, and its path equals the marked path ignoring ASCII letter case and a trailing slash (a marked or requested `/` stays `/`; a run of slashes is refused before the chain runs), so that no framework's lenient routing can reach a marked route by a path the guard does not match. Matching SHALL be this broad only for the cool-down, whose matches refuse; every path the chain exempts from a gate or answers itself SHALL stay an exact match. It SHALL let requests without a session through for later interceptors to decide.

#### Scenario: Unauthenticated marked request
- **WHEN** a request without a session posts to a marked route
- **THEN** the cool-down guard does not refuse it, and authorization decides

#### Scenario: Letter case and trailing slash
- **WHEN** `POST /account/email` is marked and a recovered session inside its cool-down posts to `/Account/Email` or `/account/email/`
- **THEN** the request is refused as it would be on `/account/email`, and a post to `/account/email//` is refused with 400 before the chain runs

#### Scenario: HEAD on a marked GET route
- **WHEN** `GET /account/export` is marked and a recovered session inside its cool-down sends `HEAD /account/export`
- **THEN** the request is refused

#### Scenario: Gate exemptions stay exact
- **WHEN** a session pending a second factor sends `POST /MFA/verify/totp` to a chain whose verify prefix is `/mfa/verify`
- **THEN** the MFA gate does not exempt it, and refuses it

### Requirement: The login completion step records a second factor met at the first factor
The login completion step SHALL accept, as an input, the library's proof that the login's second factor was met at its first factor, and SHALL hand it to the post-authentication policy phase. When the proof holds, the step SHALL create the session in the satisfied second-factor state with the met-by-first-factor marker, in the write that creates the session, as the `sessions` capability defines. A challenge the phase still raises, such as a password change, SHALL be marked and refused as for any login. When the proof does not hold, the step SHALL behave exactly as before. Only the library's passkey login SHALL supply a proof that holds.

#### Scenario: Satisfied at creation
- **WHEN** the passkey login hands the login completion step a user-verified login of a required user enrolled on nothing else
- **THEN** the session is created satisfied and marked as met by the first factor, and its token is returned without a challenge

#### Scenario: Other challenges still apply
- **WHEN** the same login is for a user whose password is older than the password-age policy allows
- **THEN** the login is refused with a password-change challenge carrying a session that is satisfied and owes the password change

### Requirement: Passkey endpoints plug into the chain
Enabling passkeys on the chain SHALL register the endpoints the `passkey-authentication` capability defines. The registration, saved-code confirm, emailed-code confirm, listing, rename and remove endpoints SHALL run after bearer authentication. The recovery gate, the enrolment gate and the MFA challenge gate SHALL decide, as their own requirements state, which sessions reach them. The passwordless begin and finish endpoints, when enabled, SHALL run as a first factor at a named slot of their own, after the one-time link slot and before Basic authentication. They SHALL complete the login through the login completion step, and their begin SHALL be guarded by the chain's source throttle step under the flow `passkey-login`. Flushing the chain's refusal logs SHALL flush the passkey samplers too. The passkey MFA method SHALL be served by the MFA slot like any other challenge method, with no endpoint of its own.

#### Scenario: Passwordless login reaches login completion
- **WHEN** a passwordless finish authenticates `u-1` and the policy requires a password change
- **THEN** the request is refused with a password-change challenge error carrying a pending session, exactly as form login would refuse it

#### Scenario: Unattributable source at passwordless begin
- **WHEN** a passwordless begin is posted from client address `0.0.0.0`
- **THEN** it is refused with the authentication failure error and no challenge is issued

#### Scenario: Registration needs bearer
- **WHEN** a request without a bearer credential posts to `/passkeys/register/begin`
- **THEN** it is refused as authentication required

### Requirement: The login completion step carries federated assurance evidence
The login completion step SHALL accept the asserted `amr` and `acr` of a federated login, hand them to the post-authentication policy phase as library-minted federated assurance evidence, and record them on the session in the write that creates it. Per-request evaluation SHALL hand a federated session's stored assurance to the policies as the same evidence. The step SHALL NOT mark the second factor satisfied on that evidence. Only the library's OIDC redemption SHALL supply the values to the step.

#### Scenario: Evidence reaches policy at login
- **WHEN** an OIDC redemption hands the step a login asserting `amr` `["mfa"]` for a required user enrolled on nothing
- **THEN** the session is created with `amr` `["mfa"]` and second-factor state none, and its token is returned without a challenge

#### Scenario: Evidence reaches policy per request
- **WHEN** a request presents the token of a federated session holding `amr` `["mfa"]`, for a required user, while the provider accepts `mfa`
- **THEN** the request reaches the handler

### Requirement: Chain-level rate-limit settings reach every guard the chain builds
A rate-limiter factory configured on the chain SHALL be used for every limiter the chain builds, including those of the second-factor, enrolment, recovery and passkey components it constructs, unless that flow was given its own limiter. An IPv6 source prefix configured on the chain SHALL be used by every source guard the chain builds. With neither configured, every flow SHALL keep its in-memory default and the /64 prefix. The chain's IPv6 aggregate setting SHALL likewise be used by every source guard the chain builds.

#### Scenario: Chain prefix groups a wider allocation
- **WHEN** a chain configured with a 48-bit IPv6 prefix throttles a source from `2001:db8:1:1::1` on the API-key flow, and a request arrives from `2001:db8:1:2::1`
- **THEN** the second request is refused as throttled

#### Scenario: Chain factory reaches a flow
- **WHEN** a chain configured with a consumer's factory refuses a wrong API key
- **THEN** the failure is recorded through a limiter the factory built for the API-key flow

#### Scenario: Default prefix
- **WHEN** a chain with no prefix configured throttles `2001:db8:1:1::1` and a request arrives from `2001:db8:1:2::1`
- **THEN** the second request is not throttled

### Requirement: Chain source guards count an IPv6 aggregate by default
Every source guard the chain builds SHALL also count IPv6 sources by an aggregate prefix of /56, with a limit four times the flow's limit, over the flow's window, in a limiter of its own. A consumer SHALL be able to set the aggregate prefix and multiplier, or turn the aggregate off. When the source prefix is already /56 or wider and the aggregate was not set explicitly, the default aggregate SHALL be skipped. For a flow given its own limiter, the aggregate SHALL use that limiter's reported limit and window; every limiter SHALL report them.

#### Scenario: Default aggregate
- **WHEN** a chain with default settings records 80 failed API-key attempts, 20 from each of `2001:db8:1:1::1`, `2001:db8:1:2::1`, `2001:db8:1:3::1` and `2001:db8:1:4::1`, and an attempt arrives from `2001:db8:1:5::1`
- **THEN** the attempt is refused as throttled

#### Scenario: Consumer aggregate
- **WHEN** a chain configured with a /48 aggregate and a multiplier of 2 records 40 failed API-key attempts, 20 from each of `2001:db8:1:1::1` and `2001:db8:1:200::1`, and an attempt arrives from `2001:db8:1:300::1`
- **THEN** the attempt is refused as throttled

#### Scenario: Aggregate turned off
- **WHEN** a chain with the aggregate turned off records 80 failed API-key attempts from four /64s in one /56, and an attempt arrives from a fifth /64 in it
- **THEN** the attempt is not throttled

#### Scenario: Wide source prefix skips the default aggregate
- **WHEN** a chain is configured with a 48-bit IPv6 source prefix and no aggregate setting
- **THEN** construction succeeds and its guards count no aggregate

#### Scenario: Aggregate follows a consumer limiter
- **WHEN** a chain with default settings gives the API-key flow its own limiter allowing 200 failures per minute, and 200 failed API-key attempts arrive from one /64
- **THEN** none of them is throttled by the aggregate, whose limit is 800 per minute

#### Scenario: Consumer limiter that reports no policy
- **WHEN** a chain with default settings gives the API-key flow its own consumer limiter
- **THEN** the aggregate is built from the limit and window that limiter reports, and no flow is left without an aggregate with only a warning

### Requirement: Contradictory aggregate settings fail at construction
Building a chain SHALL fail with a configuration error, naming the aggregate option for a contradictory setting and the flow for a flow limiter's policy, when an explicitly set aggregate prefix is not wider than the chain's source prefix, is outside 1 to 127, or has a multiplier below 1, when the aggregate is both set and turned off, when an aggregate is sized from a flow's own limiter that reports a limit below 1 or a window of zero or less (with the aggregate off nothing is sized from it, and construction succeeds), and when an aggregate's limit, the multiplier times the flow's limit, does not fit in an int.

#### Scenario: Aggregate no wider than the source
- **WHEN** a chain is configured with a 48-bit IPv6 source prefix and an explicit /56 aggregate
- **THEN** construction fails with an error naming the aggregate option

#### Scenario: Zero multiplier
- **WHEN** a chain is configured with an aggregate multiplier of 0
- **THEN** construction fails with an error naming the aggregate option

#### Scenario: Explicit aggregate over a limiter that reports no policy
- **WHEN** a chain configured with an explicit /48 aggregate with a multiplier of 2 gives the API-key flow its own consumer limiter reporting 50 failures per minute
- **THEN** construction succeeds and the API-key aggregate allows 100 failures per minute

#### Scenario: Consumer limiter reports an unusable policy
- **WHEN** a chain with default settings gives the API-key flow its own limiter that reports a limit of 0 and a window of 0
- **THEN** construction fails with an error naming the API-key flow, without asking the factory for an aggregate limiter

#### Scenario: Unusable policy with the aggregate off
- **WHEN** a chain with the aggregate turned off gives the API-key flow its own limiter that reports a limit of 0 and a window of 0
- **THEN** construction succeeds

#### Scenario: Consumer limit too large for the default aggregate
- **WHEN** a chain with default settings gives the API-key flow its own limiter whose limit times 4 does not fit in an int
- **THEN** construction fails with an error naming the API-key flow and pointing to the options that turn the aggregate off or set it

### Requirement: Password login is throttled per source
Form login and Basic authentication SHALL share one source guard for the flow `password-login`, checked before the pre-authentication phase. By default its limiter SHALL come from the chain's limiter factory under namespace `password-login`, with a limit of 50 failures per 15 minutes. Authentication failures and account-locked refusals SHALL count against the source, and successes SHALL NOT. A consumer SHALL be able to give either endpoint its own limiter.

#### Scenario: Spraying one password across accounts
- **WHEN** one source posts a wrong password for 50 different usernames within 15 minutes and then posts for a 51st
- **THEN** the 51st request is refused as throttled, without the pre-authentication phase or the password being evaluated

#### Scenario: Form and Basic share the allowance
- **WHEN** one source fails 30 form logins and then 20 Basic authentications within 15 minutes, and makes one more form login
- **THEN** the form login is refused as throttled

#### Scenario: Successes spend nothing
- **WHEN** one source makes 100 successful form logins and 49 failed ones within 15 minutes, and then makes one more failed login
- **THEN** that request is not throttled

#### Scenario: Locked refusals count
- **WHEN** one source makes 50 form logins for a locked account within 15 minutes and then logs in as another user
- **THEN** that request is refused as throttled

#### Scenario: Consumer limiter
- **WHEN** form login is given its own limiter with a limit of 10
- **THEN** the eleventh failed login from one source within the limiter's window is refused as throttled, and Basic authentication keeps the default limiter

#### Scenario: Factory namespace
- **WHEN** a chain with a consumer's factory enables form login and Basic authentication
- **THEN** the factory is asked once for namespace `password-login`, with a limit of 50 and a window of 15 minutes

#### Scenario: Own limiter under a shared factory
- **WHEN** a chain with a shared limiter factory that refuses one namespace with two policies enables form login with its own limiter of 10 per minute and Basic with the default
- **THEN** construction succeeds, and form login's guard and IPv6 aggregate share no bucket with Basic's

#### Scenario: Unattributable source
- **WHEN** a form login arrives with no client address
- **THEN** it is refused as unattributable without the password being evaluated

### Requirement: A locked account's login refusal looks like a wrong password by default
When the pre-authentication phase denies with the account-locked refusal, form login and Basic authentication SHALL, by default, refuse with an error identifiable as both the authentication failure and the account-locked refusal, so the status mapping answers 401. Before refusing they SHALL spend the authenticator's decoy verification on the presented password. Basic SHALL set its challenge header. A consumer SHALL be able to opt in to disclosing the lock, which refuses with the account-locked refusal alone, answered 429, without the decoy and, for Basic, without the challenge header.

#### Scenario: Default response
- **WHEN** a form login for a locked account arrives and the consumer's error handling writes only the mapped status
- **THEN** the response is 401, as for a wrong password

#### Scenario: Equal password work
- **WHEN** a form login for a locked account arrives through an authenticator built on the password provider
- **THEN** one decoy verification is performed and the account's own password hash is not verified

#### Scenario: Disclosure chosen
- **WHEN** the chain is configured to disclose locks and a form login for a locked account arrives
- **THEN** the response is 429 and no decoy verification is performed

#### Scenario: Disclosed Basic lock
- **WHEN** the chain is configured to disclose locks and a Basic request for a locked account arrives
- **THEN** the response is 429 and carries no `WWW-Authenticate` header

#### Scenario: Authenticator without a decoy
- **WHEN** a chain enables form login with an authenticator that offers no decoy verification, or with a manager none of whose providers offers one, and locks are not disclosed
- **THEN** construction writes one warning that lock refusals may be told apart by their timing

### Requirement: Login failures are counted even when the client disconnects
Form login and Basic authentication SHALL record a failed attempt, and the source guard's failure, on a context from which the request's cancellation has been removed.

#### Scenario: Client disconnects after a wrong password
- **WHEN** a form login with a wrong password is refused and the request's context is cancelled before the attempt is recorded
- **THEN** the attempt store receives the failure on a context that is not cancelled

### Requirement: The chain reads time from one replaceable time source
The chain SHALL offer a time-source option, and SHALL use the system clock when none is configured. Every time the chain's built-in interceptors record, and every time check they make, SHALL come from that source. Every time-keeping component the chain builds for itself SHALL read the same source: the second-factor challenge state and its default store, the second-factor verification throttle, the source guards and the limiters the chain's default factory builds, and the account-recovery core. A dependency the consumer builds and hands to the chain SHALL keep its own time source, including a recovery core given its own time source. An absent time source, including a typed-nil one, SHALL fail construction.

#### Scenario: System clock by default
- **WHEN** a chain is built with no time-source option and a second-factor challenge is begun
- **THEN** the challenge's expiry is measured from the system time at begin

#### Scenario: Consumer time source drives the chain's own state
- **WHEN** a consumer configures the chain with a controlled time source, a signed-in user begins a second-factor challenge, and the source advances past the challenge's lifetime
- **THEN** answering the challenge is refused as expired, with no real waiting
- **AND** after the source also passes the challenge's issuance window, the chain's expiry task for that method removes the challenge

#### Scenario: A throttle window follows the chain's source
- **WHEN** a chain with a controlled time source and the default limiter factory refuses a source for exceeding its password-login failures, and the source advances past the window
- **THEN** a login from that source is no longer refused for throttling, with no real waiting

#### Scenario: The second-factor verification throttle follows the chain's source
- **WHEN** a chain with a controlled time source and no limiter of the consumer's for second-factor verification throttles a user after too many wrong codes, and the source advances past the throttle's window
- **THEN** the user may answer again, with no real waiting

#### Scenario: A consumer's dependency keeps its own source
- **WHEN** the chain has one controlled time source and the consumer's recovery core is given a different one
- **THEN** the recovery core's codes and holds expire on the recovery core's own source

#### Scenario: Absent time source
- **WHEN** the chain's time-source option is given a nil or typed-nil source
- **THEN** construction fails with a configuration error naming the option

### Requirement: A password change at the resolve endpoint clears the user's lockout failures
When the consumer's function at the password-change resolve endpoint succeeds, the chain SHALL clear the lockout failures of the user's account and of the username they sign in with, so the new password is not refused for guesses made at the old one. A failure of the function SHALL clear nothing. A failure to clear SHALL be logged and SHALL NOT change the outcome. The documentation SHALL state that a password changed outside the chain must be cleared through the lockout policy's reset.

#### Scenario: New password is not held to old failures
- **WHEN** `ada` has seven failures in the window, so pre-authentication owes a wait of 120 seconds, and a session of `ada` resolves a password change successfully
- **THEN** a form login by `ada` with the new password, posted at once, succeeds

#### Scenario: Recovered account at the ceiling
- **WHEN** `ada` has one hundred failures in the window, recovers, and the recovery-pending session resolves a password change successfully
- **THEN** a form login by `ada` with the new password succeeds

#### Scenario: Refused change clears nothing
- **WHEN** `ada` has seven failures in the window, and the consumer's function at the resolve endpoint refuses the new password as reused
- **THEN** `ada` still has seven failures in the window

#### Scenario: Clearing fails
- **WHEN** a session of `ada` resolves a password change successfully, and the attempt store fails to clear
- **THEN** the consumer's function still owns the response, and one error record names the failed clearing

#### Scenario: Without an account resolver
- **WHEN** the chain's authenticator exposes no account resolver, `ada` is held, an observer is supplied, and a session of `ada` resolves a password change successfully
- **THEN** the observer is told that the hold on `ada` was lifted

#### Scenario: Failures made before a rename
- **WHEN** `ada` has seven failures in the window, is renamed to `ada.lovelace`, and a session of hers resolves a password change successfully
- **THEN** a form login by `ada.lovelace` with the new password, posted at once, succeeds

### Requirement: An unknown username is locked exactly like a known one
Form login and Basic authentication SHALL record a failure for a submitted username with no account exactly as for one with an account, and SHALL refuse it under lock with the same error, the same status and the same password work, so the lockout cannot tell an attacker whether an account exists.

#### Scenario: Unknown and known look alike under lock
- **WHEN** five form logins with wrong passwords are refused for `ada`, which has an account, and five for `nobody`, which does not, and each then posts once more within the first wait
- **THEN** both sixth requests are refused with the same error and status, and each spends one decoy verification

#### Scenario: Disclosure chosen
- **WHEN** the chain is configured to disclose locks, and the same sequence is posted for `ada` and `nobody`
- **THEN** both sixth requests are answered 429 with the account-locked refusal

### Requirement: A capped lockout policy requires its own view at the password logins
When the chain's policies include a lockout policy with a cap, construction SHALL fail with a configuration error when form login or Basic authentication is given any attempt store other than that policy's view, because only the view advances the consecutive count. When the chain's policies include any lockout policy, capped or not, construction SHALL fail with a configuration error when form login or Basic authentication is given an attempt store that cannot charge an attempt before the password check, or that is the view of a lockout policy the chain does not register, because the charge is what bounds concurrent guesses and only the registered policy sees it. A consumer's wrapper that forwards the charge SHALL remain valid for a policy without a cap. Each error SHALL name the endpoint's attempt-store setting. A chain with no lockout policy SHALL leave any attempt store valid.

#### Scenario: Raw store with a cap
- **WHEN** the chain's lockout policy has a cap, and form login is given the policy's underlying attempt store instead of the policy's view
- **THEN** construction fails with a configuration error naming form login's attempt store

#### Scenario: View with a cap
- **WHEN** the chain's lockout policy has a cap, and form login and Basic authentication are both given the policy's view
- **THEN** construction succeeds

#### Scenario: Raw store without a cap
- **WHEN** the chain's lockout policy has no cap, and Basic authentication is given the underlying attempt store, which cannot charge an attempt
- **THEN** construction fails with a configuration error naming Basic authentication's attempt store

#### Scenario: View without a cap
- **WHEN** the chain's lockout policy has no cap, and form login and Basic authentication are both given the policy's view
- **THEN** construction succeeds

#### Scenario: Another policy's view
- **WHEN** the chain registers one lockout policy, and form login is given the view of a second lockout policy the chain does not register
- **THEN** construction fails with a configuration error naming form login's attempt store

#### Scenario: No lockout policy
- **WHEN** the chain registers no lockout policy, and Basic authentication is given a plain attempt store
- **THEN** construction succeeds

### Requirement: A held account is refused like any locked account
Form login and Basic authentication SHALL refuse a held identifier exactly as they refuse any locked one: by default as an authentication failure, with the decoy verification spent and, for Basic, the challenge header; and, when the consumer has chosen to disclose locks, as the account-locked refusal answered 429. In both cases the consumer's error handling SHALL be able to identify the refusal as a hold.

#### Scenario: Held by default
- **WHEN** `ada` is held and a form login for `ada` arrives with the correct password
- **THEN** it is refused with the authentication failure error, answered 401, one decoy verification is spent, and the account's password is not checked
- **AND** the error is identifiable as a hold by the consumer's error handling

#### Scenario: Held, disclosure chosen
- **WHEN** the chain is configured to disclose locks, and a Basic request for a held `ada` arrives
- **THEN** it is answered 429 with the account-locked refusal, identifiable as a hold, and carries no `WWW-Authenticate` header

#### Scenario: Unknown username held alike
- **WHEN** `ada`, which has an account, and `nobody`, which does not, are both held, and a form login arrives for each
- **THEN** both are refused with the same error and status, and each spends one decoy verification

### Requirement: A held account is released by recovery and a password change
A user whose account is held SHALL be able to complete a recovery whose proofs do not include the password, and the password change that completes it at the resolve endpoint SHALL lift the hold, so the user can sign in with the new password.

#### Scenario: Recover, change, sign in
- **WHEN** `ada` is held, completes a recovery with a saved code and an issued code, and resolves a password change on the recovery session
- **THEN** a form login by `ada` with the new password succeeds

#### Scenario: Password proof refused while held
- **WHEN** `ada` is held, and posts a recovery with a saved code and the correct password
- **THEN** the recovery is refused as locked, and the password is not checked

### Requirement: Session-reference bearers authenticate against a live session and a live user
When enabled, session-reference authentication SHALL handle requests whose `Authorization` header uses the configured scheme, `Bearer` by default, matched without regard to case, and SHALL treat the presented value as a session identifier with no signed token. It SHALL refuse a malformed value before any store lookup, load the session, reload its user by the user reference the session records, never by username, then publish and evaluate exactly as signed bearer tokens are.

#### Scenario: Live session reference
- **WHEN** a request carries `Authorization: Bearer <session identifier>` for a live session of a live user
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
- **WHEN** the consumer sets the scheme to `Session` and a request carries `Authorization: session <live identifier>`
- **THEN** the request is authenticated

### Requirement: A chain runs one bearer mode
A chain SHALL enable at most one of signed bearer tokens and session-reference bearers. Enabling both SHALL fail construction with a configuration error. Signed bearer tokens SHALL remain the default mode; session-reference authentication SHALL be enabled only by the consumer.

#### Scenario: Both modes
- **WHEN** a chain is built with both signed bearer tokens and session-reference bearers enabled
- **THEN** construction fails with a configuration error

### Requirement: The session-reference mode issues session references
With session-reference authentication enabled, every chain endpoint that issues a credential, including login completion, second-factor verification, recovery completion and session renewal, SHALL issue the session's identifier as the credential. Giving such an endpoint a token generator while the mode is enabled SHALL fail construction with a configuration error.

#### Scenario: Login issues the reference
- **WHEN** a password login succeeds on a chain with session-reference authentication
- **THEN** the credential handed to the login responder is the new session's identifier, and a request bearing it authenticates

#### Scenario: Generator with the reference mode
- **WHEN** a chain enables session-reference authentication and gives the login endpoint a token generator
- **THEN** construction fails with a configuration error

### Requirement: The renewal endpoint rotates the presented session with a grace window
When enabled, the renewal endpoint SHALL answer `POST` on its path, `/session/renewal` by default, for an authenticated request with a session, by rotating that session with the grace window, 30 seconds by default. It SHALL answer through a responder, replaceable by the consumer, given the successor, the user and the renewal kind. The default SHALL be 200 with the credential and `Cache-Control: no-store`. Other requests SHALL pass through.

The successor's credential SHALL be issued before the rotation is stored. When it cannot be issued, the renewal SHALL fail as a dependency failure, not as a refusal, whatever the issuer's error wraps, and SHALL store, supersede and revoke nothing, so the presented credential keeps the standing it had. Every path that issues a credential SHALL answer an issuing failure so.

The endpoint's reload of the session's user SHALL refuse a user who no longer exists with the authentication-required error. Any other reload failure is a dependency failure: it SHALL fail the request with fixed library text that keeps the loader's error reachable, and SHALL NOT be answered with the authentication-required error. A reload the request's own context ended SHALL fail with an error that matches that context's error, and SHALL NOT be answered with the authentication-required error.

#### Scenario: Default renewal
- **WHEN** an authenticated session sends `POST /session/renewal`
- **THEN** the response is 200 with a credential for a successor, with `Cache-Control: no-store`
- **AND** the old credential still authenticates for 30 seconds

#### Scenario: Consumer path, grace and responder
- **WHEN** the consumer sets the path `/api/v1/session/renewal`, a 60-second grace and a responder, and an authenticated session posts to that path
- **THEN** the consumer's responder is called with the successor, the user and the kind fresh, and the old credential authenticates for 60 seconds

#### Scenario: Retry inside the window
- **WHEN** the old credential posts to the renewal path again inside its window
- **THEN** the responder is called with a further successor and the kind re-rotation

#### Scenario: Unauthenticated renewal
- **WHEN** a request without authentication posts to the renewal path
- **THEN** it is refused with the authentication-required error

#### Scenario: Lost race
- **WHEN** two renewals of the same session run concurrently
- **THEN** one succeeds and the other is refused with the renewal-conflict error

#### Scenario: Successor credential cannot be issued
- **WHEN** a live session posts to the renewal path in signed-token mode, and the key source fails when the successor's token is issued
- **THEN** the renewal fails as a dependency failure, not as a refusal, and nothing is superseded
- **AND** 31 seconds later the same credential still authenticates and renews, and no reuse is reported

#### Scenario: An issuer error that wraps a refusal is still a dependency failure
- **WHEN** the consumer's token generator fails with an error that wraps an error the default status mapping answers with 401, at renewal or at login
- **THEN** the default mapping answers 500, and the issuer's error stays reachable from the returned error

#### Scenario: User store outage at renewal
- **WHEN** a live session posts to the renewal path, and the user loader fails with an error that is not identifiable as "user not found"
- **THEN** the request fails with an error from which the loader's error is reachable, which the default status mapping answers with 500
- **AND** the error does not match the authentication-required error, and nothing is rotated

#### Scenario: Grace above the ceiling
- **WHEN** the renewal endpoint is configured with a 10-minute grace
- **THEN** construction fails with a configuration error

#### Scenario: Signed-token mode needs a generator
- **WHEN** the renewal endpoint is enabled on a chain with signed bearer tokens and no token generator
- **THEN** construction fails with a configuration error

### Requirement: The renewal endpoint can give the successor a new lifetime
By default a renewed successor SHALL keep its predecessor's absolute deadline. The consumer SHALL be able to supply a function of the request and the renewed session that chooses the successor's lifetime, bounded as the session capability requires: a choice above the lifetime maximum SHALL fail the renewal with a configuration error and store nothing, and a deadline past the family maximum SHALL be cut to it. The responder SHALL receive the successor with the deadline actually stored.

#### Scenario: Default carries over
- **WHEN** a session whose absolute deadline is 21:00 is renewed at 15:00 with no lifetime function
- **THEN** the successor's absolute deadline is 21:00

#### Scenario: Consumer lifetime
- **WHEN** the consumer's lifetime function returns 30 days, under a 30-day lifetime maximum and a 90-day family maximum, for a family started 10 days ago
- **THEN** the successor's absolute deadline is now plus 30 days

#### Scenario: Last renewal cut to the family maximum
- **WHEN** the same function returns 30 days for a family started 80 days ago under a 90-day family maximum
- **THEN** the responder receives a successor whose absolute deadline is the family start plus 90 days

### Requirement: Login can choose the session's lifetime
Password login SHALL accept a consumer function of the request and its parsed login parameters that returns the lifetime to give the new session, or none for the absolute timeout. With no function, every login SHALL receive the absolute timeout. A returned lifetime above the session manager's maximum SHALL fail the login with a configuration error, map to 500, and create no session.

#### Scenario: Default lifetime
- **WHEN** a password login succeeds on a chain with no lifetime function and a 12-hour absolute timeout
- **THEN** the session's absolute deadline is 12 hours after login

#### Scenario: Remembered login
- **WHEN** the consumer's function returns 30 days for logins whose parameters carry `remember` true, under a 30-day maximum, and such a login succeeds
- **THEN** the session's absolute deadline is 30 days after login

#### Scenario: Lifetime above the maximum
- **WHEN** the consumer's function returns 30 days under a 12-hour maximum
- **THEN** the login fails with a configuration error, mapping to 500, and no session is created

### Requirement: Consumer interceptors publish sessions and run the per-request phase as built-ins do
The chain SHALL let a consumer interceptor publish an authentication result together with its session, after which the session SHALL be readable from the request context and its activity SHALL be recorded as for a built-in. It SHALL also let the interceptor run the per-request policy phase with the same refusal and challenge handling bearer authentication applies, and SHALL refuse that phase unless the session and principal are the ones published.

#### Scenario: Published session is visible and touched
- **WHEN** a consumer interceptor publishes an authentication result and a live session, and the handler reads the session from the context
- **THEN** the handler receives that session, and its activity is recorded after the handler

#### Scenario: Per-request phase without matching publication
- **WHEN** a consumer interceptor runs the per-request phase for a session and principal it has not published
- **THEN** the phase refuses with the authentication-required error and runs no policy

#### Scenario: Per-request challenge handled as built-in
- **WHEN** a consumer interceptor runs the per-request phase for a session the policy challenges for enrolment
- **THEN** the session is saved enrolment-pending and the enrolment gate refuses the request, as for a bearer-authenticated request

### Requirement: A session with no family cannot be published
Publishing a session that belongs to no family SHALL fail with an error that maps to 500 and SHALL publish nothing, because such a session would have no reuse detection, family revocation or logout.

#### Scenario: Session with no family
- **WHEN** a consumer interceptor publishes an authentication result and a session whose family is the nil identifier
- **THEN** publishing fails with an error, nothing is published, and the request is answered 500

### Requirement: The chain's session manager can be given explicitly
By default the chain records activity, and marks per-request challenges, through the session manager of the first enabled built-in that has one. A consumer MAY give the chain its session manager explicitly, which then takes precedence whatever the option order. A nil session manager SHALL be a configuration error.

#### Scenario: Consumer-only chain with its session manager
- **WHEN** the chain is given a session manager explicitly, its only authenticator is a consumer interceptor, and that interceptor publishes a live session
- **THEN** the session's activity is recorded after the handler

#### Scenario: Nil session manager
- **WHEN** the chain is given a nil session manager
- **THEN** construction fails with a configuration error

### Requirement: Logout ends the whole sign-in
When logout deletes a session, it SHALL revoke every session of that session's family, so logging out with an identifier inside its renewal window also ends the successor. A session that was never renewed is the only member of its family, so logout behaves exactly as before for it. The revocation SHALL complete even when the client disconnects during the request.

#### Scenario: Logout with the predecessor inside its window
- **WHEN** session O is renewed into S1 with a 30-second grace, and a request bearing O posts to the logout path inside the window
- **THEN** logout answers 200, and a later request bearing S1 is refused

#### Scenario: Client disconnects during logout
- **WHEN** a request bearing session O posts to the logout path and its client disconnects once the caller is authenticated
- **THEN** O and every other session of its family no longer load

### Requirement: A coalescing interval must be shorter than every idle timeout the policy enforces
A chain whose session manager coalesces activity writes SHALL fail construction with a configuration error when its policy engine enforces an idle timeout no longer than that interval, because the stored last-access time can be up to one interval stale.

#### Scenario: Idle policy shorter than the interval
- **WHEN** the chain's session manager coalesces activity over 10 minutes and its engine holds an idle-timeout policy of 5 minutes
- **THEN** construction fails with a configuration error

#### Scenario: Idle policy longer than the interval
- **WHEN** the same chain's idle-timeout policy is 15 minutes
- **THEN** the chain builds

### Requirement: A renewal does not refresh authentication for freshness checks
An endpoint that requires a recent authentication SHALL judge it by the session's authentication time, never by when the session was created or last renewed.

#### Scenario: Recovery codes after a renewal
- **WHEN** a session signed in at 09:00 is renewed at 15:00, and at 15:01 it asks to regenerate recovery codes under a 15-minute freshness window
- **THEN** the request is refused as needing reauthentication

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

### Requirement: The session-reference guard's limiter is replaceable
A consumer SHALL be able to supply the session-reference bearer's limiter, and a shared limiter factory SHALL build it as it builds every guarded flow's.

#### Scenario: Consumer limiter
- **WHEN** the consumer gives the session-reference bearer its own limiter
- **THEN** the bearer's failures are recorded on that limiter

### Requirement: Renewals are throttled per family
The renewal endpoint SHALL, by default, count every renewal of a family and refuse a renewal with the renewal-throttled error, rotating nothing, when the family has renewed 10 times within 10 minutes. A consumer SHALL be able to supply its own limiter.

#### Scenario: Renewal loop
- **WHEN** a session's family renews 10 times within 10 minutes, and renews again
- **THEN** the 11th renewal is refused with the renewal-throttled error, and nothing is rotated

#### Scenario: Another family unaffected
- **WHEN** one family has reached the limit and another family of the same user renews
- **THEN** that renewal succeeds

### Requirement: An explicit session manager is the bearer's
When the chain enables a built-in bearer, a session manager given to the chain explicitly SHALL be the one that bearer resolves sessions through; any other SHALL be a configuration error, since activity, second-factor rotation and enrolment marks would be written through a manager the bearer does not load from.

#### Scenario: Session manager other than the bearer's
- **WHEN** the chain enables a built-in bearer with session manager M1 and is given session manager M2 explicitly, in either option order
- **THEN** construction fails with a configuration error

#### Scenario: Session manager equal to the bearer's
- **WHEN** the chain enables a built-in bearer with session manager M1 and is given M1 explicitly
- **THEN** the chain builds

### Requirement: Refused late renewals count against the source
In the session-reference mode, a late credential let through to the renewal endpoint under unused-successor recovery, which the endpoint then refuses as expired, not found or reused, SHALL be recorded against its source as a refused reference is. One the endpoint renews SHALL NOT be recorded. One that fails as a dependency failure, or whose request's own context ended before the load reached a verdict, SHALL NOT be recorded. A load that reached a refusal SHALL be refused and recorded even when the request's own context has ended by then.

#### Scenario: Refused late renewals count against the source
- **WHEN** unused-successor recovery is on, and one source posts 100 late renewals within a minute that the endpoint refuses, and then another late renewal
- **THEN** the 101st request is refused without a store lookup

#### Scenario: A recovered late renewal spends nothing
- **WHEN** unused-successor recovery is on, and a late renewal of a session whose successor was never used is renewed
- **THEN** nothing is recorded against its source

#### Scenario: A late renewal during an outage spends nothing
- **WHEN** unused-successor recovery is on, and a late renewal fails because the session store fails with an error that is not a refusal
- **THEN** nothing is recorded against its source

#### Scenario: A refusal wins over a client that leaves
- **WHEN** unused-successor recovery is on, and the endpoint's load of a late renewal reports the session reused while the request's context has been cancelled
- **THEN** the renewal is refused with the authentication-required error, matching the reused-session error
- **AND** one failure is recorded against its source

### Requirement: A resolved session authenticates only its own, active user
Signed bearer tokens, session references and the renewal endpoint, including a late renewal, SHALL refuse with the authentication-required error when the reloaded user's identifier differs from the user reference the session records, or when the reloaded user is not active. An empty user reference matches no user. A refused session SHALL NOT be revoked by the refusal; it authenticates again if its user is re-enabled before it expires. A reload that fails for any reason other than the user not being found is not this refusal: each of these paths answers it as a dependency failure, or, when the request's own context ended, with that context's error.

#### Scenario: Username reassigned to another user
- **WHEN** a chain configured to use usernames receives a signed bearer token naming user `u-1`'s session, and the username in the token now belongs to user `u-2`
- **THEN** the request is refused with the authentication-required error and the handler does not run

#### Scenario: Late renewal with a subject that is not the session's user
- **WHEN** a default chain's renewal endpoint receives a valid token with subject `u-2`, naming a superseded session of `u-1` that may only be renewed late
- **THEN** it is refused with the authentication-required error and no successor is created

#### Scenario: Late renewal under usernames with a username that is not the session's user's
- **WHEN** a chain configured to use usernames has a renewal endpoint receiving a valid token naming a superseded session of `u-1` that may only be renewed late, and the token's username was renamed, reassigned, or belongs to `u-2`
- **THEN** it is refused with the authentication-required error and no successor is created, as the same token is refused on a live session

#### Scenario: Session and user with no identifier
- **WHEN** a session records no user reference and the loader returns a user with no identifier
- **THEN** it is refused with the authentication-required error, since an empty reference names no one

#### Scenario: Rename keeps a live token working
- **WHEN** user `u-1` is renamed from `alice` to `ana` while a default token with subject `u-1` is live
- **THEN** the request succeeds, with a principal whose username is `ana`

#### Scenario: Rename under the username subject
- **WHEN** the same rename happens on a chain configured to use usernames, and the token's subject is `alice`
- **THEN** it is refused with the authentication-required error

#### Scenario: Disabled user's live session
- **WHEN** a request carries a valid credential for a live session whose user has been disabled
- **THEN** it is refused with the authentication-required error

#### Scenario: Disabled user renews
- **WHEN** a disabled user's session posts to the renewal endpoint, inside or after the session's grace window
- **THEN** it is refused with the authentication-required error and no successor is created

#### Scenario: Re-enabled user
- **WHEN** a disabled user is re-enabled while their session is still live
- **THEN** that session authenticates again

### Requirement: Credential-bearing responses are never cached
Every default responder that returns a credential, a challenge document or a session SHALL set `Cache-Control: no-store`. That covers form login, magic-link redemption, MFA begin and verify, passkey login, renewal, handoff redemption and recovery. A consumer responder SHALL own its own headers.

#### Scenario: Default form login response
- **WHEN** a form login succeeds with the default responder
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: MFA begin response
- **WHEN** an MFA begin succeeds with the default responder
- **THEN** the response carries `Cache-Control: no-store`

#### Scenario: Consumer responder
- **WHEN** the consumer replaces the form login responder
- **THEN** the library adds no cache header to the consumer's response

### Requirement: An ownership guard without a checker or extractor fails at wiring
Building an ownership guard with a nil ownership checker or a nil identifier extractor SHALL panic at wiring time with a message naming the missing dependency, and SHALL NOT produce a guard that panics on a request.

#### Scenario: Nil checker
- **WHEN** the consumer builds an ownership guard with a nil checker
- **THEN** building it panics with a message naming the checker, before any request is served

#### Scenario: Nil extractor
- **WHEN** the consumer builds a resource guard with a nil identifier extractor
- **THEN** building it panics with a message naming the extractor

### Requirement: An unavailable user store is not a failed login
When form login or Basic authentication receives the authentication capability's unavailable error, it SHALL refuse with that error and answer exactly as it answers a wrong password, including Basic's `WWW-Authenticate` challenge, so that an outage reveals nothing about an account's existence or lock state. It SHALL count the refusal against the request's source, and SHALL NOT record or clear any failure for the username, because no password was compared.

#### Scenario: Outage during form login
- **WHEN** the user store returns a connection error while a form login for `ada` is authenticated
- **THEN** the request is refused with the unavailable error and answered as a wrong password is
- **AND** one failure is counted against the source and none is recorded for `ada`

#### Scenario: Outage during Basic authentication
- **WHEN** the user store returns a connection error while a Basic request for `ada` is authenticated
- **THEN** the request is refused with the unavailable error, answered 401, and carries the same `WWW-Authenticate` challenge as a wrong password
- **AND** one failure is counted against the source and none is recorded for `ada`

#### Scenario: An outage never holds an account
- **WHEN** a lockout policy holds an identifier after three consecutive failures, the user store is down for three Basic requests for `ada`, and the store then recovers
- **THEN** a Basic request with `ada`'s correct password succeeds

#### Scenario: A held account answers an outage as a free one does
- **WHEN** the user store is down, `bob` is held by the lockout policy with locks concealed, and `ada` is not
- **THEN** a form login for `bob` and one for `ada` receive the same status and headers

#### Scenario: Known and unknown users answer a partial outage alike
- **WHEN** the user store fails to load `ada` and has no user `zed`
- **THEN** a form login for `ada` and one for `zed` receive the same status and headers, and each is counted once against the source

#### Scenario: Outages are charged to the source
- **WHEN** the user store fails for every load, and more password logins arrive from one source than its limit allows in the window
- **THEN** the source guard refuses the requests beyond the limit, and no password work is spent on them

### Requirement: A client that leaves during the user load is charged to its source only
When form login or Basic authentication receives the uniform failure for a load the request's own context ended, it SHALL refuse it as a failed login and SHALL count it against the request's source, recorded on a context whose cancellation is stripped, but SHALL NOT record a failure for the username, because no password was compared. A login whose password was compared and refused SHALL be recorded for the username even when the client leaves afterwards.

#### Scenario: A client hangs up during the load
- **WHEN** a form login for `ada` is authenticated, the request's context is cancelled, and the user loader fails with that cancellation
- **THEN** the request is refused as a failed login
- **AND** one failure is counted against the source and none is recorded for `ada`

#### Scenario: A slow store behind client timeouts never holds an account
- **WHEN** a lockout policy holds an identifier after three consecutive failures, and three Basic requests with `ada`'s correct password each time out while the user store is slow to load
- **THEN** once the store answers in time, a Basic request with `ada`'s correct password succeeds

### Requirement: Requests expose their host and whether they arrived securely
Every request an interceptor judges SHALL expose its host and whether it arrived over a secure transport, as resolved by the chain: from the transport and the `Host` header by default, from the deployment declaration when the consumer declares the deployment HTTPS, and from trusted proxies when configured. Every adapter the library provides SHALL supply both. A consumer's own request implementation SHALL supply both too, and the chain SHALL read them only through the request, never from the framework.

#### Scenario: Direct TLS
- **WHEN** a request arrives over TLS for host `app.example.com` with no trusted proxies configured
- **THEN** an interceptor sees host `app.example.com` and a secure request

#### Scenario: Plain HTTP
- **WHEN** a request arrives over plain HTTP with no proxy configuration and no deployment declaration
- **THEN** an interceptor sees an insecure request

#### Scenario: Declared HTTPS deployment
- **WHEN** the consumer declares the deployment HTTPS and a request arrives over plain HTTP
- **THEN** an interceptor sees a secure request and the `Host` header's host

### Requirement: Browser-hardening layers run outside every authentication interceptor
The library SHALL publish three named slots ahead of every existing slot, in this order: security headers, then CORS, then CSRF protection. Each SHALL be empty unless its layer is enabled. Client resolution through trusted proxies SHALL happen before the first interceptor runs, and a host-not-allowed refusal, which no interceptor sees, SHALL still carry the headers the security-headers layer would set for that request. Every response the chain produces, including a CORS preflight answer and a CSRF refusal, SHALL pass through the security-headers slot.

#### Scenario: Preflight carries the headers
- **WHEN** security headers and CORS are enabled and an allowed preflight is answered
- **THEN** the 204 response carries `X-Content-Type-Options: nosniff`

#### Scenario: Consumer interceptor before CORS
- **WHEN** a consumer registers an interceptor immediately before the CORS slot
- **THEN** it runs after the security-headers layer and before the CORS layer

#### Scenario: Host refusal carries the headers
- **WHEN** security headers and trusted proxies are enabled and a request is refused as host-not-allowed
- **THEN** the 400 response carries `X-Content-Type-Options: nosniff`

### Requirement: Users can list and end their own sessions
When enabled, the chain SHALL offer endpoints, under `/sessions` by default with a replaceable prefix, that let a user with a full session:
- list their live sign-ins as the `sessions` capability defines, marking the one making the request, also when the request presents a predecessor still within its grace window;
- end one of their sign-ins by handle, which revokes that sign-in's family; ending the current one SHALL act as a logout;
- end every sign-in except the current one.

The listing SHALL never return session identifiers, only opaque handles valid for that user. Ending sign-ins SHALL require a recent authentication, judged by the recency check of the `reauthentication` capability, with its default window and the consumer's override; listing SHALL NOT. A recovery-pending or second-factor-pending session SHALL be refused as the chain refuses such sessions on any other route. A handle that is malformed, unknown or another user's SHALL be refused as not found, and nothing SHALL be revoked. Every response SHALL carry `Cache-Control: no-store`. A session-store failure SHALL fail the request as a dependency failure, and a request whose own context ended SHALL fail with that context's error. The endpoints SHALL be off by default, and enabling them without a session manager SHALL fail construction.

#### Scenario: Sign out other devices
- **WHEN** a user with three live sign-ins, who authenticated 2 minutes ago, ends every sign-in except the current one
- **THEN** the other two families are revoked and the current one remains

#### Scenario: Only the current sign-in
- **WHEN** a user whose only live sign-in is the current one ends every sign-in except the current one
- **THEN** nothing is revoked, and the request succeeds

#### Scenario: Stale session
- **WHEN** a user who authenticated 2 hours ago asks to end one of their sign-ins with the default recency window
- **THEN** the request is refused with the reauthentication-required error and nothing is revoked

#### Scenario: Listing needs no recent authentication
- **WHEN** a user who authenticated 2 hours ago lists their sign-ins
- **THEN** the listing is returned

#### Scenario: Another user's handle
- **WHEN** a user presents a session handle that belongs to another user
- **THEN** the request is refused as not found

#### Scenario: Ending the current sign-in
- **WHEN** a user ends their current sign-in by its own handle
- **THEN** the family is revoked and the request's own session no longer authenticates

#### Scenario: Current during the grace window
- **WHEN** a client presents its previous session reference within the renewal grace window and lists its sign-ins
- **THEN** its own sign-in is marked as the current one

#### Scenario: Store outage
- **WHEN** the session store fails while listing
- **THEN** the request fails with an error the default mapping answers with 500, and its text is fixed library text

### Requirement: Login upgrades an outdated password hash when the consumer supplies a write
When the consumer supplies a rehash write, a password login, Basic authentication or password re-proof whose password verified, and which is not refused afterwards, SHALL ask the current encoder whether the stored hash needs upgrading; when it does, the submitted password SHALL be re-encoded with the current encoder, only once the outcome is decided and only for a login not refused, and the write SHALL receive the user, the stored hash it replaces and the new hash, after the outcome is decided and on the same request, so the consumer can replace the hash only while it is still the stored one. A form login or password re-proof challenged for a second factor SHALL still upgrade. Basic authentication is stateless, so a challenge ends it: the request is refused, and it SHALL NOT upgrade. Neither the re-encoding nor the write SHALL change the outcome: an error from either SHALL be logged without the password or any hash. Without a write, no rehash SHALL happen.

#### Scenario: Raised cost
- **WHEN** the encoder is Argon2id at 128 MiB, a user's stored hash is Argon2id at 64 MiB, a rehash write is configured, and the user logs in
- **THEN** the login succeeds and the write receives the 64 MiB hash it replaces and a new Argon2id hash at 128 MiB

#### Scenario: No write configured
- **WHEN** the same login happens with no rehash write
- **THEN** no new hash is produced

#### Scenario: Wrong password
- **WHEN** a rehash write is configured and a login with an outdated stored hash fails for a wrong password
- **THEN** the write is not called

#### Scenario: Refused after the password verified
- **WHEN** a rehash write is configured, a login's password verifies against an outdated stored hash, and a post-authentication policy then refuses the login
- **THEN** the password is not re-encoded and the write is not called

#### Scenario: Write fails
- **WHEN** the rehash write returns an error
- **THEN** the login still succeeds, and the error is logged without any hash

#### Scenario: Password changed meanwhile
- **WHEN** a login with the old password verifies the old 64 MiB hash while a password change stores a new hash, and the rehash write then runs
- **THEN** the write receives the old 64 MiB hash as the one it replaces, so a conditional write leaves the new password in place

#### Scenario: Ready-made write is atomic
- **WHEN** the consumer uses the library's ready-made rehash write over a shipped identity store, and a password change commits between the login's verification and the write
- **THEN** the store decides the condition in the write itself, the new password stays, and the login still succeeds

#### Scenario: Challenged for a second factor
- **WHEN** a rehash write is configured and a form login with an outdated stored hash is challenged for a second factor
- **THEN** the write receives the upgraded hash

#### Scenario: Basic challenged for a second factor
- **WHEN** a Basic rehash write is configured and Basic authentication with an outdated stored hash is challenged for a second factor
- **THEN** the request is refused with the challenge and the write is not called

### Requirement: Logout can clear the browser's site data
When the consumer opts in, a successful logout response SHALL carry `Clear-Site-Data` with the directives the consumer chooses from `"cache"`, `"cookies"` and `"storage"`. It SHALL be sent only on a secure request. By default no `Clear-Site-Data` header SHALL be sent. Opting in with no directive, or with another directive, SHALL fail construction.

#### Scenario: Opted in
- **WHEN** the consumer opts into clearing `"cache"` and `"storage"` and a user logs out over HTTPS
- **THEN** the logout response carries `Clear-Site-Data: "cache", "storage"`

#### Scenario: Plain HTTP
- **WHEN** the consumer opts in and a user logs out over plain HTTP
- **THEN** the logout response carries no `Clear-Site-Data`

#### Scenario: Refused logout
- **WHEN** the consumer opts in and a logout is refused for a missing session
- **THEN** the refusal carries no `Clear-Site-Data`

### Requirement: A sign-in from an unseen device can notify the user
When the consumer opts in and sign-in metadata recording is on, a completed sign-in whose metadata matches none of the user's other live sign-ins SHALL send the user a notice through the sending port, after the sign-in is stored and without delaying the response. At most a bounded number of notices SHALL be in progress at once, 32 by default and replaceable; a notice beyond the bound SHALL be dropped and logged, never queued behind the response. Matching SHALL compare user agents by default and SHALL be replaceable, and the consumer SHALL be able to supply a port of devices seen earlier, which is consulted beside the live sign-ins. A user's first sign-in, with no other live sign-in and nothing in the port, SHALL NOT be notified. The notice SHALL contain the time and coarse device description, never a token, a link secret, a session handle or the full client address. A failure to send SHALL be logged and SHALL NOT affect the sign-in. Construction SHALL fail when the notice is enabled without metadata recording or without a sender.

#### Scenario: New browser
- **WHEN** the notice is on and a user with a live sign-in from `Firefox/140` signs in from `Safari/19`
- **THEN** the user receives a sign-in notice

#### Scenario: Known browser
- **WHEN** the notice is on and a user with a live sign-in from `Firefox/140` signs in again from `Firefox/140`
- **THEN** no notice is sent

#### Scenario: First sign-in
- **WHEN** the notice is on and a user with no other live sign-in signs in
- **THEN** no notice is sent

#### Scenario: Sign-in not stored
- **WHEN** the notice is on and a sign-in fails after its credential was issued but before its session was stored
- **THEN** no notice is sent

#### Scenario: Burst of sign-ins
- **WHEN** the notice is on, its store or sender is slow, and more sign-ins complete at once than the notice's concurrency bound (32 by default)
- **THEN** at most that many notices are in progress, the others are dropped and logged, and no sign-in's response waits for a notice

#### Scenario: Consumer's bound
- **WHEN** the consumer sets the notice's concurrency bound to 4
- **THEN** at most 4 notices are in progress at once

#### Scenario: Notice without metadata
- **WHEN** the consumer enables the notice with metadata recording off
- **THEN** building the chain fails with a configuration error naming the notice

### Requirement: The signal stream is answered after authentication
When the signal stream is enabled, the chain SHALL answer it only after every authentication interceptor has run, so a stream is opened on the identity the chain resolved, as for any protected route. Interceptors in earlier slots, such as security headers, trusted proxies, CORS and rate limits, SHALL apply to it as to any request.

#### Scenario: Rate limit before the stream
- **WHEN** a source is over its rate limit and requests the stream
- **THEN** it is refused by the rate limit, and no stream opens

#### Scenario: Pending-session gates before the stream
- **WHEN** a sign-in whose password change is pending requests the stream
- **THEN** it is refused by the password-change gate, and no stream opens

#### Scenario: Consumer authentication
- **WHEN** a consumer's own interceptor authenticates a cookie session and publishes its sign-in
- **THEN** the stream opens for that sign-in

### Requirement: Stream requests record no session activity
A request for the signal stream SHALL NOT record activity on its session, unlike other authenticated requests, so it does not move the idle deadline.

#### Scenario: Opening a stream
- **WHEN** a client opens a stream on a sign-in whose idle deadline is 10:30
- **THEN** the idle deadline is still 10:30

#### Scenario: Stream held open past the touch interval
- **WHEN** a stream stays open for longer than the session manager's touch interval, and the client sends no other request
- **THEN** the sign-in's last-activity time and idle deadline are unchanged

#### Scenario: Consumer interceptor asks before recording activity
- **WHEN** a consumer interceptor that records activity itself runs before the stream and asks whether the request records session activity
- **THEN** it is told the stream request does not

### Requirement: A cross-origin stream is governed by CORS
A cross-origin request for the signal stream SHALL be answered only for an origin the chain's CORS policy names: with credentials allowed for a stream authenticated by a cookie, where a wildcard SHALL NOT count; and with or without them, a wildcard included, for a stream authenticated by an `Authorization` header. `Origin: null` SHALL never pass.

#### Scenario: Allowed origin
- **WHEN** CORS allows `https://app.example.com` with credentials and a page there opens the stream
- **THEN** the stream opens with that origin's CORS headers

#### Scenario: Bearer page on an allowed origin, without credentials
- **WHEN** CORS names `https://app.example.com` without credentials, and a page there sends a `fetch()` of the stream with an `Authorization` header
- **THEN** the stream opens

#### Scenario: Wildcard CORS and a bearer token
- **WHEN** CORS allows `*`, and a page on another site sends a `fetch()` of the stream with an `Authorization` header
- **THEN** the stream opens

#### Scenario: An echoed origin varies
- **WHEN** the stream's response echoes an allowed origin
- **THEN** it carries `Vary: Origin`

#### Scenario: Preflight for a bearer client
- **WHEN** CORS allows `https://app.example.com` with the `Authorization` header, and a page there sends the preflight for a `fetch()` of the stream
- **THEN** the preflight is answered by CORS with that origin and header allowed, and no stream opens for the preflight

### Requirement: A stream from an untrusted origin is refused before it opens
A request from any other origin SHALL be refused with 403 before a stream opens, by its `Sec-Fetch-Site` and `Origin` headers as unsafe requests are judged, whether or not CSRF protection is enabled, and SHALL NOT be reported as a CSRF attack. A request carrying neither header SHALL pass. The stream changes no state, so CSRF protection SHALL NOT require a token for it.

#### Scenario: Other origin
- **WHEN** a page on `https://evil.example` opens the stream with the user's cookies
- **THEN** it is refused with 403, no stream opens, and the sign-in's stream count is unchanged

#### Scenario: Cross-site page with CSRF protection off
- **WHEN** CSRF protection is not enabled and a request for the stream carries `Sec-Fetch-Site: cross-site` from an origin CORS does not allow
- **THEN** it is refused with 403

#### Scenario: Wildcard CORS and a cookie
- **WHEN** CORS allows `*`, and a page on another site opens the stream with the user's cookies
- **THEN** it is refused with 403

#### Scenario: Client without fetch metadata
- **WHEN** a non-browser client requests the stream with a valid bearer token and neither `Sec-Fetch-Site` nor `Origin`
- **THEN** the stream opens

#### Scenario: Cookie stream without a CSRF token
- **WHEN** CSRF protection is enabled and a same-origin page opens the stream with its cookie session and no CSRF token
- **THEN** the stream opens

### Requirement: The OpenID Provider's endpoints plug into the chain
When enabled, the provider SHALL answer on the chain under a prefix, `/oauth2` by default, with these paths:
- authorization `/authorize` and resume `/authorize/resume`;
- token `/token`, UserInfo `/userinfo`, revocation `/revoke`, introspection `/introspect`;
- end-session `/logout`, its confirmation `/logout/confirm`, and the user's consents `/consents`;
- when the provider has enabled the device grant, device authorization `/device-authorization` and code entry `/device`.

A request on any other path SHALL pass through.

#### Scenario: Other path
- **WHEN** the provider is enabled and a request arrives for `/api/orders`
- **THEN** it passes through to the next interceptor

#### Scenario: Device endpoints with the grant enabled
- **WHEN** the provider has enabled the device grant, with default paths
- **THEN** the chain answers device authorization at `/oauth2/device-authorization` and code entry at `/oauth2/device`, and lists both among its endpoints

#### Scenario: Device endpoints without the grant
- **WHEN** the provider has not enabled the device grant
- **THEN** a request for `/oauth2/device-authorization` passes through, and neither path is listed among the chain's endpoints

### Requirement: The provider's paths are replaceable and published as used
The provider SHALL answer the two metadata documents at the paths their standards derive from the issuer, which a base path does not change. The consumer SHALL be able to change the prefix and each endpoint path; both SHALL be relative to the chain's base path when one is set. Endpoint URLs in the metadata, `jwks_uri` included, SHALL follow the paths in use.

#### Scenario: Default paths
- **WHEN** the provider is enabled with defaults and issuer `https://id.example.com`
- **THEN** the metadata's `token_endpoint` is `https://id.example.com/oauth2/token`, and a POST there reaches the token endpoint

#### Scenario: Consumer prefix
- **WHEN** the consumer sets the prefix to `/op`
- **THEN** the token endpoint answers at `/op/token`, the metadata names it, and a POST to `/oauth2/token` passes through

#### Scenario: Under a base path
- **WHEN** the base path is `/auth` and the provider is enabled with issuer `https://id.example.com/auth`
- **THEN** the token endpoint answers at `/auth/oauth2/token`, the metadata's `token_endpoint` is `https://id.example.com/auth/oauth2/token`, and the OpenID configuration answers at `/auth/.well-known/openid-configuration`

#### Scenario: Endpoint path within the base
- **WHEN** the base path is `/auth`, the issuer is `https://id.example.com/auth`, and the consumer sets the token endpoint path to `/tokens`
- **THEN** the token endpoint answers at `/auth/tokens` and the metadata names that path

### Requirement: Provider wiring mistakes fail at construction
Building a chain with the provider SHALL fail with a configuration error naming the provider when:
- neither bearer mode is enabled, because the resume needs a sign-in credential;
- the JWKS endpoint is not enabled;
- the provider is enabled more than once;
- a session manager the chain is wired with does not report sign-in ends to the provider (`sessions`), because grants would then outlive a logout;
- one of its paths collides with another of its paths or with another endpoint of the chain, as the chain-wide collision requirement judges;
- a base path is set and the issuer does not cover it, as the issuer requirement states, unless the consumer waived that check.

#### Scenario: No bearer mode
- **WHEN** the provider is enabled on a chain with form login and no bearer mode
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Session manager not reporting to the provider
- **WHEN** the provider is enabled on a chain whose session manager was built without the provider as an end observer
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Path collision
- **WHEN** the consumer sets the provider's end-session path to the chain's sign-out path
- **THEN** construction fails with a configuration error naming the provider and logout

#### Scenario: Issuer outside the base path
- **WHEN** the base path is `/auth` and the issuer is `https://id.example.com`
- **THEN** construction fails with a configuration error naming the provider

### Requirement: A provider path is one that can be published as served
Building a chain SHALL fail with a configuration error naming the option when a provider path or prefix holds a character that would need escaping in a URL path, because it could then not be published and compared as served.

#### Scenario: A space in the prefix
- **WHEN** the consumer sets the provider's prefix to `/o p`
- **THEN** construction fails with a configuration error naming the option

### Requirement: The provider and the chain must agree
Building a chain with the provider SHALL fail with a configuration error naming the provider when:
- the JWKS endpoint publishes a different signing-key manager from the one the provider signs with;
- the provider accepts assertions naming a token endpoint other than its public URL;
- a client the provider can list requires a binding the chain does not verify;
- the provider and the chain disagree on whether DPoP is on.

#### Scenario: A consumer's own registry
- **WHEN** a client in a consumer's own registry requires a binding the chain does not verify
- **THEN** the chain builds, as such a registry cannot be listed, and the client is refused at the token endpoint

#### Scenario: Keys that differ
- **WHEN** the provider signs with one `*signingkey.Keys`, and the JWKS endpoint publishes another
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: A wrapped key source
- **WHEN** the consumer wraps the signing-key manager the JWKS endpoint publishes, and gives the wrapper to the provider
- **THEN** the chain builds

### Requirement: The provider requires the protections its pages rest on
The provider also requires two protections its pages rest on. CSRF protection SHALL be enabled while browser sessions are on, because the consent stage and the logout confirmation then rest on a cookie. Security headers SHALL be enabled, unless the consumer states that its login and consent pages carry `frame-ancestors` themselves. Otherwise construction SHALL fail with a configuration error naming the provider.

#### Scenario: Browser sessions without CSRF protection
- **WHEN** the provider is enabled with its default browser sessions on a chain without CSRF protection
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Security headers that allow framing
- **WHEN** the provider is enabled with security headers whose document policy has no `frame-ancestors`, is report-only, or allows `*`, a scheme, a wildcard host or a plain `http` origin
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: A named origin may frame the pages
- **WHEN** the document policy's `frame-ancestors` holds only `'self'` and `https://ext.example.org:8000`
- **THEN** the chain builds

#### Scenario: Security headers missing
- **WHEN** the provider is enabled on a chain without security headers, and the consumer has not stated that its pages carry `frame-ancestors`
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Consumer states its pages protect themselves
- **WHEN** the consumer states that its pages carry `frame-ancestors`, on a chain without security headers
- **THEN** the chain is built

### Requirement: Chain logout ends the sign-in's provider grants first
When the provider is in use, logout SHALL end the sign-in through the provider before it deletes the sessions. Grants without `offline_access` created from that sign-in SHALL be revoked, and the relying parties holding them SHALL be told. A failure to revoke the grants SHALL fail the logout as a dependency failure, and SHALL leave the session in place, so the logout can be retried. A failure to notify a relying party SHALL NOT fail the logout.

#### Scenario: Logout revokes an online grant
- **WHEN** a user logs out of the sign-in `billing-web`'s grant without `offline_access` came from
- **THEN** the logout answers 200, and that grant's refresh token is refused with `invalid_grant`

#### Scenario: Grant store outage at logout
- **WHEN** the grant store fails while a user logs out
- **THEN** the logout answers 500, the session still loads, and a retried logout succeeds once the store recovers

### Requirement: Every explicit end of a sign-in reaches the provider
When the provider is in use, each of these SHALL end the affected sign-ins through the provider, as a logout does:
- revocation of a session family because a superseded identifier was presented after its window;
- ending one sign-in by its handle, and ending a user's other sessions;
- ending other sessions when a passkey is removed;
- deleting a user's sessions through the session manager.

A sign-in that merely expires SHALL NOT be reported.

#### Scenario: Stolen session reused
- **WHEN** a session's superseded identifier is presented after its window, and a grant without `offline_access` came from that sign-in
- **THEN** the family is revoked, and the grant's refresh token is refused with `invalid_grant`

#### Scenario: Other sessions ended
- **WHEN** a user ends their other sessions, and `billing-web` holds a grant without `offline_access` from one of them
- **THEN** that grant's refresh token is refused, and `billing-web` receives a logout token

### Requirement: A failed grant revocation never undoes a sign-in's end
When ending a sign-in through the provider fails on one of the paths that report it, other than the chain's logout, the failure SHALL be logged and reported as a security event, and SHALL NOT undo or delay the end of the sessions.

#### Scenario: Grant store outage during family revocation
- **WHEN** the grant store fails while a family is revoked for reuse
- **THEN** the family is still revoked, and the failure is logged and reported as an event

#### Scenario: Sign-in expires
- **WHEN** a sign-in reaches its idle deadline
- **THEN** no logout token is sent, and its grants end by their own deadlines (`oidc-provider-tokens`)

### Requirement: A password change keeps provider grants unless the consumer chooses otherwise
By default a password change through the chain SHALL NOT revoke the user's provider grants, except that when the change ends the user's other sessions, the grants those sign-ins hold without `offline_access` SHALL end with them, as when the user ends their other sessions. A consumer MAY configure the password change to revoke every grant of the user. A failure to revoke them SHALL then fail the change as a dependency failure, before the new password is written.

#### Scenario: Default
- **WHEN** a user resolves a required password change, under the default
- **THEN** the user's grants holding `offline_access`, and the grants of the caller's own sign-in, keep working

#### Scenario: Grants of ended sign-ins
- **WHEN** a user holds a grant without `offline_access` from another sign-in, and changes their password under the default
- **THEN** that grant is refused afterwards

#### Scenario: Consumer revokes on password change
- **WHEN** the consumer configures the change to revoke grants, and a user resolves a required password change
- **THEN** every grant of that user is refused afterwards

### Requirement: Ending one's other sessions can also revoke application access
When the provider is in use, the user's request to end their other sessions SHALL accept a choice to also revoke application access, off by default. When chosen, every provider grant of the user SHALL be revoked, `offline_access` included. The presenting sign-in SHALL be kept, as without the choice.

#### Scenario: Revoke application access chosen
- **WHEN** a user ends their other sessions and chooses to revoke application access
- **THEN** their other sessions end, and every refresh token issued for them is refused

#### Scenario: Not chosen
- **WHEN** a user ends their other sessions without the choice
- **THEN** their grants holding `offline_access` keep working, and grants without it from the ended sign-ins are revoked

### Requirement: Built-in endpoints answer under an optional base path
The chain SHALL answer every built-in endpoint at the base path followed by that endpoint's own path, the key set and the provider's endpoints included. By default there SHALL be no base path, and every endpoint SHALL answer at exactly the path it answers without one. A path the consumer sets for a single endpoint SHALL be relative to the base path. The base path SHALL take effect wherever its option stands among the chain's options.

#### Scenario: No base path
- **WHEN** a chain enables form login and the key set without a base path
- **THEN** password sign-in answers at `/sign-in/password` and the key set at `/.well-known/jwks.json`

#### Scenario: Base path moves the defaults
- **WHEN** a chain enables form login, MFA, the key set, the session signal stream and the provider with issuer `https://id.example.com/auth` with the base path `/auth`
- **THEN** password sign-in answers at `/auth/sign-in/password`, second-factor verification at `/auth/mfa/verify/{method}`, the key set at `/auth/.well-known/jwks.json`, the signal stream at `/auth/session/signals` and the token endpoint at `/auth/oauth2/token`
- **AND** a request to `/sign-in/password` or `/.well-known/jwks.json` passes through to the handler

#### Scenario: Consumer path within the base
- **WHEN** a chain has the base path `/auth` and the consumer sets the password sign-in path to `/signin`
- **THEN** password sign-in answers at `/auth/signin` and not at `/signin`

#### Scenario: Provider endpoint path within the base
- **WHEN** a chain has the base path `/auth`, enables the provider with issuer `https://id.example.com/auth`, and the consumer sets the provider's token endpoint path to `/tokens`
- **THEN** the token endpoint answers at `/auth/tokens`

#### Scenario: Option order does not matter
- **WHEN** the base path option is given after the options that enable form login, re-authentication and the provider with issuer `https://id.example.com/auth`
- **THEN** each answers under the base path, exactly as when it is given first

#### Scenario: Given twice
- **WHEN** the base path option is given twice, first `/a` and then `/b`
- **THEN** every built-in endpoint answers under `/b`

#### Scenario: Every adapter answers the same paths
- **WHEN** one configuration with the base path `/auth` is served through net/http, gin and fiber
- **THEN** each answers password sign-in at `/auth/sign-in/password` and passes `/sign-in/password` through

### Requirement: Built-in endpoints have documented default paths
Without a base path, each built-in endpoint SHALL answer at a documented default path, grouped by what it does: signing in under `/sign-in`, signing out at `/sign-out`, federated sign-in under `/sso`, the provider under `/oauth2`, the caller's session under `/session` and their sessions under `/sessions`. The scenarios list the defaults; passkey paths are those `passkey-authentication` documents.

#### Scenario: Signing in and out
- **WHEN** form login, magic-link sign-in and logout are enabled with default paths
- **THEN** password sign-in answers at `/sign-in/password`, a link is requested at `/sign-in/magic-link` and redeemed at `/sign-in/magic-link/redeem`, and logout answers at `/sign-out`
- **AND** the emailed link points at the confirm page `/sign-in/magic-link/confirm` by default

#### Scenario: Federated sign-in
- **WHEN** OIDC login with redemption and back-channel logout is enabled with default paths and provider `corp`
- **THEN** sign-in with `corp` starts at `/sso/login/corp`, its callback answers at `/sso/callback/corp`, redemption at `/sso/handoff` and back-channel logout at `/sso/backchannel-logout/corp`

#### Scenario: Second factor and re-authentication
- **WHEN** MFA with the method listing and re-authentication are enabled with default paths
- **THEN** a challenge for method `email-code` begins at `/mfa/challenge/email-code` and is verified at `/mfa/verify/email-code`, the methods are listed at `/mfa/methods`, and re-authentication begins at `/reauth/challenge/email-code`, verifies at `/reauth/verify/email-code`, lists at `/reauth/methods` and re-proves a password at `/reauth/password`

#### Scenario: Session endpoints
- **WHEN** session renewal, the signal stream and session management are enabled with default paths
- **THEN** renewal answers at `/session/renewal`, the stream at `/session/signals`, and the user's sessions at `/sessions` and `/sessions/{handle}`

### Requirement: Every endpoint path has one shape
Building a chain SHALL fail with a configuration error naming the option when the base path or any built-in endpoint path is empty, does not start with `/`, is the root `/`, is not in clean form once one trailing slash is set aside, or contains a character other than letters, digits, `-`, `.`, `_`, `~` and `/`.

#### Scenario: Relative endpoint path
- **WHEN** the consumer sets the password sign-in path to `signin`
- **THEN** construction fails with a configuration error naming the option that set it

#### Scenario: Root endpoint path
- **WHEN** the consumer sets the key set path to `/`
- **THEN** construction fails with a configuration error

#### Scenario: Dot segments
- **WHEN** the consumer sets a provider endpoint path to `/oauth2/../token`
- **THEN** construction fails with a configuration error

#### Scenario: A character that needs escaping
- **WHEN** the consumer sets the signal stream path to `/session/sig nals`
- **THEN** construction fails with a configuration error

#### Scenario: Trailing slash of a prefix
- **WHEN** the consumer sets the OIDC callback prefix to `/federation/callback/`
- **THEN** the chain is built and the callback for provider `corp` answers at `/federation/callback/corp`

### Requirement: An unusable base path fails at construction
A base path SHALL follow the endpoint path shape, and a single trailing slash SHALL be dropped, so `/auth/` and `/auth` are the same base path. Building a chain SHALL fail with a configuration error naming the base path option when it follows no shape rule, or when the chain answers no built-in endpoint, since the base path would then move nothing.

#### Scenario: Root base path
- **WHEN** the base path is `/`
- **THEN** construction fails with a configuration error naming the base path option

#### Scenario: Relative base path
- **WHEN** the base path is `auth`
- **THEN** construction fails with a configuration error

#### Scenario: Unclean base path
- **WHEN** the base path is `/auth/../admin`
- **THEN** construction fails with a configuration error

#### Scenario: Base path that needs escaping
- **WHEN** the base path is `/auth%20x`
- **THEN** construction fails with a configuration error

#### Scenario: Trailing slash
- **WHEN** the base path is `/auth/`
- **THEN** password sign-in answers at `/auth/sign-in/password`

#### Scenario: Nothing to move
- **WHEN** the base path `/auth` is set on a chain that enables only bearer authentication and authorization
- **THEN** construction fails with a configuration error naming the base path option

### Requirement: A path that repeats the base path fails at construction
Building a chain SHALL fail with a configuration error naming the option and the path that would result when a base path is set and a built-in endpoint path the consumer sets is the base path or lies under it, judged on whole segments, because every such path would answer with the base path repeated.

#### Scenario: Path left absolute
- **WHEN** the base path is `/auth` and the consumer sets the password sign-in path to `/auth/sign-in/password`
- **THEN** construction fails with a configuration error naming the option and `/auth/auth/sign-in/password`

#### Scenario: Shared prefix is not a repeat
- **WHEN** the base path is `/api` and the consumer sets the key set path to `/api-keys`
- **THEN** the key set answers at `/api/api-keys`

### Requirement: The base path covers only the endpoints the chain answers
The base path SHALL NOT change the consumer's authorization rules, routes the consumer gives the chain, the paths any consumer interceptor matches, or pages the consumer serves: the page an emailed sign-in link opens, the recovery cancel page, the provider's login, consent and logout pages, and redirect destinations. The base path SHALL be compared with the request path the chain receives.

#### Scenario: Authorization rules keep the consumer's paths
- **WHEN** a chain has the base path `/auth` and an authorization rule allowing `GET /projects/{id}`
- **THEN** a request to `GET /projects/42` is judged by that rule, and the rule never matches `/auth/projects/42`

#### Scenario: Emailed sign-in link unchanged
- **WHEN** a chain with the base path `/auth` enables magic-link sign-in whose link points at the consumer's confirm page `/sign-in/magic-link/confirm`
- **THEN** the emailed link still points at `/sign-in/magic-link/confirm`
- **AND** the endpoint that redeems the link answers at `/auth/sign-in/magic-link/redeem`

#### Scenario: Provider pages unchanged
- **WHEN** a chain with the base path `/auth` enables the provider with issuer `https://id.example.com/auth` and the login page `https://id.example.com/signin`
- **THEN** an authorization request that needs a sign-in is sent to `https://id.example.com/signin`

#### Scenario: Prefix stripped before the chain
- **WHEN** a proxy strips `/auth` before requests reach a chain that has no base path
- **THEN** a request the proxy received at `/auth/sign-in/password` reaches the chain as `/sign-in/password` and is answered by password sign-in

### Requirement: Values derived from an endpoint path follow it
Everything the chain derives from a built-in endpoint's path SHALL use the path after the base path is applied: the exemptions one endpoint's gate grants another endpoint, the scope of every cookie an endpoint sets, cross-site and cross-origin exemptions, the URLs the provider publishes or redirects to, and which requests record session activity.

#### Scenario: A pending session can still sign out
- **WHEN** a chain with the base path `/auth` enables MFA and logout, and a session owing a second factor posts to `/auth/sign-out`
- **THEN** logout answers it and the session ends

#### Scenario: Flow cookie scoped to the moved callback
- **WHEN** a chain with the base path `/auth` starts an OIDC sign-in
- **THEN** the flow cookie's path is `/auth/sso/callback/`

#### Scenario: Binding cookie scoped to the moved redemption
- **WHEN** a chain with the base path `/auth` answers a magic-link request
- **THEN** the binding cookie's path is `/auth/sign-in/magic-link/redeem`

#### Scenario: Back-channel exemption follows the move
- **WHEN** a chain with the base path `/auth` and cross-site protection receives a cross-site back-channel logout POST at `/auth/sso/backchannel-logout/corp`
- **THEN** it reaches back-channel logout rather than being refused as cross-site

#### Scenario: The moved stream records no activity
- **WHEN** a chain with the base path `/auth` serves a session's GET to `/auth/session/signals`
- **THEN** the session's last activity is unchanged

### Requirement: A consumer route naming a moved endpoint fails at construction
When a base path is set, building a chain SHALL fail with a configuration error naming the route and the endpoint when a route the consumer gives the chain as a path, such as a recovery cool-down route or a cross-site exemption, would match, as that route's own matcher compares paths, a request to a built-in endpoint's path as written before the base path is applied. The consumer SHALL be able to waive this check.

#### Scenario: Cool-down route left behind
- **WHEN** the base path is `/auth`, re-authentication is enabled, and a recovery cool-down route names `POST /reauth/password`
- **THEN** construction fails with a configuration error naming the route and `/auth/reauth/password`

#### Scenario: Route differing only in case
- **WHEN** the base path is `/auth`, re-authentication is enabled, and a recovery cool-down route names `POST /Reauth/Password/`
- **THEN** construction fails with a configuration error naming the route and `/auth/reauth/password`

#### Scenario: Route written with the base
- **WHEN** the same cool-down route names `POST /auth/reauth/password`
- **THEN** the chain is built and the cool-down applies to re-authentication's password path

#### Scenario: Consumer waives the check
- **WHEN** the consumer waives the check and a cross-site exemption names `/sign-in/password`, a route the consumer serves itself
- **THEN** the chain is built

#### Scenario: Waiver without a base path
- **WHEN** the consumer waives the check and sets no base path
- **THEN** construction fails with a configuration error naming the waiver, because without a base path there is no check to waive

### Requirement: The chain lists the endpoints it answers
A built chain SHALL list every operation of every built-in endpoint it answers. Each entry SHALL give its methods, its path with any segment it reads written as `{name}`, how it matches, what it does with other methods, a stable operation identifier, the option that placed it, and what the request must carry. Endpoints not enabled and consumer interceptors SHALL NOT be listed.

#### Scenario: Enabled endpoints listed
- **WHEN** a chain with the base path `/auth` enables form login and MFA with TOTP
- **THEN** the list contains password sign-in at `POST /auth/sign-in/password` with the operation identifier `scrty.sign-in.password`, and second-factor verification at `POST /auth/mfa/verify/{method}`
- **AND** it contains no sign-out, passkey or recovery entry

#### Scenario: Discovery documents listed where they are served
- **WHEN** a chain with the base path `/auth` enables the provider with issuer `https://id.example.com/auth`
- **THEN** the list contains the OpenID configuration at `GET /auth/.well-known/openid-configuration` and the authorization server metadata at `GET /.well-known/oauth-authorization-server/auth`

#### Scenario: One entry per operation
- **WHEN** account recovery is enabled with issued codes
- **THEN** the list holds two entries on the codes path, `GET` with `scrty.recovery.codes.count` and `POST` with `scrty.recovery.codes.regenerate`

#### Scenario: Consumer interceptor not listed
- **WHEN** a consumer registers their own interceptor that answers `/status`
- **THEN** the list contains no entry for `/status`

#### Scenario: The list cannot change the chain
- **WHEN** a caller modifies the list it was given, including an entry's methods
- **THEN** a later request is answered as before, and a fresh list is unchanged

#### Scenario: Operation identifiers are stable
- **WHEN** the same configuration is built with and without a base path
- **THEN** each endpoint carries the same operation identifier in both lists

#### Scenario: An operation is listed once
- **WHEN** a chain enables the key set twice, at `/.well-known/jwks.json` and at `/keys`
- **THEN** construction fails with a configuration error naming `scrty.key-set` and both settings

#### Scenario: Every entry is answered
- **WHEN** a chain enables every built-in endpoint and a request is sent to each listed method and path
- **THEN** each request is answered by the endpoint the entry names and never reaches the handler

### Requirement: Colliding endpoint paths fail at construction
Building a chain SHALL fail with a configuration error when two built-in operations would answer one resolved request path. Operations of one feature that declare a shared path are exempt if their methods differ or one matches the path and the other the path plus one segment. An exact path equal to another operation's prefix, with or without a trailing slash, SHALL collide unless the two declare that they share the path. The error SHALL name both settings, both paths and what would break.

#### Scenario: Two features on one path
- **WHEN** password sign-in and magic-link requests are both set to answer `/signin`
- **THEN** construction fails with a configuration error naming both options and `/signin`

#### Scenario: Path under another endpoint's prefix
- **WHEN** the re-authentication prefix is set so that its paths lie under the MFA verify prefix
- **THEN** construction fails with a configuration error naming both options

#### Scenario: Within one feature
- **WHEN** the MFA challenge and verify prefixes are both set to `/mfa/step`
- **THEN** construction fails with a configuration error naming both settings

#### Scenario: A built-in endpoint and a provider endpoint
- **WHEN** the password sign-in path is set to `/oauth2/token` on a chain that enables the provider
- **THEN** construction fails with a configuration error naming form login and the provider

#### Scenario: Declared sharing
- **WHEN** account recovery is enabled with issued codes, whose count and regeneration answer GET and POST on one path
- **THEN** the chain is built

#### Scenario: Default session management builds
- **WHEN** session management is enabled with defaults, answering DELETE on `/sessions` and on `/sessions/{handle}`
- **THEN** the chain is built

#### Scenario: Default consents build
- **WHEN** the provider is enabled with defaults, answering GET on `/oauth2/consents` and DELETE on `/oauth2/consents/{client}`
- **THEN** the chain is built

#### Scenario: Undeclared sharing
- **WHEN** the provider's end-session confirmation and consents paths are both set to `/oauth2/me`
- **THEN** construction fails with a configuration error, although the two answer different methods

#### Scenario: The error says what would break
- **WHEN** the logout path is set under the MFA verify prefix
- **THEN** construction fails with a configuration error saying that a session owing a second factor could not sign out

#### Scenario: Collisions judged after the base path
- **WHEN** the base path is `/auth`, the provider is enabled with issuer `https://id.example.com/auth`, and the consumer sets the key set path to `/.well-known/openid-configuration`
- **THEN** construction fails, because the key set would answer `/auth/.well-known/openid-configuration`, where the issuer places the OpenID configuration

### Requirement: Under a base path the provider's issuer must cover it
When a base path is set and the provider is enabled, building a chain SHALL fail with a configuration error naming the issuer and the base path unless the OpenID configuration would be served at or under the base path and every URL the provider publishes names a path it serves: the issuer's path is the base path or lies under it, and every provider path and the key set lie under the issuer's path. The consumer SHALL be able to waive this check.

#### Scenario: Issuer without the base path
- **WHEN** the base path is `/auth` and the provider's issuer is `https://id.example.com`
- **THEN** construction fails with a configuration error naming the issuer and `/auth`

#### Scenario: Issuer at the base path
- **WHEN** the base path is `/auth` and the issuer is `https://id.example.com/auth`
- **THEN** the chain is built and the OpenID configuration answers at `/auth/.well-known/openid-configuration`

#### Scenario: Issuer with a trailing slash
- **WHEN** the base path is `/auth` and the issuer is `https://id.example.com/auth/`
- **THEN** the chain is built

#### Scenario: Issuer deeper than the endpoints
- **WHEN** the base path is `/auth`, the issuer is `https://id.example.com/auth/op` and the provider keeps its default paths
- **THEN** construction fails, because the token endpoint at `/auth/oauth2/token` is not under the issuer's path

#### Scenario: An endpoint override outside the issuer's path
- **WHEN** the base path is `/auth`, the issuer is `https://id.example.com/auth/op`, the provider prefix is `/op/oauth2` and the key set path is `/op/keys`, and the authorization endpoint path is set to `/login`
- **THEN** construction fails, because `/auth/login` is not under the issuer's path

#### Scenario: Consumer waives the check
- **WHEN** the consumer waives the check, the base path is `/auth` and the issuer is `https://id.example.com`
- **THEN** the chain is built, the OpenID configuration answers at `/.well-known/openid-configuration`, and the metadata's `token_endpoint` is `https://id.example.com/auth/oauth2/token`

#### Scenario: Waiver without a base path
- **WHEN** the consumer waives the check, enables the provider and sets no base path
- **THEN** construction fails with a configuration error naming the waiver, because without a base path there is no check to waive

### Requirement: The provider's issuer path uses only endpoint-path characters
When the provider is enabled, building a chain SHALL fail with a configuration error naming the issuer unless every character of the issuer's path is one an endpoint path may use: letters, digits, `.`, `_`, `~`, `-` and `/`. A percent-escape SHALL be refused, whether or not it encodes one of those characters, and whether or not a base path is set, so the path the issuer checks read and the path discovery is served on are always the same string.

#### Scenario: Percent-encoded issuer path
- **WHEN** the base path is `/auth` and the provider's issuer is `https://id.example.com/au%74h`
- **THEN** construction fails with a configuration error naming the issuer

#### Scenario: Percent-encoded issuer path without a base path
- **WHEN** no base path is set and the provider's issuer is `https://id.example.com/t%65nant`
- **THEN** construction fails with a configuration error naming the issuer

#### Scenario: Plain issuer path
- **WHEN** no base path is set, the provider's issuer is `https://id.example.com/tenant-1` and its prefix is `/tenant-1/oauth2`
- **THEN** the chain is built and the OpenID configuration answers at `/tenant-1/.well-known/openid-configuration`

### Requirement: A request path with a dot segment is refused before the chain runs
After client resolution and before any interceptor, the chain SHALL refuse with the malformed-request error (400) a request whose path, read as sent and again decoded once, holds a `.` or `..` segment, and one whose path does not decode. The refusal SHALL carry the security headers when that layer is enabled. There SHALL be no option to turn this off.

#### Scenario: Parent segment
- **WHEN** a request for `/public/../admin/users` reaches a chain whose rules permit `/public` and deny `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Encoded parent segment
- **WHEN** a request is sent for `/public/%2e%2e/admin/users` or `/public/%2E%2E/admin/users`
- **THEN** it is refused with 400

#### Scenario: Segments joined by an encoded slash
- **WHEN** a request is sent for `/public%2F..%2Fadmin/users`
- **THEN** it is refused with 400, because its decoded path holds a `..` segment

#### Scenario: Current-directory segment
- **WHEN** a request is sent for `/account/./delete` or `/account/%2e/delete`
- **THEN** it is refused with 400, so a route marked for the recovery cool-down cannot be reached by such a path

#### Scenario: Undecodable path
- **WHEN** a request path holds a percent sign not followed by two hexadecimal digits, through an adapter that passes such a path on
- **THEN** it is refused with 400

#### Scenario: Dots inside a segment
- **WHEN** a request is sent for `/files/report..v2.txt` or `/.well-known/jwks.json`
- **THEN** it is not refused by this check

#### Scenario: Refusal carries the security headers
- **WHEN** security headers are enabled and a request for `/a/../b` is refused
- **THEN** the 400 response carries the layer's headers, as a refusal by client resolution does

#### Scenario: Refusal behind a trusted proxy
- **WHEN** security headers are enabled, a trusted proxy forwards a request as HTTPS, and the request for `/a/../b` is refused
- **THEN** the 400 response carries the headers sent only on secure responses

### Requirement: A session cannot be published once the gates have begun
Once a request has entered the first enabled gate, the chain SHALL refuse to publish a session through the consumer's publishing operation: the operation returns an error that matches the configuration error and publishes neither the caller nor the session. The gates are the recovery, enrolment, second-factor and password-change gates. The refusal SHALL hold while the gates run, and SHALL apply to a chain run inside them unless that chain enables every gate the enclosing chain enables.

#### Scenario: Authenticator after logout's slot
- **WHEN** the second-factor gate is enabled and a consumer interceptor registered after the logout slot publishes a session owing a second factor
- **THEN** publishing fails, the request is refused with a 500 and the handler does not run

#### Scenario: Authenticator between two gates
- **WHEN** a consumer interceptor registered immediately after the second-factor slot publishes a session owing a second factor, with the password-change gate also enabled
- **THEN** publishing fails and the handler does not run

#### Scenario: Slot-mate of the enrolment gate
- **WHEN** a consumer interceptor is registered at the enrolment gate's slot after the option enabling enrolment, and publishes an enrolment-only session
- **THEN** publishing fails and the handler does not run

#### Scenario: Authenticator at the bearer slot
- **WHEN** a consumer interceptor at the bearer token slot publishes a session owing a second factor
- **THEN** publishing succeeds and the second-factor gate refuses the request, as before

#### Scenario: No gate enabled
- **WHEN** no gate is enabled and a consumer interceptor after the logout slot publishes a live session
- **THEN** publishing succeeds and the handler reads the session

#### Scenario: Retried pass
- **WHEN** a gate is enabled and a consumer interceptor before the bearer token slot calls the rest of the chain twice, with an authenticator at the bearer token slot
- **THEN** the authenticator publishes on both passes

#### Scenario: Second chain inside the gates
- **WHEN** a chain with the second-factor gate mounts a different chain with no gates, through any adapter, and that chain's authenticator, the consumer's or a built-in one, publishes a session owing a second factor
- **THEN** publishing fails, the request is refused with a 500 and the handler does not run

#### Scenario: Chain with fewer gates inside the gates
- **WHEN** a chain with the second-factor and password-change gates mounts a different chain with only the password-change gate, and that chain publishes a session owing a second factor
- **THEN** publishing fails, the request is refused with a 500 and the handler does not run

#### Scenario: Forward from the handler through the same chain
- **WHEN** a handler behind a chain with the second-factor gate forwards the request in-process to another path through the same chain, and that chain's authenticator publishes a session
- **THEN** publishing succeeds, and the chain's own gates judge the forwarded request

#### Scenario: Forward through a different chain with the same gates
- **WHEN** a handler behind a chain with the second-factor gate forwards the request in-process through a different chain that also enables the second-factor gate, and that chain publishes a session owing a second factor
- **THEN** publishing succeeds and that chain's second-factor gate refuses the request

#### Scenario: Covering chain on the same exchange
- **WHEN** a chain with the password-change gate assembles, on its own exchange, a different chain that also enables the password-change gate, and that chain's consumer authenticator publishes a session
- **THEN** publishing succeeds, and that chain's own gate judges the session

#### Scenario: Late authenticator of the inner chain on the same exchange
- **WHEN** two chains share one exchange and a consumer interceptor of the inner chain registered after the inner chain's own gates publishes a session
- **THEN** publishing fails and the handler does not run

#### Scenario: Gateless chain on its own
- **WHEN** a chain with no gates, not run inside another chain's gates, publishes a session at any slot
- **THEN** publishing succeeds

### Requirement: The authorization stage refuses a session owing a built-in challenge
The authorization stage SHALL refuse a request whose published session still owes a built-in challenge (recovery, enrolment, second factor or password change) whose gate the chain enables, with the error that gate would return, before the consumer's rules and the handler, whether or not rules are configured.

#### Scenario: Owing session reaches the stage
- **WHEN** a session owing a password change is published on a request that reaches the authorization stage
- **THEN** the request is refused with the password-change challenge error and the handler does not run

#### Scenario: Several challenges owed
- **WHEN** a session owing both a second factor and a password change reaches the stage on a chain enabling both gates
- **THEN** the request is refused with the second-factor challenge error, the gate that runs first

#### Scenario: Gate not enabled
- **WHEN** a session owing a second factor is published on a chain that does not enable the second-factor gate
- **THEN** the authorization stage does not refuse it for that challenge

#### Scenario: Full session
- **WHEN** a full session is published and the rules permit the request
- **THEN** the authorization stage lets it through

### Requirement: A chain's built-ins judge a session an enclosing chain published
Every built-in that judges the request's session (the recovery, enrolment, second-factor and password-change gates, the recovery cool-down and the authorization stage) SHALL judge the session the chain resolved for the request or, when it resolved none, the session already on the request context, published by an enclosing chain. A chain mounted inside another chain SHALL therefore never serve its handler a session owing a challenge whose gate it enables.

#### Scenario: Gated chain inside a gateless chain
- **WHEN** a chain with no gates and an authenticator publishes a session owing a second factor, and mounts a chain with the second-factor gate that resolves no session of its own
- **THEN** the inner chain's second-factor gate refuses the request with its challenge, and the handler does not run

#### Scenario: Full session from the enclosing chain
- **WHEN** a gateless chain publishes a full session and mounts a chain with the second-factor gate whose rules require an authenticated caller
- **THEN** the inner chain lets the request through and its handler reads that session

#### Scenario: The chain's own session wins
- **WHEN** a chain mounted inside another resolves a session of its own from the request's credential
- **THEN** its built-ins judge that session, not the one on the context

### Requirement: A chain entered again on a request it already ran on lets it through
When a chain is entered on a request whose context shows that the same chain already ran on it, the chain SHALL pass the request straight to what follows it, without running any interceptor, resolving the client or recording anything. A different chain entered on that request SHALL run in full.

#### Scenario: Mounted at the application and at a group
- **WHEN** one chain is mounted both at the application and at a route group, and a request with valid Basic credentials reaches a route in that group
- **THEN** the credentials are verified once and the attempt counters are touched once

#### Scenario: Two different chains
- **WHEN** two different chains are mounted one inside the other
- **THEN** both run on the request

### Requirement: Single-value chain options given twice fail at construction
Building a chain SHALL fail with a configuration error naming the option when the logger, the time source, the policy engine, the rate-limiter factory or the error handler is given more than once, whatever the values. The authorizer of the authorization option SHALL keep its documented rule, that the last call's authorizer is used, and each call's authorizer SHALL be checked, so an absent authorizer in any call fails construction.

#### Scenario: Two policy engines
- **WHEN** a chain is given two policy engines
- **THEN** construction fails naming the policy engine option, and no policy of either engine escapes the check that every challenge has an enforcer

#### Scenario: The same logger twice
- **WHEN** a chain is given the same logger twice
- **THEN** construction fails naming the logger option

#### Scenario: Earlier absent authorizer
- **WHEN** the authorization option is given first with an absent authorizer and then with a valid one
- **THEN** construction fails naming the authorization option and the authorizer

#### Scenario: Consumer replaces the authorizer
- **WHEN** the authorization option is given twice with two valid authorizers and a rule in each call
- **THEN** construction succeeds, both rules apply in call order, and the second authorizer judges them

### Requirement: A chain run leaves the caller's exchange as it found it
When the step a chain assembles returns, normally or by a panic, the exchange SHALL carry the context, the session, the authentication result and the chain configuration it carried when the step was entered. The request itself and the record that a refusal was already reported SHALL NOT be put back. Code that needs a run's state SHALL read it while the run is live, inside the terminal.

#### Scenario: Context after a run
- **WHEN** an exchange is run through a chain whose authenticator publishes a session
- **THEN** after the step returns, the exchange's context is the one it had before the run, and the handler read the published session during the run

#### Scenario: One exchange run many times
- **WHEN** one exchange is run through a chain many times
- **THEN** its context does not grow, and each run costs the same

#### Scenario: Nested chain on a shared exchange
- **WHEN** a chain assembles a different chain on its own exchange, the inner chain publishes a session, and the outer chain's interceptor reads the exchange after the inner step returns
- **THEN** it reads the outer run's session, authentication and configuration, not the inner run's

#### Scenario: Panic inside a run
- **WHEN** an interceptor panics and the panic is recovered by the caller of the step
- **THEN** the exchange carries what it carried before the run

#### Scenario: Refusal reported once
- **WHEN** an inner chain on a shared exchange refuses a request and reports the refusal
- **THEN** the outer chain does not report it again

### Requirement: Failed client authentications at the device authorization endpoint are throttled per source
The device authorization endpoint SHALL charge failed client authentications to the source, under the token endpoint's default of 10 failures per source in 15 minutes, in its own limiter namespace. A throttled source SHALL be refused as `invalid_client` without the client being authenticated. A consumer MAY replace the limiter.

#### Scenario: The eleventh failure
- **WHEN** one source fails client authentication at the device authorization endpoint 10 times within 15 minutes, then sends a valid request
- **THEN** the request is refused as `invalid_client`

#### Scenario: Throttles are separate per endpoint
- **WHEN** a source has exhausted the device authorization endpoint's budget
- **THEN** its requests to the token endpoint are judged by the token endpoint's own budget

### Requirement: The code-entry endpoint passes the source to the provider's throttle
The code-entry endpoint SHALL hand the provider the request's source as the chain resolves it, trusted proxies included, so that the provider's throttle on failed user-code entries counts per real source.

#### Scenario: Behind a trusted proxy
- **WHEN** code entries arrive through a trusted proxy carrying different client addresses
- **THEN** each address is throttled on its own

#### Scenario: The chain's IPv6 source prefix applies to code entry
- **WHEN** the chain is configured to key IPv6 sources by a /48 prefix, and failed entries arrive from two addresses in one /48
- **THEN** the provider's entry throttle counts them as one source

### Requirement: The chain shares its limiter factory with the provider's entry throttle
When the consumer configured a rate-limiter factory on the chain and gave the provider no entry limiter of its own, the chain SHALL hand the provider that factory under the namespace `oidc-device-entry`, together with the way the chain keys sources. The provider SHALL accept a later hand-over of the same factory, namespace and source keying, and SHALL refuse a different one as a configuration error, so the counts are never split.

#### Scenario: Two chains over one provider share a durable factory
- **WHEN** two chains over one provider are built with the same durable rate-limiter factory
- **THEN** both are built, and entries through either are counted together

#### Scenario: Two chains with different factories
- **WHEN** a second chain over the same provider is built with a different rate-limiter factory
- **THEN** building it fails with a configuration error

#### Scenario: The consumer's own entry limiter
- **WHEN** the consumer gave the provider its own entry limiter
- **THEN** the chain's factory is never asked for one

### Requirement: The net/http guard accepts any requirement
The chain's guards SHALL offer a guard that takes any requirement, including any-of and all-of compositions across resources, refusing with the requirement's own error: authentication-required, access-denied or a dependency failure. An absent requirement SHALL fail when the guard is built.

#### Scenario: All-of across resources
- **WHEN** a route is guarded by "all of: `read` on `crm/lead`, `read` on `crm/deal`" and a principal granted only `read` on `crm/lead` calls it
- **THEN** the request is refused with the access-denied error and the handler does not run

#### Scenario: Outage is not a denial
- **WHEN** the role loader fails with a connection error while such a guard is evaluated
- **THEN** the request fails as a dependency failure, not as access denied

### Requirement: Every request carries its own privilege memo by default
The chain SHALL attach a new privilege memo to every request it authenticates, before any guard or handler runs, and SHALL NOT carry it to another request. A consumer SHALL be able to turn this off, so every check loads.

#### Scenario: Default
- **WHEN** a request passes a route privilege guard and its handler makes nine more checks on one resource
- **THEN** the role loader is called once for the request

#### Scenario: Consumer turns the memo off
- **WHEN** the chain is built with the memo turned off and the same request is made
- **THEN** the role loader is called ten times

### Requirement: The principal holds only the role grants valid at the request's time
When the chain builds a principal from a reloaded user, it SHALL keep only the role grants valid at the chain clock's current time, as the identity model's point-in-time mapping states. A user whose every grant is outside its dates SHALL be authenticated with no active role.

#### Scenario: Expired grant
- **WHEN** `ada`'s only grant `sales` ended an hour ago and she makes a request with a live session
- **THEN** the request is authenticated, and a guard requiring a privilege of `sales` refuses it with the no-active-role reason

### Requirement: Switching the active role is opt-in
The chain SHALL offer switching the active role only when the consumer turns it on. Switching SHALL take the authenticated request's context and a role name, and SHALL succeed only when the reloaded user holds a grant of that name valid at the chain clock's time. It SHALL then record the choice on the request's session and emit an event. With switching off, a call SHALL fail with a not-enabled error.

#### Scenario: Switch
- **WHEN** switching is on and `ada`, holding `sales` (primary) and `audit`, switches to `audit`
- **THEN** the call succeeds and her next request's principal has `audit` as its active role

#### Scenario: Role not held
- **WHEN** `ada` switches to `admin`, which she does not hold
- **THEN** the call fails with the no-role error and her session is unchanged

#### Scenario: Off by default
- **WHEN** switching was not turned on and any switch is attempted
- **THEN** the call fails with the not-enabled error

### Requirement: A selected role applies only while it is still held
On every request, when the session records a selected role, the chain SHALL make it the active role only when the reloaded user still holds a grant of that name valid at the chain clock's time, and SHALL otherwise use the primary grant, as if nothing were selected. A selection SHALL never add a role the user does not hold.

#### Scenario: Selected role removed
- **WHEN** `ada` selected `audit` and an administrator then removes her `audit` grant
- **THEN** her next request's active role is her primary grant

#### Scenario: Selection with switching turned off later
- **WHEN** a session records a selected role and the chain is rebuilt with switching off
- **THEN** the selection is ignored and the primary grant is active

### Requirement: Session-only endpoints refuse an access-token caller
On a path a resource server covers, every endpoint and operation of the chain that acts on the caller's sign-in session SHALL refuse a caller that resource server authenticated, with the authentication-required error, before changing anything, and no option SHALL relax this. That covers password change, passkeys, second factors, saved codes, re-authentication, session renewal and management, the provider's resume and consent, the active-role switch, and logout.

#### Scenario: Password change with an access token
- **WHEN** a client holding a valid access token for the user posts a password change
- **THEN** the request is refused with the authentication-required error, and the password is unchanged

#### Scenario: Every session-only endpoint
- **WHEN** a valid access token is presented to each of: password change, passkey registration and removal, second-factor enrolment, method listing and verification, saved-code regeneration, re-authentication, session renewal, session listing and ending, the provider's resume and consent endpoints, and the active-role switch
- **THEN** each refuses it with the authentication-required error and changes nothing

#### Scenario: Session-signal stream keeps its own answer
- **WHEN** a valid access token is presented to the session-signal stream, which this requirement does not cover
- **THEN** it is refused as the settled session-signals capability answers a request without a sign-in, and no stream opens

#### Scenario: Session caller unchanged
- **WHEN** the same user posts a password change with a session token
- **THEN** the change is judged as before

### Requirement: Per-endpoint guards judge an access-token caller like any other
Per-endpoint guards SHALL judge a caller a resource server authenticated by the same principal they judge for any caller: its subject, its roles and privileges as the source's caller strategy resolved them, and the token's scopes. No guard SHALL refuse such a caller only because it has no session, except as the recency guard's own rules state.

#### Scenario: Scope requirement at a guard
- **WHEN** a route guarded by a requirement for any of `orders:read` is called with an access token granted `orders:read`
- **THEN** the route is called

#### Scenario: Privilege guard
- **WHEN** a route guarded by "any of read on sales/order" is called with a provider access token whose user's active role grants it
- **THEN** the route is called

### Requirement: The password logins keep a renamed account's lockout
The password logins (form, Basic, re-proof, recovery's password proof) SHALL judge and record lockout under the account the identifier resolves to, with or without login by email; a successful login or re-proof SHALL clear it there. A renamed account SHALL stay locked or held under its new username, and a later holder of its old username SHALL NOT be refused for its failures, on every framework adapter.

#### Scenario: Held account renamed
- **WHEN** `ada` is held, an administrator renames her to `ada.lovelace`, and a form login by `ada.lovelace` posts her correct password
- **THEN** the login is refused as a locked account is refused, and no password is compared

#### Scenario: New holder of the old username
- **WHEN** `ada`, held, is renamed to `ada.lovelace`, a new user `ada` is created, and a form login by the new `ada` posts her correct password
- **THEN** the login succeeds

#### Scenario: Unknown and known still look alike
- **WHEN** five form logins with wrong passwords are refused for `ada`, which has an account, and five for `nobody`, which does not, and each then posts once more within the first wait
- **THEN** both sixth requests are refused with the same error and status, and each spends one decoy verification

#### Scenario: Re-proof clears the account
- **WHEN** `ada`, renamed from `ada.old`, has four failures in the window and passes a password re-proof from her session
- **THEN** her account has no failures in the window

### Requirement: A request path with an empty segment is refused before the chain runs
Beside the dot-segment check, the chain SHALL refuse with the malformed-request error (400) a request whose path, read as sent and again decoded once, holds an empty segment: two `/` in a row, counting a decoded `%2F` as `/`. The query SHALL NOT be read. A single trailing slash and the root path SHALL NOT be refused. There SHALL be no option to turn this off.

#### Scenario: Leading double slash
- **WHEN** a request for `//admin/users` reaches a gin engine with `RemoveExtraSlash` on and a chain whose rules deny the prefix `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Encoded leading slash
- **WHEN** a request for `/%2Fadmin/users` reaches a gin engine with `RemoveExtraSlash` on and a chain whose rules deny the prefix `/admin`
- **THEN** it is refused with 400 and neither the rules nor the handler run

#### Scenario: Interior, trailing and encoded double slash
- **WHEN** a request is sent for `/admin//users`, `/a//`, `/%2F` or `/admin%2F/users`
- **THEN** it is refused with 400

#### Scenario: URL inside a path segment
- **WHEN** a request is sent for `/proxy/https%3A%2F%2Fexample.com`
- **THEN** it is refused with 400, because its decoded path holds an empty segment

#### Scenario: Double slash in the query
- **WHEN** a request is sent for `/search?next=//example.com`
- **THEN** it is not refused by this check

#### Scenario: Trailing slash and root
- **WHEN** a request is sent for `/admin/users/` or `/`
- **THEN** it is not refused by this check

#### Scenario: Refusal carries the security headers
- **WHEN** security headers are enabled and a request for `//a` is refused
- **THEN** the 400 response carries the layer's headers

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

### Requirement: Password reset endpoints plug into the chain
When password reset is enabled, the chain SHALL list its request and confirm endpoints among the endpoints it answers, as requiring nothing, at their paths resolved under the base path, and SHALL include them in the single collision check. A collision with another endpoint's path SHALL fail construction with a configuration error. A chain SHALL enable password reset at most once.

#### Scenario: Listed endpoints
- **WHEN** password reset is enabled under base path `/api/v1/auth`
- **THEN** the endpoint list includes `POST /api/v1/auth/password-reset` and `POST /api/v1/auth/password-reset/redeem`, each requiring nothing

#### Scenario: Collision
- **WHEN** the consumer sets the reset request path to `/sign-in/password` while form login uses that path
- **THEN** construction fails with a configuration error

#### Scenario: Enabled twice
- **WHEN** a chain is built with password reset enabled twice
- **THEN** construction fails with a configuration error

#### Scenario: Session reference not needed
- **WHEN** a reset is redeemed with no `Authorization` header
- **THEN** the redemption is processed as for any caller

### Requirement: The password flows take a verification slot before judging the account
Form login, Basic authentication and re-proof SHALL take a verification slot after the source check and the automation challenge, and before the identifier is resolved or the account judged, releasing it when the password judgement returns. A busy refusal SHALL answer 503 with `Retry-After: 1`, record nothing against the source or username, emit no refusal event, and log through the sampled refusal log, apart from a caller that hung up. It SHALL be the same for every account and account state.

#### Scenario: Busy form login
- **WHEN** a form login is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the user store is not called, and neither the source guard nor the username's failure count changes

#### Scenario: Busy Basic authentication
- **WHEN** a Basic-authenticated request is refused as busy
- **THEN** the response is 503 with `Retry-After: 1`, the handler does not run, and nothing is recorded

#### Scenario: Locked and free accounts look alike when busy
- **WHEN** every slot is held and one form login names a concealed locked account and another names an unlocked one
- **THEN** both responses have the same status, headers and body

#### Scenario: Authenticator that hides its slots
- **WHEN** a consumer's wrapper around the built-in authenticator does not offer slots, and every slot is held
- **THEN** no request is answered as busy; locked and unlocked accounts both wait for a slot

#### Scenario: Source limit and challenge still apply first
- **WHEN** a source is over its login limit, or fails the automation challenge, while every slot is held
- **THEN** it is refused as throttled or by the challenge, without waiting for a slot

#### Scenario: Header survives problem rendering
- **WHEN** a busy refusal is rendered as problem details through net/http, gin or fiber
- **THEN** the response is 503 and carries `Retry-After: 1`

### Requirement: A password change ends the user's other sessions unless the consumer opts out
By default, after the consumer's change function succeeds at the resolve endpoint, the chain SHALL end every other session of the user, keeping the session the request arrived with and its rotated successor. A refused change SHALL end nothing. A failure to end them SHALL NOT undo the change: it SHALL be logged and reported as a security event. A consumer SHALL be able to opt out; the opt-out's documentation SHALL state that other sessions then survive.

#### Scenario: Default ends other sessions
- **WHEN** `ada` is signed in on two devices and changes her password at the resolve endpoint from the first
- **THEN** the second device's session is refused afterwards, and the first device's session keeps working

#### Scenario: Other users untouched
- **WHEN** `ada` changes her password under the default
- **THEN** `bob`'s sessions keep working

#### Scenario: Refused change ends nothing
- **WHEN** `ada`'s change is refused by the consumer's change function, for example because the new password was used before
- **THEN** her other sessions keep working

#### Scenario: Ending fails
- **WHEN** the session store fails while ending `ada`'s other sessions after her change
- **THEN** the change succeeds, her new password authenticates, and a security event reports that her sessions were not ended

#### Scenario: Consumer opts out
- **WHEN** the consumer configures the opt-out, and `ada` changes her password from the first device
- **THEN** the second device's session keeps working

#### Scenario: Composes with cookie rotation
- **WHEN** the chain delivers sessions by cookie with rotation on password change, and `ada` changes her password
- **THEN** the response sets the cookie to the rotated successor, the successor works, the arriving session keeps working within its grace window, and her other sessions are refused

#### Scenario: Old-password sign-in during the change
- **WHEN** a sign-in with `ada`'s old password completes while her change function runs
- **THEN** that sign-in's session is refused once the change has succeeded

### Requirement: Built-in endpoints can take parameters anywhere in their path
A built-in endpoint SHALL be able to declare a path of literal segments and parameters, each parameter matching exactly one non-empty segment and each literal matching its segment exactly. Such a path SHALL be resolved under the base path like every endpoint path, and listed by the chain's endpoint inventory with its parameters written `{name}` and its own match kind.

#### Scenario: Nested operation answers
- **WHEN** a chain answers a test operation declared at `/things/{id}/archive` and receives `POST /things/42/archive`
- **THEN** the operation runs with `id` equal to `42`

#### Scenario: Deeper and shallower paths
- **WHEN** the same chain receives `POST /things/42/archive/now` and `POST /things/archive`
- **THEN** neither runs the operation

#### Scenario: Under a base path
- **WHEN** the base path is `/auth` and the chain receives `POST /auth/things/42/archive`
- **THEN** the operation runs with `id` equal to `42`

#### Scenario: Listed
- **WHEN** the consumer lists the chain's endpoints
- **THEN** the operation is listed at `/auth/things/{id}/archive` with the template match kind

### Requirement: An encoded slash never moves a parameter into a literal segment
A request to a parameterised built-in path SHALL be matched segment by segment on its escaped form, each parameter value decoded on its own. A parameter value that decodes to a string containing `/` SHALL be refused as a malformed request. A request whose decoded path has the shape of a parameterised built-in path that its escaped path does not match SHALL also be refused as malformed, before its method or credentials are judged.

#### Scenario: Encoded slash reaching a literal
- **WHEN** the chain receives `POST /things/x%2Farchive` while answering `/things/{id}/archive`
- **THEN** the request is refused as malformed, the operation does not run and the consumer's handler is not called

#### Scenario: Encoded letter in a literal
- **WHEN** the chain receives `POST /things/42/%61rchive` while answering `/things/{id}/archive`
- **THEN** the request is refused as malformed

#### Scenario: Malformed before method and credentials
- **WHEN** the chain receives `GET /things/x%2Farchive` with no credentials, while answering only `POST` at `/things/{id}/archive` with authentication required
- **THEN** the request is refused as malformed, not as a wrong method or as unauthenticated

#### Scenario: Encoded slash inside a value
- **WHEN** the chain receives `POST /things/a%2Fb/archive`
- **THEN** the request is refused as malformed

#### Scenario: Encoded other character
- **WHEN** the chain receives `POST /things/a%20b/archive`
- **THEN** the operation runs with `id` equal to `a b`

#### Scenario: Every framework hands over the escaped path
- **WHEN** `POST /things/x%2Farchive`, `POST /things/a%2Fb/archive` and `POST /things/a%20b/archive` are sent through the net/http, gin and fiber adapters
- **THEN** each adapter hands the chain the request's escaped path unchanged

### Requirement: Collisions are judged across parameters anywhere in a path
Building a chain SHALL fail with a configuration error when two built-in operations whose methods meet would answer one resolved request path, judging every segment of a parameterised path. Two operations with the same segments and parameters in the same places SHALL collide unless they are operations of one feature that declare a shared path and differ in method. Operations whose paths differ in segment count or in a literal SHALL NOT collide on that account.

#### Scenario: Nested beside its parent
- **WHEN** one feature answers `GET /things/{id}` and `POST /things/{id}/archive`
- **THEN** the chain is built

#### Scenario: Same shape in two features
- **WHEN** two features both answer `POST` on `/things/{id}/archive` and `/things/{key}/archive`
- **THEN** construction fails with a configuration error naming both settings and both paths

#### Scenario: Literal against a parameter
- **WHEN** one feature answers `POST /things/{id}/archive` and another `POST /things/all/archive`
- **THEN** construction fails with a configuration error

#### Scenario: Under another feature's subtree
- **WHEN** one feature answers everything beneath `/things` and another answers `POST /things/{id}/archive`
- **THEN** construction fails with a configuration error

#### Scenario: Declared sharing by method
- **WHEN** one feature answers `GET`, `PATCH` and `DELETE` on `/things/{id}`, declared as a shared path
- **THEN** the chain is built

### Requirement: Confinement and stale-route checks match parameters anywhere in a path
Session-reference confinement, the recovery cool-down's stale-route check and the CSRF stale-exemption check SHALL judge a parameterised endpoint path segment by segment, each parameter matching one non-empty segment, exactly as the endpoint itself matches.

#### Scenario: Confined reference on a nested operation
- **WHEN** confinement is configured and a live session reference is sent to `POST /things/42/archive`, which the chain answers
- **THEN** the request is not refused as outside the accepted requests

#### Scenario: Confined reference deeper than the template
- **WHEN** confinement is configured and a live session reference is sent to `POST /things/42/archive/now`
- **THEN** the request is refused as outside the accepted requests

#### Scenario: Stale CSRF exemption over a moved nested endpoint
- **WHEN** the base path moves `/things/{id}/archive` to `/auth/things/{id}/archive` and the consumer keeps a CSRF exemption for `POST /things/*/archive`
- **THEN** construction fails with a configuration error naming the stale exemption

#### Scenario: Stale cool-down route over a moved nested endpoint
- **WHEN** the base path moves the same endpoint and the consumer's recovery cool-down still marks `POST /things/42/archive`
- **THEN** construction fails with a configuration error naming the stale route

### Requirement: Collisions between paths with no inner parameter are judged as before
Two operations neither of which has a literal segment after a parameter SHALL be judged for collisions exactly as they were before parameterised paths were added, including the refusal of two operations at one prefix told apart only by method.

#### Scenario: Listing at a verify prefix
- **WHEN** the second-factor method listing is placed at the second-factor verify prefix itself
- **THEN** construction still fails, naming both settings, as told apart only by method

### Requirement: The password-change endpoint requires a recent authentication by default
Before it rotates the cookie, revokes grants or calls the consumer's change function, the password-change resolve endpoint SHALL refuse a full session whose authentication time is outside the recent-authentication window, with the reauthentication-required error. The window SHALL default to the recency check's default of 15 minutes, and the consumer SHALL be able to replace it; zero or less SHALL fail construction. A recovery-pending session SHALL be exempt.

#### Scenario: Stale session refused
- **WHEN** a full session that authenticated 2 hours ago posts a new password to the resolve endpoint
- **THEN** the request is refused with the reauthentication-required error
- **AND** the consumer's change function is not called, the cookie is not rotated, no grant is revoked and no other session ends

#### Scenario: Recent session proceeds
- **WHEN** a full session that authenticated 1 minute ago posts a new password that the consumer's function accepts
- **THEN** the password change completes as before

#### Scenario: Recovery-pending session exempt
- **WHEN** a recovery-pending session, created 10 minutes ago by a completed recovery, posts a new password
- **THEN** the change is not refused for recency

#### Scenario: Consumer window
- **WHEN** the consumer sets the password-change window to 5 minutes and a full session that authenticated 6 minutes ago posts a new password
- **THEN** the request is refused with the reauthentication-required error

### Requirement: The password-change endpoint checks the current password when the consumer opts in
A consumer SHALL be able to require the user's current password at the resolve endpoint, in a form field named `current_password` by default and replaceable. With it enabled, the password SHALL be verified through the chain's password login, under the account lockout, before cookie rotation, grant revocation and the consumer's function. A wrong password SHALL refuse with the authentication failure error and record a failed attempt. A recovery-pending session SHALL be exempt.

#### Scenario: Wrong current password
- **WHEN** the check is enabled and a recent full session posts a new password with a wrong current password
- **THEN** the request is refused with the authentication failure error, one failed attempt is recorded, and the consumer's function is not called

#### Scenario: Correct current password
- **WHEN** the check is enabled and a recent full session posts a new password with the correct current password
- **THEN** the password change completes

#### Scenario: Off by default
- **WHEN** the check is not enabled and a recent full session posts a new password with no current password
- **THEN** the request is not refused for a missing current password

#### Scenario: Enabled without password login
- **WHEN** the current-password check is enabled on a chain that has no password login
- **THEN** construction fails with an error matching the configuration error

### Requirement: A request carrying more than one Authorization header is refused
On a chain with any interceptor other than the resource server that reads the `Authorization` header, a request whose `Authorization` header appears more than once SHALL be refused as a malformed request, with status 400, before any such interceptor reads it. No credential SHALL be judged and no failure SHALL be recorded. Every adapter SHALL refuse it the same way.

#### Scenario: Bearer and Basic together
- **WHEN** a request carries `Authorization: Bearer` with a live session reference and a second `Authorization: Basic` line
- **THEN** it is refused with status 400 and the handler does not run

#### Scenario: One Authorization header
- **WHEN** a request carries one `Authorization` header with a valid credential
- **THEN** the credential is judged as before
