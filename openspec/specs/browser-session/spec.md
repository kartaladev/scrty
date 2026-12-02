# browser-session Specification

## Purpose
Lets a browser stay signed in through an `HttpOnly` session cookie, so that no credential is ever
readable by JavaScript, with the same session rules as every other sign-in.

## Requirements

### Requirement: The cookie session is off until enabled
A chain SHALL authenticate requests by a session cookie only when the consumer enables the cookie session. Without it, the chain SHALL neither read nor set the session cookie, and every existing behaviour SHALL stay as it is.

#### Scenario: Not enabled
- **WHEN** a chain is built without the cookie session and a request carries a cookie named `__Host-scrty-session`
- **THEN** the cookie is ignored, and the request is judged exactly as before

#### Scenario: Enabled
- **WHEN** a chain is built with the cookie session and a valid session cookie
- **THEN** the request is authenticated as that session's user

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

### Requirement: The cookie session requires CSRF protection
Building a chain with the cookie session SHALL fail with a configuration error when CSRF protection is not enabled and the consumer has not opted out of it explicitly. An unsafe request authenticated by the cookie SHALL carry the sign-in's CSRF token.

#### Scenario: No CSRF protection
- **WHEN** a chain enables the cookie session without CSRF protection and without the explicit opt-out
- **THEN** construction fails with a configuration error

#### Scenario: Unsafe request without a token
- **WHEN** a same-origin POST is authenticated by the session cookie and carries no CSRF token
- **THEN** it is refused as a cross-site request

### Requirement: A cookie chain hands out no credential in a response body
A chain with the cookie session SHALL deliver every credential it issues as the session cookie, and SHALL NOT write a credential to a response body or header other than `Set-Cookie`. This SHALL hold for form login, magic link, federated sign-in, passwordless passkey login, second-factor verification, re-authentication, recovery completion and session renewal.

#### Scenario: Form login
- **WHEN** a user signs in with a password on a cookie chain
- **THEN** the response sets the session cookie, and its body carries no session identifier or token

#### Scenario: Second-factor verification
- **WHEN** a challenged user verifies a second factor on a cookie chain
- **THEN** the response sets the cookie to the rotated session's identifier, and its body carries no credential

#### Scenario: Challenge raised at login
- **WHEN** a password login on a cookie chain is challenged for a second factor
- **THEN** the response sets the cookie of the pending session, and the challenge refusal carries no credential

### Requirement: A chain delivers either cookies or tokens
Building a chain SHALL fail with a configuration error when it enables the cookie session together with the session-reference bearer or the signed-token bearer.

#### Scenario: Cookie and session bearer together
- **WHEN** a chain enables the cookie session and the session-reference bearer
- **THEN** construction fails with a configuration error naming both

#### Scenario: Two chains for two audiences
- **WHEN** a consumer builds a cookie chain at the default paths and a signed-token chain under the base path `/api`
- **THEN** both chains build, browsers receive cookies from the first, and native clients receive tokens from the second

### Requirement: A credential delivery port cannot hand a token to a cookie request
The consumer SHALL be able to replace how a cookie chain delivers a new session's credential. A replacement that returns a credential for a request the cookie authenticated SHALL be refused with an issuing failure, and nothing SHALL be written to the response.

#### Scenario: Consumer delivery
- **WHEN** the consumer replaces delivery with one that sets the cookie and also records an audit entry
- **THEN** sign-ins set the cookie, and the consumer's audit entry is recorded

#### Scenario: Delivery that leaks a token
- **WHEN** the consumer's delivery returns a credential for a renewal the cookie authenticated
- **THEN** the renewal fails as an issuing failure, and the response carries no credential

### Requirement: A request carrying both the cookie and an Authorization header is refused
On a cookie chain, a request that carries the session cookie and an `Authorization` header SHALL be refused with the authentication-required error before either credential is loaded. A request that carries the session cookie after another authenticator has already established its caller SHALL be refused the same way, before the cookie is read. The OpenID Provider's own endpoints that authenticate by their own credential are exempt.

#### Scenario: Both credentials
- **WHEN** a request carries a valid session cookie and `Authorization: Bearer` with any value
- **THEN** it is refused with the authentication-required error, and no session is loaded

#### Scenario: Header only
- **WHEN** a request on a cookie chain carries only an `Authorization` header that a resource server covering its path accepts
- **THEN** the resource server judges it as before

#### Scenario: Cookie beside a consumer credential
- **WHEN** a consumer authenticator ordered before the cookie session establishes a caller from its own header, and the request also carries a session cookie
- **THEN** it is refused with the authentication-required error, and the cookie is not read

#### Scenario: Provider endpoint
- **WHEN** a chain runs the OpenID Provider and the cookie session, and a request to the provider's userinfo endpoint carries an access token and the session cookie
- **THEN** the provider judges the access token, and the guard does not refuse it

### Requirement: A browser sign-in answers by what the request prefers
On a cookie chain, the default answer of every issuing endpoint SHALL be a `303 See Other` to the resolved destination for a form post or a request that prefers HTML, and a `200` JSON document carrying the session's idle expiry and no credential for a JSON request. A q-value SHALL be read by RFC 9110's grammar, including a dot with no digits after it. Each endpoint's responder SHALL stay replaceable.

#### Scenario: HTML form post
- **WHEN** a browser posts the sign-in form with `next=/orders`
- **THEN** the response is `303` to `/orders` and sets the session cookie

#### Scenario: JSON request
- **WHEN** a script posts the sign-in as JSON
- **THEN** the response is `200` with a JSON body holding the idle expiry and no credential, and it sets the session cookie

#### Scenario: Q-value with an empty fraction
- **WHEN** a sign-in request sends `Accept: text/html;q=1., application/json;q=0.5`
- **THEN** the response is `303` to its destination

#### Scenario: Consumer responder
- **WHEN** the consumer replaces the login responder with one that answers `204`
- **THEN** a successful sign-in sets the cookie and answers `204`

### Requirement: A sign-in destination stays on the same origin unless allowlisted
The destination of a browser sign-in SHALL be the requested `next` only when it is a relative path beginning with a single `/`, or a target the consumer allowlisted exactly. Any other value, a missing one included, SHALL resolve to `/`.

#### Scenario: Off-site destination
- **WHEN** a browser signs in with `next=https://evil.example/` or `next=//evil.example/`
- **THEN** the response is `303` to `/`

#### Scenario: Allowlisted absolute destination
- **WHEN** the consumer allowlists `https://app.example.com/home` and a browser signs in with that `next`
- **THEN** the response is `303` to `https://app.example.com/home`

### Requirement: Federated sign-in completes in the callback on a cookie chain
On a cookie chain, a successful federated callback SHALL create the session in its creating write with the federated first factor and the asserted federated fields, set the session cookie, and redirect to the allowlisted destination. No handoff code SHALL be issued, and a handoff manager given alongside SHALL fail construction.

#### Scenario: Callback
- **WHEN** a user returns from provider `corp` with a valid authorization response on a cookie chain
- **THEN** the response sets the session cookie and redirects to the allowlisted destination, and no handoff code appears in the URL

#### Scenario: Consumer callback success
- **WHEN** the consumer supplies its own callback success on a cookie chain
- **THEN** the consumer's function writes the response, as it does on any chain

### Requirement: The session cookie has safe attributes by default
The session cookie SHALL be named `__Host-scrty-session` and SHALL be set with `Path=/`, `Secure`, `HttpOnly` and `SameSite=Lax`, with no `Domain` and no `Max-Age` or `Expires`, unless the consumer overrides them within the limits the next requirement states.

#### Scenario: Default cookie
- **WHEN** a user signs in on a cookie chain with default options
- **THEN** the response sets `__Host-scrty-session=<id>; Path=/; Secure; HttpOnly; SameSite=Lax`, with no `Domain`, `Max-Age` or `Expires`

#### Scenario: Strict same-site
- **WHEN** the consumer sets the same-site mode to strict
- **THEN** the cookie is set with `SameSite=Strict`

### Requirement: Cookie overrides that break a guarantee fail at construction
Building a cookie chain SHALL fail with a configuration error when the cookie name is empty or not a valid cookie name, when a name without a `Domain` lacks the `__Host-` prefix, when a `__Host-` name is given a `Domain`, when a `Domain` is given with a name that lacks the `__Secure-` prefix, or when the same-site mode is `None`. The prefixes SHALL be matched in their canonical spelling only: a name that starts with `__Host-` or `__Secure-` in any other letter case SHALL fail with a configuration error naming the canonical spelling. `HttpOnly` and `Secure` SHALL have no override.

#### Scenario: Domain with a __Host- name
- **WHEN** the consumer keeps the default name and sets the domain `example.com`
- **THEN** construction fails with a configuration error

#### Scenario: Shared domain with a __Secure- name
- **WHEN** the consumer names the cookie `__Secure-scrty-session` and sets the domain `example.com`
- **THEN** the chain builds, and the cookie is set with `Domain=example.com`

#### Scenario: Host-only name without the __Host- prefix
- **WHEN** the consumer names the cookie `sid`, or `__Secure-sid`, and sets no domain
- **THEN** construction fails with a configuration error naming the `__Host-` rule

#### Scenario: Custom __Host- name
- **WHEN** the consumer names the cookie `__Host-app` and sets no domain
- **THEN** the chain builds, and the cookie is set under that name

#### Scenario: Prefix in another letter case
- **WHEN** the consumer names the cookie `__host-app` or `__HOST-app` and sets no domain, or names it `__secure-app` and sets the domain `example.com`
- **THEN** construction fails with a configuration error naming the canonical spelling of the prefix

#### Scenario: Same-site None
- **WHEN** the consumer sets the same-site mode to none
- **THEN** construction fails with a configuration error

### Requirement: A sign-in can choose a persistent cookie
The consumer SHALL be able to decide, at each sign-in, that its cookie persists. A persistent cookie SHALL carry a `Max-Age` equal to the seconds left until the session's absolute deadline, rounded up and at least one. The choice SHALL follow the sign-in through every rotation. By default no cookie persists.

#### Scenario: Remember me
- **WHEN** the consumer's decision returns true for a sign-in whose session ends absolutely in 12 hours
- **THEN** the cookie is set with `Max-Age=43200`

#### Scenario: Persistence survives rotation
- **WHEN** a sign-in that chose a persistent cookie verifies a second factor
- **THEN** the rotated session's cookie is set with a `Max-Age` following its absolute deadline

#### Scenario: Default
- **WHEN** no persistence decision is configured
- **THEN** every session cookie is set without `Max-Age` or `Expires`

### Requirement: The server's deadlines stay authoritative over the cookie
A session cookie SHALL authenticate only a session that is live by the server's idle and absolute deadlines, whatever the cookie's own lifetime.

#### Scenario: Persistent cookie after the idle deadline
- **WHEN** a persistent cookie is presented after its session's idle deadline has passed
- **THEN** the request is refused with the authentication-required error, and the cookie is expired

### Requirement: Privilege changes rotate the cookie session
On a cookie chain, the session identifier SHALL change, and the cookie SHALL be re-set, when a second factor is verified, when the user re-authenticates, when the active role is switched, and when the password is changed. Each rotation SHALL keep the previous identifier valid for a grace window, loading only its own state; at zero grace, verification and re-authentication rotate strictly. The successor SHALL keep its rotation's idle deadline. The CSRF token SHALL survive these rotations.

#### Scenario: Sign-in over mTLS on a cookie chain
- **WHEN** a cookie chain that enables certificate binding for its provider signs a user in over mTLS, or re-authenticates them
- **THEN** the session is not bound to the certificate, and the next request's cookie authenticates

#### Scenario: Role switch
- **WHEN** `ada` switches her active role to `audit` on a cookie chain
- **THEN** the response re-sets the cookie with a new identifier, and her CSRF token is still accepted

#### Scenario: Password change
- **WHEN** a user changes their password at the resolve endpoint on a cookie chain
- **THEN** the response re-sets the cookie with a new identifier

#### Scenario: Password change keeps the rotation's idle deadline
- **WHEN** a session whose idle deadline is a few seconds away changes its password at the resolve endpoint on a cookie chain
- **THEN** the saved successor's idle deadline is the rotation's, a full idle timeout from now

#### Scenario: Request in flight during second-factor verification
- **WHEN** a request carrying the pre-verification cookie arrives after the second factor was verified, inside the grace window
- **THEN** it loads the pre-verification session with its second factor still pending, and its answer does not expire the cookie

#### Scenario: Request in flight during re-authentication
- **WHEN** a request carrying the pre-re-authentication cookie arrives after re-authentication, inside the grace window
- **THEN** it loads the pre-re-authentication session with its old authentication time, and its answer does not expire the cookie

#### Scenario: Zero grace
- **WHEN** the chain's renewal grace is zero and a request carrying the pre-verification cookie arrives after second-factor verification
- **THEN** it is refused as not found, and the sign-in is not revoked

#### Scenario: Old identifier presented late
- **WHEN** the identifier replaced at the role switch or at second-factor verification is presented after its window has ended
- **THEN** it is refused as reuse, and the sign-in's family is revoked

#### Scenario: Logout during a role switch
- **WHEN** a logout ends the sign-in while a role switch on it is in progress, before the switch's rotation is stored
- **THEN** the switch fails with the authentication-required error, its response does not re-set the cookie, and no session of the sign-in is stored

### Requirement: The added rotations can be turned off by name, and the existing ones cannot
The consumer SHALL be able to turn off the rotation at the active-role switch, at the password change, or both, each named explicitly. The rotations at sign-in, second-factor verification and re-authentication SHALL have no off switch.

#### Scenario: Role-switch rotation off
- **WHEN** the consumer turns off rotation at the role switch, and `ada` switches her role
- **THEN** her session keeps its identifier, and the cookie is not re-set

#### Scenario: No switch for second-factor rotation
- **WHEN** the consumer tries to turn off rotation at second-factor verification
- **THEN** no such option exists, and verification still rotates the identifier

### Requirement: Logout expires the cookie
A successful logout on a cookie chain, of a request that carried the session cookie, SHALL expire the session cookie with the same name, path, domain and security attributes it was set with. A logout authenticated by another credential, such as Basic or an API key, without the session cookie SHALL set no cookie.

#### Scenario: Logout
- **WHEN** a signed-in user logs out on a cookie chain with the session cookie
- **THEN** the response sets `__Host-scrty-session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax`

#### Scenario: Logout by another credential
- **WHEN** a request authenticated by Basic, without the session cookie, logs out on a cookie chain
- **THEN** the logout succeeds and the response sets no cookie

#### Scenario: Logout fails on a provider store outage
- **WHEN** the provider's store fails while a logout on a cookie chain ends the sign-in's grants
- **THEN** the logout fails as a dependency failure, the session stays, and the cookie is not expired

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

### Requirement: A cookie that needs renewal is kept for the renewal
A superseded cookie refused only because its sign-in must be renewed, under unused-successor recovery, SHALL be left in place so the browser can renew with it, on a chain that serves the renewal endpoint; without it the cookie SHALL be expired. A cookie the renewal endpoint itself refuses SHALL be expired.

#### Scenario: Renewal required
- **WHEN** unused-successor recovery is on, and a request carries a superseded cookie whose successor was never used
- **THEN** it is refused as needing renewal, the response does not touch the cookie, and a renewal posted with that cookie then succeeds

#### Scenario: Renewal required without the renewal endpoint
- **WHEN** a cookie chain without the renewal endpoint receives a superseded cookie that must be renewed
- **THEN** it is refused, and the response expires the cookie

#### Scenario: Reuse detected at the renewal endpoint
- **WHEN** a superseded cookie is posted to the renewal endpoint after its window and its successor was used
- **THEN** it is refused, the sign-in is revoked, and the response expires the cookie

### Requirement: The OpenID Provider resumes a cookie sign-in
A chain SHALL be able to run the OpenID Provider with the cookie session. On such a chain, the provider's resume endpoint SHALL take as its sign-in the session the cookie session of the same chain authenticated, under the same checks a sign-in presented in the `Authorization` header passes, and SHALL NOT take a session that another authenticator, or another chain's cookie session, published.

#### Scenario: Resume with the cookie
- **WHEN** a user signed in on a cookie chain that runs the provider posts the resume of a pending authorization request with the session cookie and the sign-in's CSRF token
- **THEN** the authorization request resumes with that sign-in

#### Scenario: Resume with the cookie and an Authorization header
- **WHEN** the same resume also carries an `Authorization` header
- **THEN** it is refused with the authentication-required error, and no session is loaded

#### Scenario: Provider chain run inside a cookie chain
- **WHEN** a chain with a header bearer that runs the provider is composed with a cookie chain on one request, inside it or around it, and the resume carries the cookie chain's session cookie and no `Authorization` header
- **THEN** the resume is refused with the authentication-required error

#### Scenario: Cookie chain composed with another chain
- **WHEN** a cookie chain that runs the provider is composed with another chain that does not run the provider, with or without its own cookie session on the same cookie, inside it or around it, and a signed-in user posts the resume with the session cookie and the CSRF token
- **THEN** the authorization request resumes with that sign-in

### Requirement: The cookie resume stays under CSRF protection
A chain that runs the provider with the cookie session SHALL NOT build when CSRF protection is opted out, or when a CSRF exemption covers the provider's resume endpoint.

#### Scenario: Provider on a cookie chain without CSRF protection
- **WHEN** a chain enables the cookie session and the provider, and opts out of CSRF protection, whether or not the provider keeps browser sessions
- **THEN** construction fails with a configuration error

#### Scenario: CSRF exemption covering the resume
- **WHEN** a chain enables the cookie session and the provider, and exempts from CSRF protection a route that matches the resume endpoint, exactly, through a `*` segment or in an escaped spelling, under the chain's base path and provider prefix
- **THEN** construction fails with a configuration error naming the resume endpoint

#### Scenario: CSRF exemption covering the resume on a header-bearer chain
- **WHEN** a chain runs the provider with a header bearer and no cookie session, and exempts the resume endpoint from CSRF protection
- **THEN** the chain builds

### Requirement: Ending a cookie sign-in ends the provider's browser sessions of it
When the chain also runs the OpenID Provider, every explicit end of a cookie sign-in, by logout, by reuse detection or by revocation, SHALL end the provider's browser sessions of that sign-in, so that neither layer stays signed in after the other has ended.

#### Scenario: Logout
- **WHEN** a user who signed in on a cookie chain that also runs the provider logs out
- **THEN** no provider browser session of that sign-in loads afterwards

#### Scenario: Reuse detected through the cookie
- **WHEN** a superseded identifier is presented in the cookie after its window
- **THEN** the family is revoked, and no provider browser session of that sign-in loads afterwards

### Requirement: A CSRF refusal is a refusal whatever its shape
On a cookie chain, an unsafe request whose CSRF token the token source refuses SHALL be refused as a cross-site request, whatever the shape of the source's error: nil or typed-nil entries anywhere in its error tree SHALL NOT turn the refusal into an admitted request, and SHALL NOT panic the request. The request SHALL NOT be charged to its source, and the cookie SHALL be left in place.

#### Scenario: Refusal with a nil entry in a joined error
- **WHEN** the consumer's token source refuses an unsafe cookie request with an error joining the authentication-required error and a nil entry
- **THEN** the request is refused as a cross-site request with `403`, the handler does not run, nothing is charged, and no cookie is set

#### Scenario: Refusal with a typed-nil entry
- **WHEN** the token source refuses with an error whose tree holds the authentication-required error and a typed-nil error value
- **THEN** the request is refused as a cross-site request, and nothing panics

#### Scenario: Refusal that carries a dependency failure
- **WHEN** the token source refuses with the authentication-required error joined to a store outage
- **THEN** the request fails as that dependency failure, as before

### Requirement: A delivery that alters the session cookie is refused
A consumer's session delivery SHALL set the cookie the chain built, with every attribute it would write unchanged, including whether the value is quoted. A delivery that sets the cookie with any attribute changed SHALL fail the sign-in as an issuing failure, and the sign-in SHALL be ended.

#### Scenario: Quoted cookie value
- **WHEN** the consumer's delivery sets the chain's session cookie exactly, except that it marks the value as quoted
- **THEN** the sign-in fails as an issuing failure, the response carries no session cookie, and the session is ended

### Requirement: A role switch after its handler has returned is refused
A role switch that rotates a cookie session SHALL be refused, storing nothing, once its request's handler has returned. A switch in progress SHALL complete before the handler's return completes. A switch waiting behind another SHALL give up when its own context ends.

#### Scenario: Switch after the handler returned
- **WHEN** a role switch is made with the context of a request whose handler has already returned
- **THEN** it fails with a configuration error, no session is rotated, and the old cookie keeps working

#### Scenario: Handler returns while a switch is in progress
- **WHEN** a role switch started by the handler on another goroutine is in progress, and the handler returns before the switch's rotation is stored
- **THEN** the handler's return completes only after the switch completes, the response re-sets the cookie with the successor's identifier, and an interceptor that reads the request's session after the handler sees the successor

#### Scenario: Queued switch whose context ends
- **WHEN** a second role switch on the same request waits behind one in progress, and its context is cancelled
- **THEN** it fails with the context's error and stores nothing

### Requirement: A duplicated session cookie is refused unjudged and reported
A request that reaches the session cookie's judgement carrying the cookie more than once SHALL be refused, before any lookup, with an error matching both the authentication-required error and a duplicated session cookie. Earlier cross-site CSRF and cookie-beside-`Authorization` refusals take precedence. The refusal SHALL NOT expire any cookie or count against the source, SHALL be logged through the sampled refusal log without cookie values, and SHALL be reported once as a session-cookie conflict.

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
