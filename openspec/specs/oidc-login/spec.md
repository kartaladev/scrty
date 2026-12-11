# oidc-login Specification

## Purpose

Lets a user log in through an external OpenID Connect provider and leaves the application holding an ordinary internal session. It covers the provider registry, discovery and key caching, the authorization code flow with PKCE, state and nonce, ID token verification, and the single-use handoff code that carries a completed login from the browser callback to the application.

## Requirements

### Requirement: Provider configuration is validated at construction
The library SHALL accept a registry of named providers and SHALL validate it when constructed, before any request. Construction SHALL fail with a configuration error when:
- two providers share a name, or a name is empty or not usable as a single URL path segment;
- the issuer, client id or redirect URL is missing;
- the issuer, the redirect URL, the end-session endpoint or any pinned endpoint is not an absolute URL with a host name;
- the issuer carries a query or a fragment, or the redirect URL carries a fragment;
- the requested scopes are configured but do not include `openid`;
- the scheme of any of those URLs is not one the confined client in use allows, which with that capability's defaults means anything other than `https`;
- only some of the authorization, token and key-set endpoints are pinned;
- the accepted signature algorithms include `none`, or include a symmetric algorithm the provider was not explicitly configured to use, or include a symmetric algorithm while the client secret, which is its key, is empty.

Provider configuration SHALL be treated as trusted operator input. The only constraints on where outbound requests go SHALL be the scheme and host checks above: loopback, link-local and private-network hosts SHALL be accepted, and this SHALL be documented as a limit.

Every outbound request SHALL go through a confined client of the `outbound-http-confinement` capability, by default one built with that capability's defaults. A consumer SHALL be able to supply their own confined client, for example to trust a test certificate authority or to allow `http` for a development provider; the scheme checks above and the guarantees of that capability then apply as the supplied client configures them. The scheme check SHALL be made when the provider registry is combined with the client, so a scheme the client does not allow still fails construction, not the first login.

#### Scenario: Partial endpoint pin
- **WHEN** a provider pins its token endpoint but not its authorization or key-set endpoint
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Plain-text issuer with the default client
- **WHEN** a provider's issuer is `http://idp.example` and the consumer supplies no outbound client
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Internal development provider
- **WHEN** a provider's issuer is `https://localhost:8443/realms/dev`
- **THEN** construction succeeds

#### Scenario: Consumer supplies the outbound client
- **WHEN** a consumer supplies a confined client that allows `http` and a provider's issuer is `http://localhost:8080/realms/dev`
- **THEN** construction succeeds, and discovery and the code exchange for that provider are sent through the supplied client

#### Scenario: Algorithm none
- **WHEN** a provider is configured to accept the algorithms `RS256` and `none`
- **THEN** construction fails with a configuration error

### Requirement: Discovery is lazy by default and confined to the issuer
When a provider pins none of its endpoints, the library SHALL fetch the provider's discovery document on first use, not at construction. The document's issuer SHALL equal the configured issuer exactly. Every endpoint the document names SHALL use a scheme the confined client allows and share the issuer's origin, as the `outbound-http-confinement` capability's origin comparison decides, or the document SHALL be refused. A provider that pins all three endpoints SHALL never be sent a discovery request. A consumer SHALL be able to request eager discovery at start-up, which fetches every provider's metadata and key set and returns an error naming the first provider that could not be fetched.

#### Scenario: No network at construction
- **WHEN** a registry of providers without pinned endpoints is constructed while every provider is unreachable
- **THEN** construction succeeds and no request is made

#### Scenario: Issuer mismatch
- **WHEN** a provider configured with issuer `https://idp.example` serves a discovery document whose issuer is `https://evil.example`
- **THEN** the document is refused and the login fails as a provider failure

#### Scenario: Discovered endpoint on another origin
- **WHEN** a discovery document names a key-set URL on `https://keys.other.example`
- **THEN** the document is refused and no request is sent to `keys.other.example`

#### Scenario: Consumer requests eager discovery
- **WHEN** the consumer requests eager discovery at start-up and one provider is unreachable
- **THEN** the request returns an error naming that provider

### Requirement: Provider metadata is cached, coalesced and backed off
The library SHALL cache each provider's discovery document and key set for a TTL of 15 minutes by default, replaceable by an option. A request that finds a fresh cache entry SHALL make no network call. Concurrent requests that miss the same entry for the same provider SHALL share one outbound fetch. A cancelled caller SHALL stop waiting without failing the shared fetch for the other callers. After a failed fetch, later callers for the same provider and resource SHALL receive the recorded failure without a network call until a backoff window elapses. The window SHALL start at 1 second, double per consecutive failure, be capped at 30 seconds, and reset on a success. Both backoff bounds SHALL be replaceable. A non-positive TTL, a non-positive base or a cap below the base SHALL fail construction.

#### Scenario: Burst of cache misses
- **WHEN** 8 requests needing the same provider's key set arrive concurrently with an empty cache
- **THEN** exactly one key-set fetch is sent
- **AND** all 8 requests receive its result

#### Scenario: Failing provider is not hammered
- **WHEN** a key-set fetch fails and 20 further requests for that provider arrive within one second
- **THEN** no further fetch is sent
- **AND** each of the 20 requests fails as a provider failure

#### Scenario: Leader cancels
- **WHEN** the caller that started a shared fetch cancels its context while another caller waits on the same fetch
- **THEN** the waiting caller receives the fetched key set

#### Scenario: Consumer TTL
- **WHEN** the TTL is configured as 1 hour and a key set fetched at 10:00 is needed at 10:30
- **THEN** no fetch is sent

### Requirement: Expired provider metadata is never served by default
A cached discovery document or key set older than the TTL SHALL NOT be used when its refetch fails, by default; the request SHALL fail as a provider failure. A consumer SHALL be able to configure a stale window, after which an entry at least as old as the TTL and no older than the TTL plus the window SHALL be served when its refetch fails, with a warning logged for every such use naming the provider and the entry's age. A stale key set SHALL NOT be served to a caller whose token names a key id the stale set does not contain. A fresh entry SHALL never be served in place of a failed unknown-key-id refetch. A negative window SHALL fail construction.

#### Scenario: Default refuses expired keys during an outage
- **WHEN** a provider's key set is older than the TTL and its refetch fails
- **THEN** the login fails as a provider failure

#### Scenario: Consumer stale window
- **WHEN** a stale window of 10 minutes is configured, the provider's key set is 20 minutes old with a 15-minute TTL, its refetch fails, and a token names a key id in that set
- **THEN** the token is verified against the stale set
- **AND** a warning naming the provider is logged

#### Scenario: Stale set lacks the key
- **WHEN** a stale window is configured, the key set is inside it, its refetch fails, and a token names a key id absent from the set
- **THEN** the login fails as a provider failure, not as an invalid token

### Requirement: Provider metadata is fetched on demand, with no background work
Provider metadata and key sets SHALL be fetched only on behalf of a request or an explicit eager-discovery call. The library SHALL run no background refresh and SHALL leave no goroutine running between requests, so OIDC login needs no start or stop step. The documentation SHALL state that the first request after an entry expires waits for one fetch, bounded by the outbound client's timeout.

#### Scenario: No goroutine between requests
- **WHEN** a key set is fetched for a burst of concurrent requests, some of whose callers cancel, and every request has returned
- **THEN** no goroutine started by the library remains running

#### Scenario: Expired entry is refetched on demand
- **WHEN** a key set fetched at 10:00 with a 15-minute TTL is needed at 10:20
- **THEN** exactly one key-set fetch is sent for that request

### Requirement: An unknown key id refetches at most once per cooldown per provider
When a token names a key id absent from a fresh cached key set, the library SHALL refetch the provider's key set once before refusing the token. Further unknown key ids for the same provider within a cooldown of 30 seconds after that refetch SHALL be refused from the cache without a network call. The cooldown SHALL be tracked per provider, never globally. Callers arriving while the refetch is in flight SHALL share its result. A refusal inside the cooldown SHALL be reported as an invalid token, not as a provider failure, and SHALL NOT open or widen a failure backoff window. The cooldown SHALL be replaceable, and a non-positive cooldown SHALL fail construction.

#### Scenario: Key rotation is picked up
- **WHEN** a provider rotates its signing key and a token signed with the new key id arrives while the old key set is cached
- **THEN** the key set is refetched once and the token verifies

#### Scenario: Random key ids cost one fetch
- **WHEN** 100 tokens for provider `a`, each naming a different random key id, arrive within 10 seconds while provider `a`'s key set is cached
- **THEN** at most one key-set fetch is sent to provider `a`
- **AND** every token is refused as invalid, not as a provider failure

#### Scenario: Cooldown is per provider
- **WHEN** provider `a` is inside its cooldown and a token for provider `b` names a key id missing from `b`'s cached key set
- **THEN** provider `b`'s key set is refetched

#### Scenario: Consumer cooldown
- **WHEN** the cooldown is configured as zero
- **THEN** construction fails with a configuration error

### Requirement: Authorization always uses PKCE, state and nonce
Starting a login for a registered provider SHALL generate a fresh state, a fresh nonce and a fresh PKCE code verifier from a cryptographically secure source, each carrying at least 256 bits of entropy. The redirect to the provider SHALL carry the client id, the configured redirect URL, the requested scopes (`openid`, `profile` and `email` by default, replaceable per provider), the state, the nonce and an S256 code challenge. The verifier SHALL never be sent to the authorization endpoint, and the `plain` challenge method SHALL never be used. The flow SHALL be stored with an expiry of 10 minutes by default, replaceable by an option. The browser SHALL receive only an opaque flow handle, in a cookie that is `HttpOnly`, `Secure`, `SameSite=Lax` and scoped to the callback path, and whose lifetime is the flow's remaining lifetime rounded up to whole seconds, and at least one second. The redirect SHALL carry `Referrer-Policy: no-referrer`. A request for an unregistered provider SHALL be answered as not found without creating a flow.

#### Scenario: Authorization redirect
- **WHEN** a browser starts a login for provider `corp`
- **THEN** it is redirected to `corp`'s authorization endpoint with `response_type=code`, `code_challenge_method=S256`, a state, a nonce and a code challenge
- **AND** it receives a flow cookie that is `HttpOnly`, `Secure` and `SameSite=Lax`

#### Scenario: Fresh values per attempt
- **WHEN** the same browser starts two logins for `corp`
- **THEN** the two redirects carry different states, nonces and code challenges

#### Scenario: Unknown provider
- **WHEN** a browser starts a login for provider `nope`, which is not registered
- **THEN** the response is not found and no flow is stored

#### Scenario: Consumer scopes
- **WHEN** provider `corp` is configured with scopes `openid` and `groups`
- **THEN** the authorization redirect requests exactly `openid groups`

### Requirement: A flow is completed only by a caller who knows its provider and state
A flow store SHALL provide an operation that completes a flow given its handle, provider and state. Existence, the provider binding, the state binding, not having been completed, and not having expired SHALL be decided in one indivisible operation. At most one completion of a flow SHALL ever succeed. A completion that fails any condition SHALL leave the flow exactly as it was. An unknown handle, a wrong provider, a wrong or empty state, an expired flow and a completed flow SHALL all be refused with the same outcome. State comparisons made in process memory SHALL take constant time. The flow store SHALL provide deletion of expired flows. Deleting expired flows with a zero cutoff time SHALL be refused with an error and SHALL delete nothing. The in-memory flow store SHALL be the default. It SHALL remove expired flows without a background goroutine, and SHALL refuse new flows with an error once it holds its configured maximum of unexpired flows, 100,000 by default. Any implementation of the flow store contract SHALL be usable in its place.

#### Scenario: Forged callback does not spend the victim's flow
- **WHEN** a victim's browser carries a live flow cookie and is sent to the callback with an attacker's code and state `attacker`
- **THEN** the callback is refused as an authentication failure
- **AND** the victim's genuine callback with the real state still completes

#### Scenario: Racing callbacks
- **WHEN** 8 callbacks present the same handle, provider and correct state at the same time
- **THEN** exactly one completes the flow
- **AND** the other 7 are refused with the same outcome as an unknown handle

#### Scenario: Wrong provider
- **WHEN** a flow started for provider `a` is completed through the callback path of provider `b`
- **THEN** the completion is refused
- **AND** the flow remains completable through provider `a`

#### Scenario: Zero purge cutoff
- **WHEN** expired flows are deleted with a zero cutoff time
- **THEN** an error is returned and every flow remains completable

#### Scenario: Consumer flow store
- **WHEN** the login is configured with a consumer's flow store
- **THEN** every flow is begun and completed through that store

### Requirement: A provider error redirect cannot cancel someone else's login
When the callback receives an authorization error from the provider instead of a code, the library SHALL end the flow only when the response passes the issuer check and the echoed state completes it, as for a code. Only then SHALL it clear the flow cookie. A callback carrying an error that fails the issuer check, or a state that does not complete the flow, SHALL change nothing and SHALL leave the cookie in place. The provider's error text SHALL be logged only after the flow has been completed, and SHALL never be returned to the caller. The response SHALL be an authentication failure, unless the completed flow belongs to a parked request, which is answered as a refused login for it. When the issuer check cannot be made because the provider's metadata is unavailable or its issuer-response flag is not a boolean, the callback SHALL fail as an outage instead, and the flow and its cookie SHALL stay in place.

#### Scenario: Forged error link
- **WHEN** a victim with a live flow cookie follows a link to the callback carrying `error=access_denied` and no valid state
- **THEN** the response is an authentication failure
- **AND** no cookie-clearing header is sent
- **AND** the victim's genuine callback still completes

#### Scenario: Genuine denial at the provider
- **WHEN** the provider redirects back with `error=access_denied`, the flow's real state, and an `iss` that passes the issuer check
- **THEN** the flow is ended and the flow cookie is cleared

#### Scenario: Denial without iss from an advertising provider
- **WHEN** a provider whose discovery advertises the parameter redirects back with `error=access_denied` and the flow's real state, but no `iss`
- **THEN** the response is an authentication failure, the flow is not ended, and no cookie-clearing header is sent

#### Scenario: Denial during a metadata outage
- **WHEN** provider `a`'s metadata is not cached and its discovery is unreachable, and its callback carries `error=access_denied`, the flow's real state and no `iss`
- **THEN** the callback fails as an outage, not an authentication failure, and the flow and its cookie stay in place

### Requirement: The code exchange authenticates the client and hides provider detail
After completing the flow, the library SHALL exchange the authorization code at the provider's token endpoint. The exchange SHALL carry the flow's PKCE verifier and the configured redirect URL. It SHALL authenticate the client with the client id and secret in the request body by default, or with HTTP Basic client credentials when the provider is configured for that method. The request SHALL be sent through the confined client's form POST, so the rule that no request body is replayed to another origin covers it. A provider error response, a malformed response or a response without an ID token SHALL fail the login as a provider failure. The provider's response body SHALL be logged at most in bounded form and SHALL never be returned to the caller. The provider's refresh token SHALL be discarded. The provider's access token SHALL be kept only in memory, for the callback that received it, and offered only as the upstream access of the requirement that upstream access reaches only a broker that asks for it; the library SHALL keep no reference to it once that callback returns.

#### Scenario: Default client authentication
- **WHEN** a code is exchanged for provider `corp` with no client authentication method configured
- **THEN** the token request carries `client_id` and `client_secret` as form fields and no authorization header
- **AND** it carries the code verifier

#### Scenario: Consumer selects HTTP Basic
- **WHEN** provider `corp` is configured for HTTP Basic client authentication
- **THEN** the token request carries the client id and secret in an HTTP Basic authorization header and no `client_secret` form field

#### Scenario: Provider rejects the code
- **WHEN** the token endpoint answers `invalid_grant` with a description
- **THEN** the login fails as a provider failure
- **AND** the description does not appear in the response to the browser

#### Scenario: Access token outlives no callback
- **WHEN** a callback receives a token response carrying an access token and a refresh token, and completes
- **THEN** neither token is stored in the flow, handoff or session records, nor carried in the callback result

### Requirement: ID tokens are verified strictly
An ID token SHALL be accepted only when all of the following hold:
- it is a signed token whose algorithm is in the provider's accepted set (`RS256` by default, replaceable per provider) and never `none`;
- for an asymmetric algorithm, it names a key id and its signature verifies against that key in the provider's key set; for a symmetric algorithm the provider explicitly accepts, its signature verifies against the client secret;
- when it carries an authorized party, that party is a string equal to the client id;
- its issuer equals the configured issuer exactly;
- its audience contains the client id, and when it names more than one audience, its authorized party equals the client id;
- it carries an expiry that has not passed, and its issued-at and not-before times are acceptable, each within a clock leeway of 60 seconds by default, replaceable by an option;
- its nonce equals the flow's nonce;
- its subject is present and non-empty.

Every verification failure SHALL be reported as one invalid-token outcome, with the specific cause available only to logs. A key set that could not be retrieved SHALL be reported as a provider failure, not as an invalid token.

#### Scenario: Wrong audience
- **WHEN** an otherwise valid ID token's audience is `other-client`
- **THEN** the login fails with the invalid-token outcome

#### Scenario: Nonce replay
- **WHEN** an ID token carrying a valid signature and the nonce of an earlier flow is returned for a new flow
- **THEN** the login fails with the invalid-token outcome

#### Scenario: Missing expiry
- **WHEN** an otherwise valid ID token carries no expiry
- **THEN** the login fails with the invalid-token outcome

#### Scenario: Multiple audiences without authorized party
- **WHEN** an ID token's audience is `client-a` and `client-b` and it names no authorized party
- **THEN** the login fails with the invalid-token outcome

#### Scenario: Consumer algorithm set
- **WHEN** provider `corp` is configured to accept only `ES256` and returns a token signed with `RS256`
- **THEN** the login fails with the invalid-token outcome

### Requirement: The callback conveys the login by a short-lived single-use code
After the ID token is verified and the external identity resolves to an internal user, the callback SHALL NOT create a session and SHALL issue a handoff code, except under the requirement that a federated sign-in started from the provider's login page completes on the server. It SHALL issue the handoff code and redirect the browser to the post-login destination, with the code as a query parameter. The code SHALL:
- be drawn from a cryptographically secure source with at least 256 bits of secret entropy;
- be stored only as a digest of its secret;
- carry the user reference of the resolved user, the provider name, the verified issuer, the provider session id (which may be empty), the raw ID token, and the `amr` values (in order, without duplicates) and `acr` the verified ID token asserted, each of which may be empty;
- expire 60 seconds after issue.

The handoff store SHALL refuse to delete expired codes with a zero cutoff time. The expiry SHALL NOT be configurable: the code travels in a URL and a refused code stays live until it expires, so widening the window is a security decision, and the documentation SHALL say so. The redirect SHALL carry `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and SHALL clear the flow cookie. The code, the ID token and the claims SHALL never be written to a log by the library. The documentation SHALL state that a code travels in a URL and can be recorded by browser history and intermediaries until it expires or is spent.

#### Scenario: Successful callback
- **WHEN** a callback completes the flow, verifies the ID token and resolves user `u-1`
- **THEN** the browser is redirected to the destination with a `handoff` query parameter
- **AND** the response carries `Referrer-Policy: no-referrer` and `Cache-Control: no-store`
- **AND** no session exists yet for `u-1`

#### Scenario: Asserted assurance travels with the code
- **WHEN** a callback verifies an ID token asserting `amr` `["pwd","mfa","mfa"]` and `acr` `urn:corp:loa:2` and issues a code
- **THEN** the stored record carries `amr` `["pwd","mfa"]` and `acr` `urn:corp:loa:2`

#### Scenario: Digest at rest
- **WHEN** a handoff code is issued and its stored record is read
- **THEN** the record does not contain the code's secret

#### Scenario: Zero purge cutoff for handoff codes
- **WHEN** expired handoff codes are deleted with a zero cutoff time
- **THEN** an error is returned and every unexpired code remains redeemable

#### Scenario: Expired at the deadline
- **WHEN** a code issued at 10:00:00 is redeemed at 10:01:00
- **THEN** redemption is refused with the invalid-handoff outcome

### Requirement: The post-login destination is allowlisted
The destination requested when a login starts SHALL be recorded untrusted, and SHALL be used only when it exactly matches an entry of the redirect allowlist. Otherwise the destination SHALL be `/`. A requested destination longer than 2048 bytes SHALL NOT be recorded, and the login SHALL proceed as if none was requested, because no allowlist entry can be that long. The allowlist SHALL be empty by default. Each entry, and each origin the consumer declares, SHALL be validated at construction by the rules of the `outbound-http-confinement` capability's requirement that browser redirect targets are host-relative or declared; an invalid entry or origin SHALL fail construction. An allowlist entry longer than 2048 bytes SHALL fail construction. The destination SHALL be checked again against the allowlist when it is used. The OIDC allowlist SHALL be configured separately from any other flow's. The one exception is server-side completion of a federated provider sign-in: with it enabled, a destination that is the provider's login URL carrying only a parked request's handle SHALL be used without an allowlist entry, under the requirement that logins not tied to a parked request keep their conveyance.

#### Scenario: Unlisted destination
- **WHEN** a login starts with destination `https://evil.example/` and completes
- **THEN** the redirect goes to `/` with the handoff code

#### Scenario: Scheme-relative entry
- **WHEN** the allowlist contains `//evil.example/app`
- **THEN** construction fails with a configuration error

#### Scenario: Consumer declares an origin
- **WHEN** the consumer declares origin `https://app.example` and allowlists `https://app.example/welcome`, and a login starts with that destination
- **THEN** the redirect goes to `https://app.example/welcome` with the handoff code

#### Scenario: Absolute entry on an undeclared origin
- **WHEN** the allowlist contains `https://partner.example/landing` and no origin is declared
- **THEN** construction fails with a configuration error

#### Scenario: Over-long destination
- **WHEN** a login starts with a destination of 1 MiB
- **THEN** the flow records no destination, and the completed login redirects to `/`

#### Scenario: Provider login page with completion enabled
- **WHEN** server-side completion is enabled, the allowlist is empty, and a login starts with destination `<login URL>?req=h-1`
- **THEN** that destination is honoured by completion or by its handoff fallback, and is never replaced by `/`, including in the answer to the handoff code's redemption

### Requirement: A consumer can replace the callback's conveyance
A consumer SHALL be able to supply a callback success handler. When one is supplied, it SHALL be called after the flow is completed, the ID token is verified and the identity is resolved, with the resolved principal, the provider session details, the asserted `amr` and `acr`, and the validated destination. No handoff code SHALL then be issued. Everything before that point SHALL still be performed by the library. The documentation SHALL state that a handler which creates a session itself must record the asserted values on it, or the session carries no assurance and required users are challenged or refused.

#### Scenario: Consumer conveys the login itself
- **WHEN** a callback success handler is configured and a callback succeeds for user `u-1`
- **THEN** the handler receives the principal for `u-1` and the verified issuer
- **AND** no handoff code is stored

#### Scenario: Handler receives the asserted assurance
- **WHEN** a callback success handler is configured and the verified ID token asserts `amr` `["mfa"]`
- **THEN** the handler receives `amr` `["mfa"]`

### Requirement: Handoff redemption is check-then-consume
The handoff redemption endpoint SHALL accept the code only in the body of a POST request, and SHALL ignore a code in the query string. Redemption SHALL proceed in this order:
1. validate the code: it is well formed, its record exists, its secret matches in constant time, it has not expired, and the request proves the binding the record carries, by the binding cookie or by the handoff verifier, compared in constant time;
2. resolve the account by the recorded user reference through the user loader, and refuse it unless the loaded details carry exactly that reference and the user is enabled;
3. run the refusal checks, including the post-authentication policy evaluation from the `security-policy` capability, with the assurance the record carries;
4. build the session and issue its credential, through the login completion step of the `http-security-chain` capability;
5. consume the code in one atomic operation, last, and only then store the session and hand out its credential.

An already-consumed record MAY be rejected before step 2, but that rejection SHALL NOT be what guarantees single use; only the atomic consume SHALL decide. A refusal or failure at step 1's binding check, or at step 2, 3 or 4, SHALL leave the code redeemable until it expires. Step 5 SHALL refuse a code whose expiry has passed by then, even if it was valid at step 1, and SHALL leave it unspent. A losing redemption of a race SHALL discard its credential, and its session SHALL never be stored. Issuing the credential writes no state, so the refusal checks' documentation SHALL state that the library may issue a credential, which it discards on a lost race, between the checks and the consume. Refusal checks SHALL be documented as required to be side-effect free, because racing redemptions of one code can each run them. The login completion step SHALL reuse the post-authentication decision made at step 3, rather than evaluating the post-authentication policies again after the code is consumed, so a policy lookup failure never spends the code.

#### Scenario: Racing redemptions
- **WHEN** 8 requests redeem the same valid code at the same time, each proving the code's binding
- **THEN** exactly one creates a session
- **AND** the other 7 receive the invalid-handoff outcome

#### Scenario: Code in the query string
- **WHEN** a POST to the redemption endpoint carries the code only in its query string
- **THEN** redemption is refused with the invalid-handoff outcome

#### Scenario: A policy lookup failure does not spend the code
- **WHEN** a required user's code carries no accepted assurance, the MFA requirement policy's enrolment lookup fails while the code is redeemed, and the code is redeemed again after the lookup recovers
- **THEN** the first redemption is refused and creates no session
- **AND** the second redemption completes

#### Scenario: Credential cannot be issued
- **WHEN** a valid code passes every check, the key source fails when the credential is issued, and the code is redeemed again after the key source recovers and before it expires
- **THEN** the first redemption fails as a dependency failure, not with the invalid-handoff outcome, and creates no session
- **AND** the second redemption succeeds

#### Scenario: A code that expires while its credential is issued
- **WHEN** a handoff code valid for 60 seconds passes every check at 59 seconds, and issuing its credential takes 2 seconds
- **THEN** the redemption fails with the invalid-handoff outcome, creates no session, and the code is not spent

#### Scenario: A missing binding leaves the code redeemable by its own client
- **WHEN** a valid code is posted by a client that does not hold its binding, and then by the client that started the login, before the code expires
- **THEN** the first redemption fails with the invalid-handoff outcome and creates no session
- **AND** the second redemption creates a session

### Requirement: Handoff redemption failures reveal nothing about the cause
Redemption SHALL fail with the same invalid-handoff outcome for:
- an unknown, malformed, wrong-secret, expired or already-consumed code;
- an account that is missing, disabled, or whose loaded reference differs from the recorded one;
- a failure of the handoff store or the user loader, including a failure of the consume.

Policy denials, consumer check errors and a failure to issue the credential SHALL be the only redemption errors that are not the invalid-handoff outcome. A failure to issue the credential is a dependency failure: it SHALL be returned with fixed library text that keeps its cause reachable, and SHALL leave the code redeemable. The cause SHALL be available only to logs, at error level for a store or loader failure. No error or log record SHALL contain the code.

#### Scenario: Disabled user and wrong secret look alike
- **WHEN** a code for a disabled user and a code with a wrong secret are redeemed
- **THEN** both fail with the same invalid-handoff outcome

#### Scenario: Transient loader failure keeps the code
- **WHEN** a valid code is redeemed while the user loader is failing, and the same code is redeemed again after the loader recovers and before the code expires
- **THEN** the first redemption fails with the invalid-handoff outcome, creates no session and logs the failure at error level
- **AND** the second redemption succeeds

#### Scenario: Reference mismatch
- **WHEN** a code recorded for user reference `u-1` is redeemed and the loader returns details for `u-2`
- **THEN** redemption fails with the invalid-handoff outcome
- **AND** the code is not consumed

#### Scenario: Consume fails
- **WHEN** a valid code passes every check but the store fails while consuming it
- **THEN** redemption fails with the invalid-handoff outcome
- **AND** no session is created and no access token is handed out

### Requirement: Policy decisions at redemption cannot be lost
When the post-authentication policy evaluation denies a redemption, redemption SHALL refuse without consuming the code. It SHALL return the policy's reason, or a policy-denied error when the policy gave no reason. A deny SHALL never result in a session. When the evaluation challenges, the code SHALL be consumed and a session SHALL be created pending that challenge, as the `sessions` and `security-policy` capabilities define. When the redemption operation is replaced by a consumer implementation, the endpoint SHALL refuse with the policy-denied error, and create no session, whenever the implementation reports success but:
- the policy evaluation never ran; or
- the evaluation denied; or
- the implementation returns a user other than the one the evaluation decided on: a different user reference, or a password-change time not equal to the one the evaluation saw; or
- the implementation returns provider assurance other than the evaluation saw: a different provider, issuer, `amr` (in content or order) or `acr`.

#### Scenario: Deny with no reason
- **WHEN** a consumer policy denies a redemption without giving a reason
- **THEN** redemption fails with the policy-denied error
- **AND** no session is created
- **AND** the same code redeems successfully once the policy allows, before it expires

#### Scenario: Challenge redeems
- **WHEN** a code whose ID token asserted no `amr` is redeemed for a user who is required to use MFA and enrolled on TOTP
- **THEN** the code is consumed and a session is created pending the MFA challenge
- **AND** the response is the challenge outcome

#### Scenario: Implementation skips the checks
- **WHEN** a consumer redemption implementation returns success without running the refusal checks
- **THEN** the endpoint refuses with the policy-denied error and creates no session

#### Scenario: Implementation reports assurance the checks never saw
- **WHEN** a consumer redemption implementation returns success with `amr` `["mfa"]` for a code whose record, as handed to the refusal checks, asserted no `amr`
- **THEN** the endpoint refuses with the policy-denied error and creates no session

#### Scenario: Implementation discards a deny
- **WHEN** a consumer redemption implementation runs the refusal checks, receives a deny, ignores it and returns success
- **THEN** the endpoint refuses with the policy-denied error and creates no session

#### Scenario: Implementation returns another user
- **WHEN** a consumer redemption implementation runs the refusal checks for user `u-1` and returns success for user `u-2`
- **THEN** the endpoint refuses with the policy-denied error and creates no session

#### Scenario: Implementation returns the same user reloaded
- **WHEN** a consumer redemption implementation runs the refusal checks for `u-1` and returns success for `u-1` reloaded, with the same password-change instant in another time zone
- **THEN** the redemption completes as the evaluation decided

### Requirement: Refused redemptions count against the per-source limit by default
The redemption endpoint SHALL check the request's source with a per-source guard from the `rate-limiting` capability, through the chain's source throttle step, before redeeming. A throttled or unattributable source SHALL be refused with the invalid-handoff outcome without redeeming, and the refusal SHALL NOT spend the code. The guard SHALL use a limiter dedicated to handoff redemption unless the consumer shares one on purpose.

By default, the endpoint SHALL record a failure for the source whenever redemption fails, including a policy denial or consumer check refusal of a valid code, and including a store or loader failure. A consumer SHALL be able to choose not to record policy denials and consumer check refusals. Every other redemption failure SHALL still be recorded.

The default limit SHALL be 10 failures per source in 5 minutes, replaceable by options. A consumer SHALL be able to replace the limiter. A nil limiter SHALL fail construction with a configuration error.

#### Scenario: Replaying a denied code
- **WHEN** a code is denied by policy 10 times from `203.0.113.7` within 5 minutes and redeemed an 11th time from that source
- **THEN** the 11th request is refused with the invalid-handoff outcome without redeeming
- **AND** the code is not consumed

#### Scenario: Consumer opts out of counting refusals
- **WHEN** counting refusals of valid codes is turned off and a code is denied by policy 10 times from one source within 5 minutes
- **THEN** an 11th redemption from that source is evaluated, not throttled

#### Scenario: Guessing still counts
- **WHEN** counting refusals of valid codes is turned off and 10 wrong codes are presented from one source within 5 minutes
- **THEN** an 11th redemption from that source is refused with the invalid-handoff outcome without redeeming

### Requirement: A successful redemption establishes a federated session
A redemption that consumes the code SHALL complete the login through the login completion step of the `http-security-chain` capability, as every other first factor does. The session SHALL record the OIDC first-factor kind, together with the provider name, verified issuer, provider session id, ID token, and asserted `amr` and `acr` carried by the code, all in the write that creates the session. The session SHALL be created for the principal built from the resolved account's stored details, so that it holds only the user's stored roles. An access token SHALL be issued for it through the `token-issuance` capability before the code is consumed, and the session SHALL be stored only after the code is consumed. The response SHALL be the JSON body form login answers with, plus the destination re-validated against the redirect allowlist as `next`, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. A consumer who needs a different response replaces the conveyance with a callback success handler.

#### Scenario: Session carries the federation fields
- **WHEN** a code issued for user `u-1`, issuer `https://idp.example` and provider session `sid-9` is redeemed
- **THEN** the created session records the OIDC first factor, issuer `https://idp.example` and provider session `sid-9`

#### Scenario: Session carries the asserted assurance
- **WHEN** a code carrying `amr` `["mfa"]` and `acr` `urn:corp:loa:2` is redeemed
- **THEN** the created session records `amr` `["mfa"]` and `acr` `urn:corp:loa:2`
- **AND** its second-factor state is not satisfied

#### Scenario: Response body
- **WHEN** a code is redeemed with destination `/welcome`, which is allowlisted
- **THEN** the response body carries `access_token`, `valid_until` and `next` equal to `/welcome`, in the same form a form login's body carries its token
- **AND** the response carries `Cache-Control: no-store`

### Requirement: Endpoints fail in a way that separates bad input from outages
An invalid flow, a provider error redirect, an issuer mismatch, a missing issuer, an invalid ID token, an unlinked identity, a refused provisioning and an invalid handoff SHALL be reported as authentication failures, each identifiable both as its own error and as the authentication-failed refusal of the `http-error-propagation` capability. A provider that cannot be reached, a failed key-set retrieval, and a store or loader outage in the callback SHALL be reported as errors that are not authentication failures, so that they map to a server-error status. A handoff redemption outage is the exception: it is the invalid-handoff outcome, as the redemption requirements state. A request to an OIDC path for an unregistered provider SHALL be refused with an unknown-provider error, which maps to not found. Refusal log records SHALL be sampled through the `log-sampling` capability with a reporter configured, and SHALL NOT contain codes, secrets, tokens, issuer values or claim values.

#### Scenario: Provider outage is not a bad login
- **WHEN** a callback's code exchange fails because the token endpoint is unreachable
- **THEN** the error is not an authentication failure

#### Scenario: Unlinked identity
- **WHEN** a callback verifies an ID token for an identity with no link while just-in-time provisioning is off
- **THEN** the error is an authentication failure and maps to 401

#### Scenario: Issuer mismatch
- **WHEN** a callback carries an `iss` that is not the provider's issuer
- **THEN** the error is the issuer-mismatch error, is an authentication failure, and maps to 401

#### Scenario: Unknown provider path
- **WHEN** a browser requests the authorize path for provider `nope`, which is not registered
- **THEN** the error is the unknown-provider error and maps to 404

#### Scenario: Every adapter answers alike
- **WHEN** the same authorize, callback, redemption and back-channel requests are sent through the `net/http` chain and through each framework adapter
- **THEN** every adapter produces the same status, headers and body

### Requirement: OIDC wiring mistakes fail at construction
Constructing OIDC login SHALL fail with a configuration error when:
- no provider is registered;
- any duration option is zero or negative, except the clock-skew leeway, for which zero means no leeway and only a negative value fails;
- just-in-time provisioning or role derivation is configured for a provider name that is not registered;
- an assurance configuration is given for a provider name that is not registered, contains an empty value in any of its sets, requests an `acr` value that contains whitespace, or names a match mode the library does not define.

Assembling a chain with OIDC login SHALL fail with a configuration error when one of the authorize, callback, redemption and back-channel logout paths collides with another of them or with another endpoint the chain answers, as the chain-wide collision requirement of `http-security-chain` judges.

Assembling a chain with OIDC login SHALL fail with a configuration error when an MFA policy that decides federated logins on provider assurance has no source of assurance wired to it.

#### Scenario: Colliding paths
- **WHEN** the redemption path is configured equal to the callback path
- **THEN** chain assembly fails with a configuration error naming both paths

#### Scenario: Option for an unknown provider
- **WHEN** just-in-time provisioning is enabled for provider `corpp` while only `corp` is registered
- **THEN** construction fails with a configuration error naming `corpp`

#### Scenario: Assurance for an unknown provider
- **WHEN** an assurance configuration is given for provider `corpp` while only `corp` is registered
- **THEN** construction fails with a configuration error naming `corpp`

#### Scenario: Empty accepted value
- **WHEN** provider `corp` is configured to accept the `amr` values `mfa` and the empty string
- **THEN** construction fails with a configuration error

#### Scenario: Requested acr value with whitespace
- **WHEN** provider `corp` is configured to request the `acr` value `urn:corp:loa 2`
- **THEN** construction fails with a configuration error, because `acr_values` separates values by spaces and the value would be sent as two

#### Scenario: Requirement policy without an assurance source
- **WHEN** a chain enables OIDC login and registers the MFA requirement policy in the default mode without wiring an assurance source to it
- **THEN** chain assembly fails with a configuration error

### Requirement: OIDC components flush their refusal logs
The OIDC login manager, the handoff manager and the identity broker SHALL each expose a flush that reports every pending suppressed count of their refusal-log samplers to the configured reporter. Flushing the login manager SHALL also flush the broker it was given, when that broker can flush. A flush SHALL write nothing else and SHALL leave the component usable.

#### Scenario: Handoff redemption flood flushed at shutdown
- **WHEN** the handoff manager has suppressed 30 refusal records in the current window and is flushed
- **THEN** its reporter receives the pending count of 30

#### Scenario: Manager flushes its broker
- **WHEN** a login manager built with a broker that has suppressed provisioning refusals is flushed
- **THEN** the broker's reporter receives its pending count

### Requirement: Each provider has an assurance configuration with a safe default
Each registered provider SHALL have an assurance configuration made of a set of accepted authentication method references (`amr`), a set of accepted authentication context class references (`acr`), a set of `acr` values to request, and a match mode. A provider with no configuration SHALL accept the `amr` value `mfa` only, accept no `acr`, request none, and match any. A consumer SHALL be able to replace a provider's whole configuration.

#### Scenario: Default accepts only mfa
- **WHEN** provider `corp` has no assurance configuration and a verified ID token asserts `amr` `["pwd","otp"]`
- **THEN** assurance for that login is not met

#### Scenario: Default with mfa asserted
- **WHEN** provider `corp` has no assurance configuration and a verified ID token asserts `amr` `["pwd","mfa"]`
- **THEN** assurance for that login is met

#### Scenario: Consumer accepts an acr
- **WHEN** provider `corp` is configured to accept the `acr` value `urn:corp:loa:2` and no `amr`, and a verified ID token asserts that `acr` and no `amr`
- **THEN** assurance for that login is met

#### Scenario: Values match exactly
- **WHEN** provider `corp` accepts the `amr` value `mfa` and a verified ID token asserts `amr` `["MFA"]`
- **THEN** assurance for that login is not met

#### Scenario: Match all
- **WHEN** provider `corp` accepts the `amr` value `mfa` and the `acr` value `gold` with the match-all mode, and a verified ID token asserts `amr` `["mfa"]` and `acr` `silver`
- **THEN** assurance for that login is not met

#### Scenario: Configured with nothing accepted
- **WHEN** provider `corp` is configured with empty accepted sets and a verified ID token asserts `amr` `["mfa"]`
- **THEN** assurance for that login is not met

### Requirement: Assurance is read only from the verified ID token
Assurance SHALL be decided only from the `amr` and `acr` claims of an ID token that passed every verification check. No value from a UserInfo response, an access token, a request parameter, a consumer broker, or a redemption request SHALL be considered. An absent `amr`, an empty `amr`, an `amr` that is not an array of strings, an `acr` that is not a non-empty string, and an `amr` element or `acr` that holds a NUL byte or invalid UTF-8 SHALL each mean nothing was asserted. A malformed claim SHALL NOT make the token invalid; it SHALL write a sampled warning naming the provider and the claim name, never its value.

#### Scenario: Unstorable claim value
- **WHEN** a verified ID token from provider `corp` carries `amr` `["mfa\u0000x"]`
- **THEN** the login proceeds with assurance not asserted, and a sampled warning names `corp` and `amr`

#### Scenario: No amr claim
- **WHEN** a verified ID token from provider `corp` carries no `amr` claim
- **THEN** the login proceeds with assurance not asserted

#### Scenario: Malformed amr
- **WHEN** a verified ID token from provider `corp` carries `amr` as the string `"mfa"` rather than an array
- **THEN** the login proceeds with assurance not asserted
- **AND** a warning naming `corp` and `amr`, and not containing `mfa`, is written through the sampler

#### Scenario: Value presented at redemption is ignored
- **WHEN** a handoff code issued for a login whose ID token asserted no `amr` is redeemed with a request body that also carries `"amr": ["mfa"]`
- **THEN** the redemption is evaluated with assurance not asserted

### Requirement: Requested acr values are sent but never trusted
When a provider's configuration lists `acr` values to request, the authorization redirect SHALL carry them as the space-separated `acr_values` parameter, in the configured order. With none configured, the redirect SHALL carry no `acr_values` parameter. Requesting an `acr` SHALL NOT itself count as evidence: only the returned ID token's `acr` SHALL be matched.

#### Scenario: Requested values on the redirect
- **WHEN** provider `corp` is configured to request `urn:corp:loa:2` and `urn:corp:loa:3` and a browser starts a login
- **THEN** the authorization redirect carries `acr_values=urn:corp:loa:2 urn:corp:loa:3`

#### Scenario: Provider ignores the request
- **WHEN** provider `corp` requests and accepts `urn:corp:loa:2`, and the returned ID token asserts `acr` `urn:corp:loa:1`
- **THEN** assurance for that login is not met

#### Scenario: Nothing requested by default
- **WHEN** provider `corp` has no assurance configuration and a browser starts a login
- **THEN** the authorization redirect carries no `acr_values` parameter

### Requirement: A consumer can replace the assurance decision
A consumer SHALL be able to supply an assurance evaluator that replaces the matching of asserted values against the provider's configuration. It SHALL receive the user reference, the provider name, the verified issuer and the asserted `amr` and `acr`, never the raw token, and SHALL answer met, not met, or an error. An error SHALL fail closed: the MFA policies SHALL deny with it as the reason. The library SHALL still own claim extraction, so the evaluator SHALL NOT widen the source of assurance.

#### Scenario: Per-user rule
- **WHEN** a consumer evaluator answers not met for administrator `u-1` unless `amr` contains `hwk`, and `u-1` logs in through `corp` with `amr` `["mfa","otp"]`
- **THEN** assurance for that login is not met

#### Scenario: Evaluator failure denies
- **WHEN** the consumer evaluator returns an error during the redemption of a required user's valid code
- **THEN** redemption is refused with that error as the reason
- **AND** the code is not consumed

### Requirement: The clock-skew leeway is bounded
Construction SHALL fail with a configuration error when the clock-skew leeway is longer than 5 minutes, because a longer leeway accepts tokens expired by that much.

#### Scenario: Leeway of an hour
- **WHEN** the OIDC manager is configured with a one-hour clock-skew leeway
- **THEN** construction fails with a configuration error

#### Scenario: Consumer leeway within the bound
- **WHEN** the OIDC manager is configured with a 2-minute clock-skew leeway
- **THEN** construction succeeds and tokens are judged with that leeway

### Requirement: A provider's redirect URL must reach the callback path
Assembling a chain with OIDC login SHALL fail with a configuration error when a registered provider's redirect URL has a path that, decoded, does not end with the chain's callback path, after the base path is applied, followed by that provider's name. The error SHALL name the provider, its redirect path and the expected callback path. The consumer SHALL be able to waive this check, for a proxy that rewrites paths beyond removing a prefix.

#### Scenario: Matching redirect URL
- **WHEN** provider `corp` is registered with the redirect URL `https://app.example.com/sso/callback/corp` and the chain has no base path
- **THEN** the chain is assembled

#### Scenario: Base path not reflected in the redirect URL
- **WHEN** provider `corp` keeps the redirect URL `https://app.example.com/sso/callback/corp` and the chain has the base path `/auth`
- **THEN** assembly fails with a configuration error naming `corp`, the path `/sso/callback/corp` and the expected `/auth/sso/callback/corp`

#### Scenario: Callback path moved without the redirect URL
- **WHEN** the consumer sets the callback path to `/federation/callback/` and provider `corp` keeps a redirect URL ending in `/sso/callback/corp`
- **THEN** assembly fails with a configuration error naming `corp`

#### Scenario: Proxy that removes a prefix
- **WHEN** provider `corp` is registered with the redirect URL `https://example.com/public/sso/callback/corp`, a proxy removes `/public` before requests reach the chain, and the chain has no base path
- **THEN** the chain is assembled, because the redirect path ends with `/sso/callback/corp`

#### Scenario: Percent-encoded redirect path
- **WHEN** provider `corp` is registered with the redirect URL `https://app.example.com/sso/callback/%63orp` and the chain has no base path
- **THEN** the chain is assembled, because the decoded path ends with `/sso/callback/corp`

#### Scenario: Consumer waives the check
- **WHEN** the consumer waives the redirect path check and provider `corp` is registered with the redirect URL `https://example.com/cb?p=corp`
- **THEN** the chain is assembled

### Requirement: Upstream access reaches only a broker that asks for it
The callback SHALL offer the upstream access, holding the provider's access token, to a broker that declares it accepts upstream access, and SHALL call any other broker exactly as before. The upstream access SHALL print, format and log as a fixed redacted text under every verb, also when it is a field of a consumer's struct, exported or not. The library SHALL never write the access token to a log, an event, an error, a record or a response.

#### Scenario: Broker that does not ask
- **WHEN** the consumer's broker does not declare that it accepts upstream access
- **THEN** it is called with the verified identity alone, as without this change

#### Scenario: Broker that asks
- **WHEN** the consumer's broker declares that it accepts upstream access and a callback succeeds
- **THEN** the broker receives the verified identity and upstream access holding the token response's access token

#### Scenario: Redacted when printed
- **WHEN** upstream access is formatted with `%v`, `%+v` or `%#v`, logged as an attribute, or printed as an exported or unexported field of a consumer's struct
- **THEN** the output does not contain the access token

#### Scenario: Token response without an access token
- **WHEN** the token response carries an ID token and no access token
- **THEN** the login proceeds, and the upstream access reports that no access token is available

### Requirement: Upstream access is offered per provider
A broker that accepts upstream access SHALL name the providers it accepts it for, and the callback SHALL call it identity-only, as before this change, for any other provider. The library's broker SHALL accept upstream access only for providers with a sign-in hook, so a consumer's broker that wraps it keeps its own identity-only behaviour on every other provider.

#### Scenario: Broker that asks for other providers only
- **WHEN** the consumer's broker accepts upstream access for `corp` only, and a callback through `partner` succeeds
- **THEN** the broker is called with the verified identity alone, as without this change

#### Scenario: Wrapper of the library broker
- **WHEN** the consumer's broker embeds the library broker, overrides the identity-only call to refuse some identities, and a callback through a provider without a sign-in hook succeeds
- **THEN** the consumer's override runs and its refusal is the login's outcome

### Requirement: UserInfo is fetched through the confined client and bound to the ID token's subject
The upstream access SHALL fetch the provider's UserInfo by a GET carrying the access token as a bearer credential, through the confined client and its response size bound. It SHALL return the JSON object's members unchanged. It SHALL fail with a UserInfo failure when no endpoint is known, no access token is held, or the answer is not 200, not a JSON object, or has no `sub` or another `sub` than the ID token's.

#### Scenario: UserInfo returned
- **WHEN** UserInfo answers 200 with `{"sub":"s-1","email":"a@corp.example","password":"…"}` and the ID token's subject is `s-1`
- **THEN** the fetch returns those members unchanged

#### Scenario: Subject mismatch
- **WHEN** UserInfo answers with `sub` `s-2` and the ID token's subject is `s-1`
- **THEN** the fetch fails with the UserInfo failure and returns no members

#### Scenario: Provider refuses the token
- **WHEN** UserInfo answers 401
- **THEN** the fetch fails with the UserInfo failure, and neither the error nor any log record holds the access token or the response body

#### Scenario: Oversized answer
- **WHEN** UserInfo answers with a body larger than the confined client's response bound
- **THEN** the fetch fails with the UserInfo failure

#### Scenario: Signed UserInfo
- **WHEN** UserInfo answers 200 with content type `application/jwt`
- **THEN** the fetch fails with the UserInfo failure

### Requirement: A provider's UserInfo endpoint is discovered or pinned
A provider's UserInfo endpoint SHALL be its discovery document's `userinfo_endpoint`, under the discovery rules that confine every other endpoint. A consumer SHALL be able to pin it per provider instead. A pinned endpoint SHALL be validated at construction as other pinned endpoints are. Neither discovery nor validation SHALL require a UserInfo endpoint.

#### Scenario: Discovered endpoint
- **WHEN** provider `corp`'s discovery document names `userinfo_endpoint` `https://corp.example/userinfo`
- **THEN** UserInfo is fetched from `https://corp.example/userinfo`

#### Scenario: Consumer pins the endpoint
- **WHEN** provider `corp` pins its UserInfo endpoint to `https://corp.example/me`
- **THEN** UserInfo is fetched from `https://corp.example/me`

#### Scenario: Pinned endpoint with a refused scheme
- **WHEN** provider `corp` pins its UserInfo endpoint to an `http` URL the confined client does not allow
- **THEN** construction fails with a configuration error

#### Scenario: No endpoint anywhere
- **WHEN** provider `corp` has no discovered or pinned UserInfo endpoint and a broker fetches UserInfo
- **THEN** the fetch fails with the UserInfo failure, and logins that do not fetch it are unaffected

### Requirement: A federated sign-in started from the provider's login page completes on the server
A consumer SHALL be able to enable server-side completion when the chain also serves the OpenID Provider. It is off by default. A login whose destination is the provider's login URL carrying only a parked request's handle SHALL then be completed by the callback with the same checks and steps a handoff redemption followed by a resume performs, in that order, as the next requirements state. It SHALL return no session credential to the browser.

#### Scenario: Default keeps the handoff
- **WHEN** completion is not enabled and a login started with destination `<login URL>?req=<handle>` succeeds
- **THEN** the browser is redirected with a handoff code, as without this change

#### Scenario: Sign-in completed with no page script
- **WHEN** completion is enabled, a login started from the provider's login page with handle `h-1` succeeds, and the policy owes nothing
- **THEN** a session recording the OIDC first factor, provider, issuer, provider session and asserted assurance is created
- **AND** the browser receives the provider's browser-session cookie and a 303 to the client's redirect URI with an authorization code, `state` and `iss`
- **AND** the response carries `Cache-Control: no-store` and `Referrer-Policy: no-referrer`, and no handoff code and no session credential

#### Scenario: Consent needed
- **WHEN** completion is enabled and the resumed request needs consent
- **THEN** the browser is redirected with 303 to the consent URL carrying the handle

### Requirement: Completion checks the parked request before it changes anything
Before it loads the user or creates a session, completion SHALL check that the parked request exists, has not expired and is bound to the browser's flow cookie. A request that fails the check SHALL be answered with the provider's unknown-handle outcome, charged to the request's source, with no session, no event of a successful login and no change to the user's held recoveries. A request expired within its grace window SHALL instead be answered at the client's redirect URI, with no session either.

#### Scenario: Parked request expired
- **WHEN** completion is enabled and the handle `h-1` expired before the callback, past its grace window
- **THEN** the callback fails with the provider's unknown-handle outcome, no session is created, and the source is charged

#### Scenario: Parked request expired within the grace window
- **WHEN** completion is enabled and the handle `h-1` expired 2 minutes before the callback
- **THEN** the browser is redirected to the client's redirect URI with `error=access_denied`, and no session is created

#### Scenario: Handle of another browser
- **WHEN** completion is enabled and the browser's flow cookie does not bind handle `h-1`
- **THEN** the callback fails with the provider's unknown-handle outcome and no session is created

### Requirement: Completion refuses a callback over plain HTTP
Before it checks the parked request, completion SHALL refuse a callback not made over TLS, when the provider does not allow plain HTTP, with the provider's unknown-handle outcome, as the resume endpoint does, and SHALL store no session, resume nothing and set no cookie.

#### Scenario: Callback over plain HTTP
- **WHEN** completion is enabled, the provider does not allow plain HTTP, and the callback for handle `h-1` arrives over plain HTTP
- **THEN** the callback fails with the provider's unknown-handle outcome, no session is created, nothing is resumed and no browser-session cookie is set

### Requirement: Completion builds the session as a redemption does
Completion SHALL load the user through the configured user loader and refuse a missing, disabled or mismatched user as a redemption does. It SHALL run the post-authentication policy on the stored details, including the password-change time, and the asserted assurance. When nothing is owed it SHALL create the session through the login completion step, with the external session and assurance in its creating write, after cancelling the user's held recoveries.

#### Scenario: Stored roles, not the broker's
- **WHEN** the broker's principal carries role `admin` and the user's stored roles are `viewer`
- **THEN** the session created by completion holds `viewer` only

#### Scenario: Password age judged from the stored time
- **WHEN** the user's stored password-change time makes the policy require a password change
- **THEN** completion does not resume the request and falls back to the handoff

#### Scenario: Held recovery cancelled
- **WHEN** the user has a held account recovery and completion signs them in
- **THEN** the held recovery is cancelled before the session is stored

#### Scenario: Policy denies
- **WHEN** completion is enabled and the post-authentication policy denies the user for handle `h-1`
- **THEN** no session is created and the browser is redirected to `<login URL>?req=h-1&error=access_denied`

### Requirement: Completion resumes only a fully authenticated session
Before it resumes, completion SHALL judge the new session under the chain's per-request policy as the resume endpoint judges a sign-in, and SHALL build the provider sign-in with the chain's sign-in assurance mapping. After the resume it SHALL confirm the sign-in as the resume endpoint does. A per-request refusal, a resume that fails or answers without a code, and a failed confirmation SHALL each end the session just stored and issue no code to the client.

#### Scenario: Per-request policy refuses
- **WHEN** a consumer per-request policy refuses the new session for handle `h-1`
- **THEN** the session is ended, no code is issued, and the browser is redirected to `<login URL>?req=h-1&error=access_denied`

#### Scenario: Consumer assurance mapping
- **WHEN** the consumer replaced the sign-in assurance mapping
- **THEN** the provider sign-in carries the values that mapping returns

#### Scenario: Resume answers login required
- **WHEN** the parked request carries an `id_token_hint` naming another subject and the resume answers `login_required`
- **THEN** the session just stored is ended and the browser receives the client's error response

#### Scenario: Confirmation fails
- **WHEN** the sign-in ends between the resume and its confirmation
- **THEN** the callback fails with the re-authentication outcome and no redirect to the client is sent

#### Scenario: Ending the session fails
- **WHEN** completion must end the session it stored and the end fails
- **THEN** an error record is logged and the original refusal is returned unchanged

### Requirement: An owed step falls back to the handoff to the login page
When server-side completion is enabled and the sign-in still owes a step (a second factor, an enrolment, a recovery or a password change), the callback SHALL create no session. It SHALL instead convey the login by a handoff code to the provider's login URL, keeping the handle, so the page can finish the step and resume as it does today.

#### Scenario: Second factor owed
- **WHEN** completion is enabled, the user must use a second factor, and the provider asserted no `amr` that meets it
- **THEN** the browser is redirected to `<login URL>?req=<handle>` with a `handoff` query parameter, and no session exists yet

#### Scenario: Provider assurance meets the requirement
- **WHEN** completion is enabled, the user must use a second factor, and the provider's asserted `amr` meets it
- **THEN** the sign-in completes on the server with no handoff

### Requirement: Logins not tied to a parked request keep their conveyance
With server-side completion enabled, a login whose destination is not the provider's login URL carrying only one handle SHALL be conveyed by the handoff code to the allowlisted destination, exactly as without completion. The login URL SHALL be recognised by exact scheme, host, port and path, and the handle by being the only query parameter.

#### Scenario: Ordinary destination
- **WHEN** completion is enabled and a login started with destination `/welcome` succeeds
- **THEN** the browser is redirected to `/welcome` with a handoff code

#### Scenario: Extra parameter
- **WHEN** completion is enabled and a login started with destination `<login URL>?req=h-1&x=1`
- **THEN** the login is conveyed by a handoff code to the allowlisted destination or `/`

#### Scenario: Look-alike path
- **WHEN** completion is enabled and a login started with destination `<login URL>/?req=h-1` or with the path percent-encoded
- **THEN** the login is conveyed by a handoff code to the allowlisted destination or `/`

### Requirement: Server-side completion wiring mistakes fail at construction
Assembling a chain SHALL fail with a configuration error when server-side completion is enabled and the chain does not serve the OpenID Provider; a callback success handler or a custom handoff redeemer is set; no handoff manager or user loader is configured; OIDC login's session manager is not the provider's; a provider's callback URL is off the issuer's origin, where the provider's cookies are not sent; or the provider's login URL carries its own query.

#### Scenario: Completion without the provider
- **WHEN** completion is enabled on a chain that does not serve the OpenID Provider
- **THEN** assembling the chain fails with a configuration error

#### Scenario: Completion beside a callback success handler
- **WHEN** completion is enabled and a callback success handler is supplied
- **THEN** assembling the chain fails with a configuration error

#### Scenario: Completion beside a custom redeemer
- **WHEN** completion is enabled and a handoff redeemer replaces the default
- **THEN** assembling the chain fails with a configuration error

#### Scenario: Completion without the handoff
- **WHEN** completion is enabled and no handoff manager is configured
- **THEN** assembling the chain fails with a configuration error

#### Scenario: Callback on another origin
- **WHEN** completion is enabled and provider `corp`'s redirect URL is on a host other than the issuer's
- **THEN** assembling the chain fails with a configuration error naming `corp`

#### Scenario: Login URL with its own query
- **WHEN** completion is enabled and the provider's login URL is `https://id.example/login?tenant=a`
- **THEN** assembling the chain fails with a configuration error

### Requirement: A user loader without completion is a wiring mistake
Assembling a chain SHALL fail with a configuration error when OIDC login is given a user loader while server-side completion is off, because nothing would use it.

#### Scenario: User loader without completion
- **WHEN** OIDC login is given a user loader and completion is not enabled
- **THEN** assembling the chain fails with a configuration error

### Requirement: A failed brokered login for a parked request returns to the login page
With server-side completion enabled, a federated login whose stored destination is the provider's login URL carrying only a parked request's handle SHALL, when it fails with an answerable failure, redirect the browser with 303 to `<login URL>?req=<handle>&error=<code>`, with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. The parked request SHALL stay parked.

#### Scenario: Hook refuses at the callback
- **WHEN** completion is enabled, a login started from the login page for handle `h-1`, and the provider's sign-in hook refuses the identity
- **THEN** the browser is redirected with 303 to `<login URL>?req=h-1&error=access_denied`
- **AND** the request for `h-1` can still be resumed

#### Scenario: UserInfo outage at the callback
- **WHEN** completion is enabled, a login for handle `h-1`, and the provider's UserInfo endpoint cannot be reached
- **THEN** the browser is redirected to `<login URL>?req=h-1&error=temporarily_unavailable`

#### Scenario: User cancels at the identity provider
- **WHEN** completion is enabled, a login for handle `h-1`, and the identity provider redirects back with `error=access_denied` and the flow's real state
- **THEN** the flow is ended, the flow cookie is cleared, and the browser is redirected to `<login URL>?req=h-1&error=access_denied`

#### Scenario: Completion refuses an inactive user
- **WHEN** completion is enabled and the user the broker resolved for handle `h-1` is disabled
- **THEN** the browser is redirected to `<login URL>?req=h-1&error=access_denied`, and no session exists

#### Scenario: Ordinary destination unchanged
- **WHEN** completion is enabled and a login started with destination `/welcome` is refused by the hook
- **THEN** the callback fails as without this change, and no redirect is sent

### Requirement: A login that cannot start for a parked request returns to the login page
With server-side completion enabled, a login start whose destination is the provider's login URL carrying only a parked request's handle SHALL, when the provider's metadata cannot be discovered, redirect the browser with 303 to `<login URL>?req=<handle>&error=temporarily_unavailable`, store no flow and set no flow cookie.

#### Scenario: Discovery down at the start
- **WHEN** completion is enabled, the login page starts a login for handle `h-1`, and discovery fails
- **THEN** the browser is redirected to `<login URL>?req=h-1&error=temporarily_unavailable`, and no flow is stored

#### Scenario: Discovery down for an ordinary login
- **WHEN** completion is enabled, a login starts with destination `/welcome`, and discovery fails
- **THEN** the start fails as without this change

### Requirement: The login page's error codes are a closed set that names no account
The `error` a failed login carries back to the login page SHALL be `access_denied` for every refusal, `temporarily_unavailable` for a provider that cannot be reached, and `server_error` for a failing store or user loader and for every other broker or store failure after the flow is spent that maps to neither of the other codes and is not one of the failures that keep their answer. No other parameter SHALL be added. The parameter SHALL be named `error` by default, and a consumer MAY rename it.

#### Scenario: Unlinked and inactive look alike
- **WHEN** one login fails for an unlinked identity and another for a disabled user, both for parked requests
- **THEN** both redirects carry `error=access_denied` and nothing else that differs

#### Scenario: Every refusal is access denied
- **WHEN** parked logins fail by an invalid ID token, a refused provisioning, a hook refusal, an error from the identity provider, and completion's refusal by policy
- **THEN** each redirect carries `error=access_denied`

#### Scenario: Failing user loader
- **WHEN** completion's user loader fails for a parked login
- **THEN** the redirect carries `error=server_error`

#### Scenario: Sign-in hook's apply step fails
- **WHEN** completion is enabled, a login started from the login page for handle `h-1`, and the provider's sign-in hook decides a user whose apply step returns an error
- **THEN** the browser is redirected with 303 to `<login URL>?req=h-1&error=server_error`
- **AND** the request for `h-1` can still be resumed

#### Scenario: Sign-in hook fails without refusing
- **WHEN** completion is enabled, a login for handle `h-1`, and the provider's sign-in hook returns an error that is neither a refusal nor an outage
- **THEN** the browser is redirected to `<login URL>?req=h-1&error=server_error`

#### Scenario: Unclassified failure answered at the client
- **WHEN** the consumer chose to answer the client, and the sign-in hook's apply step fails for a login for handle `h-1` parked with `state=s-1`
- **THEN** the browser is redirected with 303 to the client's redirect URI with `error=server_error`, `state=s-1` and `iss`, and `h-1` is spent

#### Scenario: Consumer renames the parameter
- **WHEN** the consumer names the parameter `sso_error`, and a login for handle `h-1` is refused
- **THEN** the browser is redirected to `<login URL>?req=h-1&sso_error=access_denied`

### Requirement: Returning to the login page passes the parked-request checks first
Before redirecting back to the login page, the library SHALL refuse over plain HTTP, throttle and check the parked request as completion does: live or within its grace window, bound to the browser's flow cookie, and at its login stage. A request that fails the check SHALL get the failure's answer as without this change. A request expired within its grace window SHALL be answered at the client's redirect URI.

#### Scenario: Handle of another browser
- **WHEN** completion is enabled, a login for handle `h-1` fails, and the browser's flow cookie does not bind `h-1`
- **THEN** the callback fails as without this change, and no redirect to the login page is sent

#### Scenario: Request expired during the login
- **WHEN** a login for handle `h-1` fails after the request expired, within the grace window
- **THEN** the browser is redirected to the client's redirect URI with `error=access_denied`, `state` and `iss`

### Requirement: Failures outside the closed set keep their answer
A failure that maps to no code of the closed set SHALL be answered as it is without this change, with no redirect. This applies to an invalid or unknown state, a failure that leaves the flow unspent, an unknown provider, a re-authentication refusal, a failure whose cause cannot be read, a request whose caller has gone, and a refusal by completion's own checks of the transport, the throttle or the handle. A failure that maps to a code SHALL still pass the parked-request checks before any redirect, and ending the parked request SHALL NOT replace the login's original error.

#### Scenario: Unknown state
- **WHEN** a callback arrives with a state that completes no flow
- **THEN** it fails as an invalid state, as without this change

#### Scenario: Unreadable broker error
- **WHEN** completion is enabled and a broker's error for a parked login cannot be walked
- **THEN** the callback fails as without this change, and no redirect is sent

#### Scenario: Flow left unspent
- **WHEN** completion is enabled and the flow store fails before the flow for a parked login is spent
- **THEN** the callback fails as without this change, the flow cookie is kept, and no redirect is sent

#### Scenario: Caller gone
- **WHEN** completion is enabled and the caller's context ends while the broker resolves a parked login
- **THEN** the callback fails as without this change, and no redirect is sent

#### Scenario: Re-authentication refusal
- **WHEN** completion is enabled and a parked login's callback fails with the re-authentication refusal
- **THEN** the callback fails as without this change, and no redirect is sent

#### Scenario: Unknown provider after the flow is spent
- **WHEN** completion is enabled and a consumer-supplied manager returns the unknown-provider error, without marking the flow unspent, for a parked login
- **THEN** the callback fails as without this change, and no redirect is sent

#### Scenario: Ordinary destination unchanged
- **WHEN** completion is enabled and a login started with destination `/welcome` fails in the sign-in hook's apply step
- **THEN** the callback fails as without this change, and no redirect is sent

### Requirement: A consumer can answer the client instead of the login page
A consumer MAY choose that a failed brokered login for a parked request ends the request and answers the client instead. The failure's code SHALL then end the parked request, and the browser SHALL be redirected with 303 to the client's redirect URI with that `error`, `state` and `iss`. Choosing it without server-side completion SHALL fail construction.

#### Scenario: Straight to the client
- **WHEN** the consumer chose to answer the client, and the hook refuses a login for handle `h-1` parked with `state=s-1`
- **THEN** the browser is redirected with 303 to the client's redirect URI with `error=access_denied`, `state=s-1` and `iss`, and `h-1` is spent

#### Scenario: Ending fails
- **WHEN** the consumer chose to answer the client, and the parked request cannot be ended because its store fails
- **THEN** the callback fails with the login's original error, and an error record is logged

#### Scenario: Chosen without completion
- **WHEN** the consumer chooses to answer the client without enabling completion
- **THEN** construction fails with a configuration error

### Requirement: Events and logs of a returned login are as before
A failed login answered by a redirect SHALL emit the same events as without this change, once. A callback refused beside an outage, whether or not its login is parked, SHALL emit one login-failure event, as a refusal does. The library SHALL log one sampled record naming the code for each redirect, and SHALL NOT log the handle, the state or the redirect target.

#### Scenario: One login-failure event
- **WHEN** a parked login is refused by the hook and redirected to the login page
- **THEN** exactly one login-failure event is emitted

#### Scenario: Refusal beside an outage
- **WHEN** a broker's error is both an unlinked identity and a UserInfo failure
- **THEN** the login is answered as a refusal, a parked one with `access_denied`, and exactly one login-failure event is emitted

### Requirement: A failure answered with server_error is logged with its cause
When a callback failure is answered with `server_error`, at the login page or at the client, the library SHALL write one error-level record that names the failure's reason and the Go type of its cause. It SHALL NOT log the cause's text, the handle, the state or the redirect target.

#### Scenario: Failing apply step logged
- **WHEN** completion is enabled and the sign-in hook's apply step fails for a parked login
- **THEN** one error-level record names the cause's type, and it holds no handle, state, redirect target or error text

#### Scenario: Refusal not logged at error level
- **WHEN** a parked login is refused by the hook and answered with `access_denied`
- **THEN** no error-level record is written for it

### Requirement: A symmetric ID-token algorithm needs a key as long as its hash
Construction SHALL fail with a configuration error naming the provider when the provider accepts a symmetric signature algorithm and its client secret, which is the algorithm's key, is shorter than that algorithm's hash output: 32 bytes for `HS256`, 48 bytes for `HS384`, 64 bytes for `HS512`. When several symmetric algorithms are accepted, the longest requirement SHALL apply. There SHALL be no option to accept a shorter key.

#### Scenario: Short secret
- **WHEN** a provider accepts `HS256` with a client secret of 5 bytes
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Exact length
- **WHEN** a provider accepts `HS256` with a client secret of exactly 32 bytes
- **THEN** construction succeeds

#### Scenario: Several symmetric algorithms
- **WHEN** a provider accepts `HS256` and `HS512` with a client secret of 48 bytes
- **THEN** construction fails with a configuration error naming the provider

#### Scenario: Asymmetric only
- **WHEN** a provider accepts only `RS256` and has a client secret of 5 bytes
- **THEN** construction succeeds, because the secret is not a signing key

### Requirement: The callback checks the authorization server's issuer
Before it completes or ends a flow, for a code or an error alike, the library SHALL check the response's `iss`. A present `iss` SHALL equal the provider's issuer exactly; a given value counts as present. When discovery advertises `authorization_response_iss_parameter_supported`, `iss` SHALL be present. A response failing a check SHALL be refused as its own authentication failure, leaving the flow completable. A response repeating `iss` SHALL be refused as an invalid state, as a repeated `code`, `state` or `error` is, leaving the flow completable. A discovery document whose `authorization_response_iss_parameter_supported` is not a boolean SHALL NOT be read as false and SHALL NOT fail the document: discovery, authorization and the code exchange SHALL work as before. Only an `Auto` check of a response without `iss` SHALL fail, as a discovery outage, and the library SHALL log a warning naming the provider and the reason, never the value, so the outage has a visible cause.

#### Scenario: Matching issuer
- **WHEN** provider `a` with issuer `https://a.example` returns a code with `iss=https://a.example`
- **THEN** the callback completes the flow as before

#### Scenario: Mismatched issuer
- **WHEN** the callback for provider `a` receives a code with `iss=https://evil.example`
- **THEN** the callback is refused with the issuer-mismatch error, no code is exchanged, and the genuine callback with the same state still completes

#### Scenario: Trailing slash differs
- **WHEN** the callback for provider `a` receives a code with `iss=https://a.example/`
- **THEN** the callback is refused with the issuer-mismatch error

#### Scenario: Advertised but absent
- **WHEN** provider `a`'s discovery advertises the parameter, and its callback carries no `iss`
- **THEN** the callback is refused with the issuer-missing error, and the flow stays completable

#### Scenario: Not advertised and absent
- **WHEN** provider `a`'s discovery does not advertise the parameter, and its callback carries no `iss`
- **THEN** the callback completes the flow

#### Scenario: Present but empty
- **WHEN** the callback carries `iss=` with no value
- **THEN** the callback is refused with the issuer-mismatch error

#### Scenario: Error response from another issuer
- **WHEN** the callback for provider `a` carries `error=access_denied` with the flow's state and `iss=https://evil.example`
- **THEN** the callback is refused, and the flow and its cookie stay in place

#### Scenario: Repeated issuer
- **WHEN** the callback carries `iss` twice
- **THEN** the callback is refused as an invalid state, whatever the provider's issuer-response setting, and the flow stays completable

#### Scenario: Metadata outage during the check
- **WHEN** provider `a`'s metadata is not cached, its discovery is unreachable, and its callback carries no `iss`
- **THEN** the callback fails as an outage, not an authentication failure, and the flow stays completable

#### Scenario: Mistyped issuer-response flag
- **WHEN** provider `a`'s discovery gives `"authorization_response_iss_parameter_supported": "true"` (a string), under the `Auto` setting, and its callback carries no `iss`
- **THEN** the callback fails as an outage and the flow stays completable
- **AND** a warning names provider `a` and the wrong-type reason, without the value
- **AND** authorization for provider `a`, and a callback that carries a matching `iss`, work as before

### Requirement: A provider can require or ignore the issuer response parameter
Each provider SHALL have an issuer-response setting. By default it SHALL check `iss` when present, and require it when discovery advertises it. A consumer SHALL be able to require `iss` for a provider, which a pinned provider needs because it does not read discovery, or to ignore it for a provider whose `iss` differs from its issuer. The documentation of ignoring it SHALL state that the provider is then protected against mix-up only by its distinct callback path.

#### Scenario: Pinned provider required
- **WHEN** a pinned provider is set to require `iss`, and its callback carries none
- **THEN** the callback is refused

#### Scenario: Pinned provider default
- **WHEN** a pinned provider keeps the default, and its callback carries no `iss`
- **THEN** the callback completes the flow

#### Scenario: Ignored
- **WHEN** a provider is set to ignore `iss`, and its callback carries `iss=https://other.example`
- **THEN** the callback completes the flow

### Requirement: Two authorization servers cannot share an issuer
Building the provider registry SHALL fail with a configuration error when two providers have the same issuer and pin conflicting server metadata: a different authorization endpoint, token endpoint or key-set URI. Providers that share an issuer without conflicting pinned metadata are registrations at one authorization server and SHALL be accepted.

#### Scenario: Two servers claim one issuer
- **WHEN** providers `a` and `b` are both registered with issuer `https://idp.example` and pin different token endpoints
- **THEN** building the registry fails with a configuration error naming both providers

#### Scenario: Two registrations at one server
- **WHEN** providers `a` and `b` are both registered with issuer `https://idp.example`, each with its own client, and both use discovery or pin the same endpoints
- **THEN** the registry is built, and each provider's callback checks `iss` against that issuer

### Requirement: A malformed callback query is refused on every adapter
The callback SHALL read its query exactly as sent, through one parser shared by every adapter. A query holding a pair that does not decode, a raw `;` or a raw `#`, SHALL refuse the callback as an invalid state before any issuer or flow check, leaving the flow and its cookie in place. The refusal SHALL be logged with its reason only, never the query.

#### Scenario: Issuer hidden behind a semicolon
- **WHEN** the callback for provider `a` receives `?code=c&state=s&iss=https://evil.example;x`
- **THEN** the callback is refused as an invalid state on every adapter, and the genuine callback with the same state still completes

#### Scenario: Undecodable pair
- **WHEN** the callback receives `?code=c&state=s&iss=%zz`
- **THEN** the callback is refused as an invalid state on every adapter

#### Scenario: Repetition hidden by a malformed pair
- **WHEN** the callback receives `?code=c&state=s&iss=https://a.example&iss=%zz`
- **THEN** the callback is refused on every adapter

#### Scenario: Issuer after a raw hash
- **WHEN** the callback receives `?code=c&state=s&x=#&iss=https://evil.example`
- **THEN** the callback is refused as an invalid state on every adapter

#### Scenario: Unregistered provider with a malformed query
- **WHEN** the callback path names no registered provider and its query holds `iss=%zz`
- **THEN** the response is not found, as for any unregistered provider

### Requirement: A handoff code is redeemed only by the client that started the login
When the callback issues a handoff code, it SHALL bind the code to the browser that started the login. It SHALL set a fresh random binder in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie with the `__Host-` prefix and path `/`, and store only the binder's digest with the code. A redemption without that cookie, or with another binder, SHALL fail with the invalid-handoff outcome. The completion fallback's handoff SHALL be bound the same way.

#### Scenario: Attacker's code posted from the victim's browser
- **WHEN** an attacker completes a login with their own provider account, stops at the redirect carrying the handoff code, and the victim's browser, which never started that login, posts the code
- **THEN** redemption fails with the invalid-handoff outcome, no session is created, and the code stays unspent

#### Scenario: The browser that started the login redeems
- **WHEN** the browser that started the login posts the code with the binding cookie the callback set
- **THEN** redemption creates a session

#### Scenario: Binding stored as a digest
- **WHEN** a handoff code is issued and its stored record is read
- **THEN** the record holds a digest of the binder and not the binder itself

### Requirement: A client on another site can bind the handoff with a verifier
A consumer SHALL be able to enable verifier binding. With it enabled, a login started with a `handoff_challenge`, the unpadded base64url SHA-256 of a 43 to 128 character verifier, SHALL be bound to that challenge instead of a cookie, and its code SHALL be redeemed only with the matching `handoff_verifier`. A challenge that is malformed, or sent while verifier binding is off, SHALL refuse the login start. No conveyance SHALL issue an unbound handoff code.

#### Scenario: Native app redeems with its verifier
- **WHEN** verifier binding is enabled, an app starts a login with a well-formed `handoff_challenge`, and posts the resulting code with the matching `handoff_verifier` and no cookie
- **THEN** redemption creates a session

#### Scenario: Wrong verifier
- **WHEN** a code bound to a challenge is posted with a verifier whose hash does not match
- **THEN** redemption fails with the invalid-handoff outcome and the code stays unspent

#### Scenario: Challenge while verifier binding is off
- **WHEN** verifier binding is not enabled and a login start carries a `handoff_challenge`
- **THEN** the start is refused as a malformed request and no flow is stored

### Requirement: Login starts are throttled per source
Starting a federated login SHALL be guarded by a source guard that checks before the flow is stored and records every start, under a namespace of its own. Its default limit SHALL be 300 starts per minute per source, with IPv6 sources aggregated as the library's keyer does. A refused start SHALL store no flow and answer with the throttled outcome. The consumer SHALL be able to replace the limit and the limiter.

#### Scenario: One source cannot fill the default flow store
- **WHEN** one source starts 100,000 logins within the flow lifetime and never completes them
- **THEN** all but its first 300 starts in each minute are refused and store no flow
- **AND** a login started from another source is stored and proceeds

#### Scenario: Consumer limit
- **WHEN** the consumer sets the login-start limit to 20 per minute and one source starts 21 logins within a minute
- **THEN** the 21st start is refused with the throttled outcome

### Requirement: The login flow lifetime is bounded
The flow lifetime SHALL default to 10 minutes. A consumer-set flow lifetime above 30 minutes, or zero or less, SHALL fail construction with the configuration error.

#### Scenario: Lifetime above the bound
- **WHEN** the relying party is constructed with a flow lifetime of 2 hours
- **THEN** construction fails with an error matching the configuration error

#### Scenario: Lifetime within the bound
- **WHEN** the relying party is constructed with a flow lifetime of 20 minutes
- **THEN** construction succeeds and a flow expires 20 minutes after it starts

### Requirement: An ID token without an issued-at time is refused
ID-token verification SHALL require the `iat` claim, as OpenID Connect Core 1.0 §2 makes it required. An ID token without `iat` SHALL be refused as an invalid ID token, and the login SHALL not complete.

#### Scenario: Missing issued-at
- **WHEN** a provider returns an ID token, correctly signed and bound to the flow's nonce, with an unexpired `exp` and no `iat`
- **THEN** the callback refuses it as an invalid ID token and stores no handoff code

#### Scenario: Issued-at present
- **WHEN** the same ID token carries a current `iat`
- **THEN** the login completes
