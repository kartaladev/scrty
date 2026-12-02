## ADDED Requirements

### Requirement: The callback checks the authorization server's issuer
Before it completes or ends a flow, for a code or an error alike, the library SHALL check the response's `iss`. A present `iss` SHALL equal the provider's issuer exactly; a given value counts as present. When discovery advertises `authorization_response_iss_parameter_supported`, `iss` SHALL be present. A response failing a check, or repeating `iss`, SHALL be refused as its own authentication failure, leaving the flow completable.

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
- **THEN** the callback is refused, whatever the provider's issuer-response setting

#### Scenario: Metadata outage during the check
- **WHEN** provider `a`'s metadata is not cached, its discovery is unreachable, and its callback carries no `iss`
- **THEN** the callback fails as an outage, not an authentication failure, and the flow stays completable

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

## MODIFIED Requirements

### Requirement: A provider error redirect cannot cancel someone else's login
When the callback receives an authorization error from the provider instead of a code, the library SHALL end the flow only when the response passes the issuer check and the echoed state completes it, as for a code. Only then SHALL it clear the flow cookie. A callback carrying an error that fails the issuer check, or a state that does not complete the flow, SHALL change nothing and SHALL leave the cookie in place. The provider's error text SHALL be logged only after the flow has been completed, and SHALL never be returned to the caller. The response SHALL be an authentication failure, unless the completed flow belongs to a parked request, which is answered as a refused login for it.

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
