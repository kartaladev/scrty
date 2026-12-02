## ADDED Requirements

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

## MODIFIED Requirements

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
