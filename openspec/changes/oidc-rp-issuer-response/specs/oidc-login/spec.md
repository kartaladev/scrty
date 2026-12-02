## ADDED Requirements

### Requirement: The callback checks the authorization server's issuer
Before it completes or ends a flow, for a code or an error alike, the callback SHALL check the response's `iss`. A present `iss` SHALL equal the provider's issuer exactly. When discovery advertises `authorization_response_iss_parameter_supported`, `iss` SHALL be present. A response failing either check, or repeating `iss`, SHALL be refused as an authentication failure, and the flow SHALL stay completable.

#### Scenario: Matching issuer
- **WHEN** provider `a` with issuer `https://a.example` returns a code with `iss=https://a.example`
- **THEN** the callback completes the flow as before

#### Scenario: Mismatched issuer
- **WHEN** the callback for provider `a` receives a code with `iss=https://evil.example`
- **THEN** the callback is refused, no code is exchanged, and the genuine callback with the same state still completes

#### Scenario: Advertised but absent
- **WHEN** provider `a`'s discovery advertises the parameter, and its callback carries no `iss`
- **THEN** the callback is refused, and the flow stays completable

#### Scenario: Not advertised and absent
- **WHEN** provider `a`'s discovery does not advertise the parameter, and its callback carries no `iss`
- **THEN** the callback completes the flow

#### Scenario: Present but empty
- **WHEN** the callback carries `iss=` with no value
- **THEN** the callback is refused

#### Scenario: Error response from another issuer
- **WHEN** the callback for provider `a` carries `error=access_denied` with the flow's state and `iss=https://evil.example`
- **THEN** the callback is refused, and the flow and its cookie stay in place

#### Scenario: Repeated issuer
- **WHEN** the callback carries `iss` twice
- **THEN** the callback is refused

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
