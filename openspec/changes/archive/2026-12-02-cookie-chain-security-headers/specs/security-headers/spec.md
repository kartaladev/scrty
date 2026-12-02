## ADDED Requirements

### Requirement: Cookie authentication cannot be enabled unless its pages forbid framing
Building a chain that registers any interceptor authenticating requests by a cookie SHALL fail with a configuration error unless the security-headers layer is given with a document profile whose enforced policy limits framing to `'none'`, `'self'` or named https origins, or an explicit opt-out is given. The opt-out's name SHALL state that security headers are off. Giving the opt-out with the layer SHALL fail construction. A chain authenticating by no cookie SHALL need neither.

#### Scenario: Cookie session with no decision
- **WHEN** a chain enables cookie-authenticated sessions, with CSRF protection, without the security-headers layer and without the opt-out
- **THEN** building the chain fails with a configuration error naming the framing-only policy and the opt-out

#### Scenario: Consumer's own cookie authenticator
- **WHEN** a chain registers a consumer interceptor that declares it authenticates by a cookie, with neither option
- **THEN** building the chain fails with the same configuration error

#### Scenario: Layer enabled with its defaults
- **WHEN** the same chain also enables the security-headers layer with no options
- **THEN** the chain builds, and its responses carry the default security headers

#### Scenario: Framing-only policy
- **WHEN** the same chain enables the layer with a `Content-Security-Policy` of `frame-ancestors 'none'` only
- **THEN** the chain builds, and its document responses carry that policy

#### Scenario: Layer that does not forbid framing
- **WHEN** the same chain enables the layer with the `Content-Security-Policy` removed, sent report-only, or without `frame-ancestors`
- **THEN** building the chain fails with a configuration error naming `frame-ancestors`

#### Scenario: Route profile that does not forbid framing
- **WHEN** a chain registers a cookie authenticator and enables the security-headers layer with its defaults, plus a route-matched header profile whose Content-Security-Policy has no `frame-ancestors`
- **THEN** construction fails with a configuration error naming that profile

#### Scenario: Explicit opt-out
- **WHEN** the same chain is given the opt-out instead
- **THEN** the chain builds, and its responses carry no security headers

#### Scenario: Both given
- **WHEN** a chain is given both the layer and the opt-out
- **THEN** building the chain fails with a configuration error

#### Scenario: No cookie authentication
- **WHEN** a chain authenticates only by bearer token and is given neither option, or only the opt-out
- **THEN** the chain builds

#### Scenario: CSRF decided first
- **WHEN** a cookie chain has neither a CSRF decision nor framing protection
- **THEN** building the chain fails with the CSRF configuration error
