## ADDED Requirements

### Requirement: Cookie authentication cannot be enabled without a decision on security headers
Building a chain SHALL fail with a configuration error when it registers any interceptor that authenticates requests by a cookie, and neither the security-headers layer nor an explicit opt-out is given. The opt-out's name SHALL state that security headers are off. Giving the opt-out together with the layer SHALL fail construction. A chain that authenticates by no cookie SHALL need neither.

#### Scenario: Cookie session with no decision
- **WHEN** a chain enables cookie-authenticated sessions, with CSRF protection, without the security-headers layer and without the opt-out
- **THEN** building the chain fails with a configuration error naming both the layer and the opt-out

#### Scenario: Consumer's own cookie authenticator
- **WHEN** a chain registers a consumer interceptor that declares it authenticates by a cookie, with neither option
- **THEN** building the chain fails with the same configuration error

#### Scenario: Layer enabled
- **WHEN** the same chain also enables the security-headers layer
- **THEN** the chain builds, and its responses carry the default security headers

#### Scenario: Explicit opt-out
- **WHEN** the same chain is given the opt-out instead
- **THEN** the chain builds, and its responses carry no security headers

#### Scenario: Both given
- **WHEN** a chain is given both the layer and the opt-out
- **THEN** building the chain fails with a configuration error

#### Scenario: No cookie authentication
- **WHEN** a chain authenticates only by bearer token and is given neither option
- **THEN** the chain builds
