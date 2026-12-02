## ADDED Requirements

### Requirement: Logout delivery refuses non-public destinations by default
By default the provider SHALL deliver logout tokens through a client with the built-in destination policy and no proxy, so a logout URI resolving to a non-global address is never contacted. A delivery client the consumer supplies SHALL carry a destination policy, or construction SHALL fail. A consumer SHALL be able to opt out; the opt-out's documentation SHALL state that a client's registration can then make the provider reach its internal network.

#### Scenario: Private logout URI
- **WHEN** a client's back-channel logout URI resolves to `127.0.0.1`, and one of its sign-ins ends
- **THEN** no connection is made to `127.0.0.1`, and the delivery is reported as failed

#### Scenario: Proxy environment ignored
- **WHEN** `HTTPS_PROXY` is set and the provider builds its own delivery client
- **THEN** logout tokens are not sent through the proxy

#### Scenario: Consumer client without a policy
- **WHEN** the provider is built with a delivery client that has no destination policy
- **THEN** construction fails with a configuration error

#### Scenario: Opt-out
- **WHEN** the consumer opts out, and a client's back-channel logout URI resolves to `127.0.0.1`
- **THEN** the logout token is delivered there
