## ADDED Requirements

### Requirement: Client key sets are fetched only from public destinations by default
By default the provider SHALL fetch a client's key set through an outbound client with the built-in destination policy and no proxy, not following proxy environment variables. A fetch client the consumer supplies SHALL carry a destination policy, or construction SHALL fail. The opt-out that allows private destinations for logout delivery SHALL allow them here as well.

#### Scenario: Private key-set URI
- **WHEN** a client's key-set URI resolves to `127.0.0.1`, and it authenticates with a private-key JWT assertion
- **THEN** no connection is made, and the client's authentication fails as for an unreachable key set

#### Scenario: Opt-out
- **WHEN** the consumer opts out, and a client's key-set URI resolves to `127.0.0.1`
- **THEN** the key set is fetched from there
