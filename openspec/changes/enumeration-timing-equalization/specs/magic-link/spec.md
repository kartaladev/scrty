## ADDED Requirements

### Requirement: A link request does not wait for the work only a known account needs
A link request SHALL draw its binding value and resolve the address, and SHALL do nothing else before it returns that depends on the account. For an active user with a user reference, the bounded token issuance, bound to the value already drawn, the rendering and the send SHALL run as one job on the background runner (`background-issuance`), which the request SHALL NOT wait for unless synchronous issuance is chosen.

#### Scenario: Request returns before the link is issued
- **WHEN** a link is requested for an active user while the runner's workers are held busy
- **THEN** the request returns a result with a binding value, no link is issued yet, and the link issued once a worker is free is bound to that value

#### Scenario: Unknown address queues nothing
- **WHEN** a link is requested for an address that belongs to no user
- **THEN** the request returns a result of the same shape, and no job is handed to the runner

#### Scenario: Consumer opts into synchronous issuance
- **WHEN** the magic-link manager is built with synchronous issuance and a link is requested for an active user
- **THEN** the link is issued and handed to the sender before the request returns
