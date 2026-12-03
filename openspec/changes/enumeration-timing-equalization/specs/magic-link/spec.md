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

### Requirement: Link requests are limited per source
The request endpoint SHALL check the request's source with its own source guard before resolving the address: 10 requests per source per hour by default, from a limiter no other flow uses, replaceable by an option. A throttled or unattributable source SHALL be answered exactly as any request is, with the same binding cookie, and SHALL cause no lookup and no issuance.

#### Scenario: Eleventh request in an hour
- **WHEN** one source has sent ten link requests in the last hour and sends an eleventh for an active user's address
- **THEN** the request is answered as any request is, the user store is not called, and no link is issued

#### Scenario: Consumer limiter
- **WHEN** the consumer replaces the request limiter with one allowing 100 requests per source per hour, and a source sends its eleventh request
- **THEN** the request is handled as usual
