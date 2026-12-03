## ADDED Requirements

### Requirement: A reset request does not wait for the work only a known account needs
A reset request SHALL look the address up, detached from the caller's cancellation and bounded as before, and SHALL do nothing else before it returns that depends on the account. For an active user with a verified email, a user reference and a username, the consumer's checks, the bounded token issuance and the send SHALL run as one job on the background runner (`background-issuance`), which the request SHALL NOT wait for unless synchronous issuance is chosen.

#### Scenario: Request returns before the token is issued
- **WHEN** a reset is requested for `ada@example.com`, an active user's verified email, while the runner's workers are held busy
- **THEN** the request returns, no token is issued yet, and the token is issued and sent once a worker is free

#### Scenario: Unknown address queues nothing
- **WHEN** a reset is requested for `nobody@example.com`, which belongs to no user
- **THEN** no job is handed to the runner

#### Scenario: A consumer check runs in the job
- **WHEN** the consumer's check refuses `ada` and a reset is requested for her verified email
- **THEN** the request returns before the check runs, and the job issues nothing

#### Scenario: Consumer opts into synchronous issuance
- **WHEN** the reset manager is built with synchronous issuance and a reset is requested for an active user
- **THEN** the token is issued and handed to the sender before the request returns
