## MODIFIED Requirements

### Requirement: Response time does not reveal whether an account exists
The reset manager SHALL require a sender that declares it does not wait for delivery, and SHALL run the work only a known account needs off the request (`background-issuance`). A consumer SHALL be able to opt into synchronous delivery, and separately into synchronous issuance; each option's documentation SHALL state that response time then reveals which addresses have accounts.

#### Scenario: Blocking sender refused
- **WHEN** the reset manager is built with a sender that does not declare it is non-blocking, and synchronous delivery is not chosen
- **THEN** construction fails with a configuration error

#### Scenario: Consumer opts into synchronous delivery
- **WHEN** the reset manager is built with a blocking sender and synchronous delivery chosen
- **THEN** construction succeeds, and each reset's message is sent within its job, before that job ends

#### Scenario: Consumer opts into synchronous delivery and issuance
- **WHEN** the reset manager is built with a blocking sender, synchronous delivery and synchronous issuance
- **THEN** messages are sent before the request is answered

## ADDED Requirements

### Requirement: A reset request does not wait for the work only a known account needs
A reset request SHALL look the address up, detached from the caller's cancellation and bounded by the request timeout, and do nothing else before it returns that depends on the account. For an active user with a verified email, a user reference and a username, the consumer's checks, the token issuance and the send SHALL run as one job on the background runner (`background-issuance`), not awaited unless synchronous issuance is chosen.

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

### Requirement: The trigger and invitations stay in the foreground
An administrator's trigger and an invitation SHALL do their work before they return, whatever the issuance options, and SHALL neither be held back by nor start the cooldown that limits a user's background jobs. A token issued by a trigger SHALL NOT count against the silent request's issuance limit. Both SHALL keep working after the reset manager was shut down, as long as the sender accepts messages.

#### Scenario: Trigger during the cooldown
- **WHEN** a silent request for `ada`'s address ran its job 10 seconds ago and an administrator triggers her reset
- **THEN** the trigger reports the reset as queued, and its message was handed to the sender before it returned

#### Scenario: Trigger does not start the cooldown
- **WHEN** an administrator triggered `ada`'s reset 10 seconds ago and she requests a reset by address
- **THEN** a job is queued for her, and it issues a token

#### Scenario: Workers held busy
- **WHEN** the runner's workers are held busy and its queue is full, and an invitation is sent to a user with no password
- **THEN** the invitation is issued and handed to the sender before the call returns
