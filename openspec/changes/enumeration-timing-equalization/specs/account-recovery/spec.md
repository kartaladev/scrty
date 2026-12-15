## ADDED Requirements

### Requirement: Starting a recovery does not wait for the work only a known account needs
A recovery start SHALL look the username up and SHALL do nothing else before it returns that depends on the account. For an active user with a user reference, the contact-address resolution, the bounded code issuance and the send SHALL run as one job on the background runner (`background-issuance`), which the start SHALL NOT wait for unless synchronous issuance is chosen. The recovery-started event SHALL still be reported for every start.

#### Scenario: Start returns before the code is issued
- **WHEN** recovery is started for an active user while the runner's workers are held busy
- **THEN** the start returns, no code is issued yet, and the code is issued and sent once a worker is free

#### Scenario: Unknown username queues nothing
- **WHEN** recovery is started for a username with no account
- **THEN** no job is handed to the runner

#### Scenario: Consumer opts into synchronous issuance
- **WHEN** the recovery manager is built with synchronous issuance and recovery is started for an active user
- **THEN** the code is issued and handed to the sender before the start returns

### Requirement: A recovery for an unknown account runs the same steps as a refused one
When a recovery names no user, an inactive user, or a user without a user reference, it SHALL run a known user's steps against the dummy subject of the username's matched form (`identity-model`): the user-limit charge, kept or refunded as a known user's is, then the code checks up to the first refused code. Its answer, event, source charge and dependency failures SHALL be a known user's. It SHALL NOT succeed, spend a code, or go past the code checks.

#### Scenario: Same store work
- **WHEN** one recovery names an unknown username and another names `u-1`, each with a wrong saved code and a wrong issued code
- **THEN** both are refused with the same recovery-refused error, and both make the same limiter and code-store calls in the same order

#### Scenario: Dummy subject at the limit
- **WHEN** five recoveries naming the unknown username `nobody` were refused within 15 minutes, and a sixth is made
- **THEN** it is refused at the user-limit check, as a sixth recovery for a known user is

#### Scenario: Concurrent recoveries for an unknown username
- **WHEN** the user limit is 5 per 15 minutes, and 20 recoveries naming the unknown username `nobody`, each with a wrong saved code, run at the same time
- **THEN** at most 5 of them check a code, and the rest are refused as throttled

#### Scenario: Inactive user
- **WHEN** a recovery names a deactivated user with that user's valid saved code
- **THEN** it is refused with the recovery-refused error and nothing is spent

#### Scenario: Limiter outage
- **WHEN** the user limiter fails during a recovery for an unknown username
- **THEN** the answer is the same as for a known user whose limiter fails

#### Scenario: Code store outage refunds
- **WHEN** the saved-code store fails during a recovery for an unknown username
- **THEN** the answer is the same as for a known user, and the charge to the user limit is refunded
