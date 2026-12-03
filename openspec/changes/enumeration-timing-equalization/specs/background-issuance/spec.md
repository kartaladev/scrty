## Purpose

The bounded background runner that the issuing flows (recovery start, password reset request, magic-link request) hand their known-account-only work to. The request then returns without waiting for that work, so response time does not depend on whether the account exists.

## ADDED Requirements

### Requirement: Issuing flows hand known-account work to a bounded runner by default
The recovery manager, the reset manager and the magic-link manager SHALL each start their own background runner when built, with no configuration needed. By default the runner SHALL run 2 jobs at once, hold at most 256 waiting jobs, and bound each job to 30 seconds. Each of these SHALL be replaceable by an option. A worker count, a queue size or a job bound of zero or less SHALL fail construction with a configuration error. The manager SHALL report the values in force.

#### Scenario: Defaults
- **WHEN** a reset manager is built with no runner options
- **THEN** it reports 2 workers, a queue of 256 jobs and a 30-second job bound

#### Scenario: Consumer sizes the runner
- **WHEN** a magic-link manager is built with 4 workers and a queue of 1,000 jobs
- **THEN** it reports 4 workers and a queue of 1,000 jobs

#### Scenario: Zero queue refused
- **WHEN** a recovery manager is built with a queue size of 0
- **THEN** construction fails with a configuration error

### Requirement: A full queue drops the job and says so
When the queue is full, the request SHALL drop the job and return at once, without waiting for space. It SHALL log at error level a record that carries the queue size and the flow's name, and carries no username, address, token or code. The caller's answer SHALL be the same as for any other request.

#### Scenario: Burst beyond the queue
- **WHEN** both workers are busy, 256 jobs wait, and a reset is requested for an active user
- **THEN** the request returns without waiting, no token is issued for it, and one error-level record names the full queue without the address

### Requirement: A job runs detached from the request and bounded on its own
A job SHALL run with the request context's values and without its cancellation, so a client that hangs up cannot make a request for an account cheaper than one for none. A job SHALL be bounded by the job bound instead. A dependency still stalled at the bound SHALL be cut off, through its context, and logged as the flow's own dependency failures are.

#### Scenario: Client hangs up
- **WHEN** a recovery start for an active user is queued and the request's context is cancelled before the job runs
- **THEN** the job still issues the code and sends it

#### Scenario: Stalled token store
- **WHEN** the token store, honouring its context, takes longer than the job bound to issue a reset token
- **THEN** the job's context ends at the bound and the failure is logged without the username

### Requirement: A panicking job does not take the runner down
A job that panics SHALL be recovered, logged at error level with the panic value's Go type only, never its text, and SHALL NOT stop the worker that ran it or affect any other job.

#### Scenario: Sender panics
- **WHEN** a sender panics while sending a magic link, and another request follows
- **THEN** one error-level record names the panic's type, and the following request's link is sent

### Requirement: Shutdown drains the queue
Each issuing manager SHALL offer an idempotent shutdown that stops accepting jobs and returns once every accepted job has run, or with the shutdown context's error if it ends first; a nil context SHALL be a configuration error. A request after shutdown began SHALL be answered as any other, its job dropped and logged at error level. The documentation SHALL state that jobs live in memory, so a crash or a missed shutdown loses queued ones.

#### Scenario: Drain
- **WHEN** three reset jobs are queued and the manager is shut down with a context that does not end
- **THEN** shutdown returns nil after all three tokens are issued and sent

#### Scenario: Drain cut short
- **WHEN** a job is blocked in a stalled sender and the manager is shut down with a context that ends after 10 milliseconds
- **THEN** shutdown returns that context's error

#### Scenario: Request after shutdown
- **WHEN** a recovery start for an active user is made after the manager was shut down
- **THEN** the caller is answered as for any start, no code is issued, and one error-level record says the job was refused

### Requirement: A consumer can supply the runner
A consumer SHALL be able to give an issuing manager their own runner, shared or durable. The manager SHALL then start no runner, and its shutdown SHALL NOT shut the consumer's runner down. A job the runner refuses SHALL be logged at error level by the refusal's type, and the caller answered as any other. A nil runner, or an interface holding a nil pointer, SHALL fail construction with a configuration error.

#### Scenario: Shared runner
- **WHEN** the consumer builds one runner and passes it to the recovery, reset and magic-link managers, and a reset is requested for an active user
- **THEN** the reset's job runs on the consumer's runner, and no manager starts a runner of its own

#### Scenario: Runner refuses
- **WHEN** the consumer's runner refuses a job
- **THEN** the request is answered as any other, and one error-level record names the refusal's type

### Requirement: Synchronous issuance is an explicit opt-out
A consumer SHALL be able to choose synchronous issuance on each issuing manager, so the known-account work runs before the request returns. The option's documentation SHALL state that response time then reveals which accounts exist. With synchronous issuance, the manager SHALL start no runner, and a runner option given with it SHALL fail construction with a configuration error.

#### Scenario: Synchronous issuance chosen
- **WHEN** a reset manager is built with synchronous issuance and a reset is requested for an active user
- **THEN** the token is issued and the message handed to the sender before the request returns

#### Scenario: Contradictory wiring
- **WHEN** a magic-link manager is built with synchronous issuance and a consumer runner
- **THEN** construction fails with a configuration error
