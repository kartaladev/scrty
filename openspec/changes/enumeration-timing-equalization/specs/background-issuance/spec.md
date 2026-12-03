## Purpose

The bounded background runner that the issuing flows (recovery start, password reset request, magic-link request) hand their known-account-only work to. The request then returns without waiting for that work, so response time does not depend on whether the account exists.

## ADDED Requirements

### Requirement: Issuing flows hand known-account work to a bounded runner by default
The recovery, reset and magic-link managers SHALL each own a background runner by default, with no configuration needed. It SHALL start no goroutine until its first job, run 2 jobs at once, hold at most 256 waiting jobs, and bound each job to 30 seconds, each replaceable by an option. A worker count, queue size or job bound of zero or less SHALL fail construction with a configuration error. The manager SHALL report the values in force and the jobs pending.

#### Scenario: Defaults
- **WHEN** a reset manager is built with no runner options
- **THEN** it reports 2 workers, a queue of 256 jobs, a 30-second job bound and no pending job

#### Scenario: Consumer sizes the runner
- **WHEN** a magic-link manager is built with 4 workers and a queue of 1,000 jobs
- **THEN** it reports 4 workers and a queue of 1,000 jobs

#### Scenario: Zero queue refused
- **WHEN** a recovery manager is built with a queue size of 0
- **THEN** construction fails with a configuration error

#### Scenario: Nothing starts before the first job
- **WHEN** a recovery manager is built and never handed a job, or its construction fails after the runner was configured
- **THEN** no goroutine of the runner is running

### Requirement: One job per user per cooldown
A manager SHALL queue no job for a user who already has one queued or running, or whose last job finished within the cooldown, 60 seconds by default and replaceable; a cooldown of zero or less SHALL fail construction. The users it tracks SHALL be bounded, 10,000 by default and replaceable, and a full table SHALL drop a new user's job and log it. This SHALL hold with a consumer's runner and under synchronous issuance.

#### Scenario: Flood for one user
- **WHEN** 500 reset requests for `ada@example.com` arrive within one second
- **THEN** one job runs for `ada`, and every other request returns as any request does and queues nothing

#### Scenario: After the cooldown
- **WHEN** a reset job for `ada` finished 61 seconds ago and a reset is requested for her again
- **THEN** a new job is queued

#### Scenario: Consumer cooldown
- **WHEN** the magic-link manager is built with a 5-minute cooldown, and a link for `ada` was sent 2 minutes ago
- **THEN** a new request for `ada` queues nothing

### Requirement: A refused job is dropped and logged under sampling
When the queue is full, the runner refuses the job, the coalescing table is full, or the manager has been shut down, the request SHALL drop the job and return at once, without waiting for space. The manager SHALL log the refusal at error level through the chain's refusal sampling, naming the flow, the refusal's type and the queue size, and never a username, address, token or code. The caller's answer SHALL be the same as for any request.

#### Scenario: Burst beyond the queue
- **WHEN** both workers are busy, 256 jobs for other users wait, and a reset is requested for an active user
- **THEN** the request returns without waiting, no token is issued for it, and an error-level record names the full queue without the address

#### Scenario: Request after shutdown
- **WHEN** a recovery start for an active user is made after the manager was shut down
- **THEN** the caller is answered as for any start, no code is issued, and an error-level record says the job was refused

### Requirement: A job runs detached from the request, bounded, and outside its transaction
A job SHALL run with the request context's values but without its cancellation and without any transaction the request's context carries, so the job's store writes are its own. It SHALL be bounded by the job bound, with the default runner and with a consumer's alike. A dependency still stalled at the bound SHALL be cut off through its context and logged as the flow's dependency failures are.

#### Scenario: Client hangs up
- **WHEN** a recovery start for an active user is queued and the request's context is cancelled before the job runs
- **THEN** the job still issues the code and sends it

#### Scenario: Request inside a transaction
- **WHEN** a reset is requested with a context carrying a store transaction that is rolled back after the request returns
- **THEN** the job's reset token is issued in its own transaction and remains issued

#### Scenario: Stalled token store
- **WHEN** the token store, honouring its context, takes longer than the job bound to issue a reset token
- **THEN** the job's context ends at the bound and the failure is logged without the address

### Requirement: A panicking job does not take the runner down
A job that panics SHALL be recovered and logged at error level with the panic value's Go type only, never its text. It SHALL NOT stop the runner or affect any other job. A panic in the consumer's log handler while that is logged SHALL NOT end the process.

#### Scenario: Sender panics
- **WHEN** a sender panics while sending a magic link for one user, and a link is then requested for another
- **THEN** one error-level record names the panic's type, and the second user's link is sent

### Requirement: Shutdown drains the queue
Each issuing manager SHALL offer an idempotent shutdown that stops accepting jobs and returns once every accepted job has run, or with the shutdown context's error if that context ends first; a nil context SHALL be a configuration error. The documentation SHALL state that jobs live in memory, so a crash or a missed shutdown loses queued ones, and that the managers stop before the sender they hand messages to.

#### Scenario: Drain
- **WHEN** three reset jobs are queued and the manager is shut down with a context that does not end
- **THEN** shutdown returns nil after all three tokens are issued and sent

#### Scenario: Drain cut short
- **WHEN** a job is blocked in a stalled sender and the manager is shut down with a context that ends after 10 milliseconds
- **THEN** shutdown returns that context's error

### Requirement: The security chain shuts down what it built
The security chain SHALL offer an idempotent shutdown that drains the runner of the recovery manager the chain built, and then closes the chain's session signals. It SHALL NOT shut down a runner the consumer supplied. A nil context SHALL be a configuration error. A chain with recovery off SHALL shut down without error.

#### Scenario: Chain with recovery
- **WHEN** a chain with recovery start enabled has a start queued and is shut down
- **THEN** the start's code is issued and sent before shutdown returns

#### Scenario: Consumer runner left running
- **WHEN** the consumer passed their own runner to the chain's recovery and shuts the chain down
- **THEN** the consumer's runner still accepts jobs

### Requirement: A consumer can supply the runner
A consumer SHALL be able to give an issuing manager their own runner, which receives each job already detached and bounded; the manager then starts none, and its shutdown leaves the consumer's alone. A refusal or panic from the runner SHALL be logged as a refused job. A nil runner, or one holding a nil pointer, SHALL fail construction. The documentation SHALL state that a runner which waits for a job, or costs more for one, reveals which accounts exist.

#### Scenario: Shared runner
- **WHEN** the consumer passes one runner to the recovery, reset and magic-link managers, and a reset is requested for an active user
- **THEN** the reset's job runs on the consumer's runner, and no manager starts a runner of its own

#### Scenario: Runner panics
- **WHEN** the consumer's runner panics when handed a job
- **THEN** the request is answered as any other, and an error-level record names the panic's type

### Requirement: Synchronous issuance is an explicit opt-out
A consumer SHALL be able to choose synchronous issuance on each issuing manager, so the known-account work runs before the request returns, under the job bound. The option's documentation SHALL state that response time then reveals which accounts exist. With synchronous issuance, the manager SHALL start no runner, and a runner option given with it SHALL fail construction with a configuration error.

#### Scenario: Synchronous issuance chosen
- **WHEN** a reset manager is built with synchronous issuance and a reset is requested for an active user
- **THEN** the token is issued and the message handed to the sender before the request returns

#### Scenario: Contradictory wiring
- **WHEN** a magic-link manager is built with synchronous issuance and a consumer runner
- **THEN** construction fails with a configuration error
