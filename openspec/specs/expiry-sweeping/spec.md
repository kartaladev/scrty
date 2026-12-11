# expiry-sweeping Specification

## Purpose

Bounds the growth of expiring security state by deleting it through the purge operations of the components that own it, with failures isolated per task. It works the same whether it runs manually or on a schedule, and it can never free rate-limit or lockout quota.

## Requirements

### Requirement: Expired security state is deleted through its owners
The system SHALL provide an expiry task for each of the following, and each task SHALL delete only what its owning component's purge operation deems deletable:
- expired sessions;
- magic-link tokens that are past both their expiry and their issuance window;
- one-time tokens of any other single purpose, on the same rule;
- login attempts older than the lockout window, and, with a lockout cap, consecutive failure counts inactive past the cap retention, never a hold;
- idle keys held by a rate limiter that can prune: the in-memory limiter, and the PostgreSQL limiter's table across all its namespaces;
- expired OIDC flows;
- spent or expired OIDC handoffs;
- expired one-time state the library keeps on its own behalf: passkey ceremony challenges, MFA challenges, and account-recovery issued codes and hold tokens, each through the component that owns it.

API keys, OIDC links, MFA enrolments, passkey credentials (pending or active), account-recovery records, signing keys and identity records SHALL NOT be deleted by any expiry task. Each built-in task SHALL carry a stable default name that is used in logs, results and lock keys, and SHALL leave its scheduling interval unset.

#### Scenario: Expired and live sessions
- **WHEN** two expired sessions and one valid session exist and the session task runs
- **THEN** the two expired sessions are deleted
- **AND** the valid session remains

#### Scenario: Separate purposes stay separate
- **WHEN** one-time tokens of purposes `magic-link` and `email-change` are both past expiry and their windows, and only the `email-change` task runs
- **THEN** only the `email-change` tokens are deleted

#### Scenario: Durable records untouched
- **WHEN** every expiry task runs against stores holding an API key past its optional expiry, an OIDC link, an MFA enrolment and a signing key
- **THEN** none of them is deleted

#### Scenario: Unauthenticated ceremony state is swept
- **WHEN** strangers made passwordless passkey begins whose challenges have expired and passed their issuance window, and the passkey component's tasks run
- **THEN** those challenges are deleted
- **AND** a challenge issued within its window is kept

#### Scenario: Only enabled components contribute tasks
- **WHEN** a chain enables MFA with the passkey challenge method and does not enable account recovery
- **THEN** the chain's expiry tasks include the passkey challenge task and no recovery task

#### Scenario: A factor with no challenge state contributes no task
- **WHEN** a chain enables MFA with only the TOTP method, which keeps no pending challenge
- **THEN** the chain contributes no MFA challenge task

#### Scenario: Consumer task for their own state
- **WHEN** a consumer adds a task with their own name and purge operation for a table they own
- **THEN** the runner runs it with the same isolation and reporting as the built-in tasks

#### Scenario: Consumer renames a built-in task
- **WHEN** a consumer schedules two in-memory rate limiters and renames one task `ratelimit:apikey`
- **THEN** both tasks run and are reported under their own names

#### Scenario: One task prunes the PostgreSQL limiter table
- **WHEN** a PostgreSQL limiter factory has built limiters for several namespaces, idle keys exist in each, and its rate-limiter task runs
- **THEN** the idle keys of every namespace are removed
- **AND** a key whose newest failure is inside the longest window recorded for it is kept

### Requirement: A sweep never frees rate-limit or lockout quota
No expiry task and no runner or scheduler setting SHALL accept a retention window or cutoff. Each built-in task SHALL derive its cutoff from the owning component's own configured window. Running any task SHALL NOT change a count that a rate limiter, an issuance limit or an account lockout uses for a decision. When the owning component's store cannot purge, the task SHALL fail with a purge-unsupported error that is recognisable in the same way for every task, and SHALL NOT report zero removed.

#### Scenario: Expired token still counted for issuance
- **WHEN** with a 15-minute token lifetime and a 1-hour issuance window, a magic-link token for subject `carol` was issued 30 minutes ago, and the magic-link task runs
- **THEN** the token is not deleted
- **AND** the issued count for `carol` is the same before and after the run

#### Scenario: Recent login failures survive
- **WHEN** with a 15-minute lockout window, failures for `ada` were recorded 5 and 20 minutes ago, and the login-attempt task runs
- **THEN** only the 20-minute-old failure is deleted
- **AND** the failure count for `ada` within the window is unchanged

#### Scenario: Consumer-configured window is respected
- **WHEN** a consumer configures the lockout window as 1 hour, a failure for `ada` was recorded 30 minutes ago, and the login-attempt task runs
- **THEN** the failure is not deleted

#### Scenario: Store without purge support
- **WHEN** the lockout policy uses a consumer's attempt store that cannot purge, and the login-attempt task runs
- **THEN** the task's result carries the purge-unsupported error, matched by the same check as for any other task
- **AND** the result is not reported as a successful run that removed zero

#### Scenario: A hold survives every sweep
- **WHEN** with a cap configured and the default 30-day retention, `ada` became held 90 days ago, and the login-attempt task runs
- **THEN** `ada` is still held

#### Scenario: A recent consecutive count survives
- **WHEN** with a cap configured and the default 30-day retention, `ada` has a consecutive count of ten with its newest failure 29 days ago, and the login-attempt task runs
- **THEN** the consecutive count for `ada` is still ten

#### Scenario: An inactive consecutive count is deleted
- **WHEN** with a cap configured and the default 30-day retention, `ada` has a consecutive count of ten with its newest failure 31 days ago, and the login-attempt task runs
- **THEN** the count for `ada` is deleted, and the next failure for `ada` starts a count of one, as it would have without the sweep

### Requirement: One task's failure does not affect other tasks
A task that returns an error or panics SHALL have that failure recorded in its result and logged. The remaining tasks in the same run SHALL still run, and the process SHALL NOT crash. A recovered panic SHALL be reported as a task-panicked error that includes the panic value.

#### Scenario: Failing task among healthy ones
- **WHEN** a run has tasks `a`, `b` and `c`, and `b` returns a database error
- **THEN** `a` and `c` run and report their removed counts
- **AND** `b`'s result carries the database error

#### Scenario: Panicking task
- **WHEN** task `b` panics with the value `nil store`
- **THEN** `b`'s result carries the task-panicked error with `nil store` in its message
- **AND** `c` still runs

### Requirement: Runs honour cancellation and deadlines
A run SHALL check its context before each task. When the context is done, no further task SHALL start, and every task not reached SHALL be reported as skipped with the context's error. By default a task run SHALL have no deadline beyond the caller's context. A consumer SHALL be able to bound each task run with a timeout. A run SHALL NOT leave any goroutine running after it returns.

#### Scenario: Cancelled between tasks
- **WHEN** the caller's context is cancelled while task `a` is running in a run of `a`, `b` and `c`
- **THEN** after `a` returns, `b` and `c` are reported as skipped with the cancellation error

#### Scenario: Consumer run timeout
- **WHEN** a consumer configures a run timeout of 30 seconds
- **THEN** each task's purge receives a context whose deadline is at most 30 seconds after that task started

#### Scenario: No goroutine left behind
- **WHEN** a run completes, including runs with failing, panicking and cancelled tasks
- **THEN** no goroutine started by the run is still running

### Requirement: Sweeps can run manually
The runner SHALL run every task once, in the order they were given, and SHALL run a single task by name. A manual run of all tasks SHALL return a report with one result per task, together with an error combining every task failure, so that a caller can exit non-zero. Running an unknown task name SHALL fail with an unknown-task error. A task that is already running in the same runner SHALL be skipped with a task-busy result, not queued.

#### Scenario: Consumer's own scheduler
- **WHEN** a consumer's scheduled job calls a manual run of all tasks and one task fails
- **THEN** the report holds a result for every task and the returned error matches that task's failure

#### Scenario: Unknown task
- **WHEN** a manual run is requested for the task name `nope`
- **THEN** it fails with the unknown-task error and no task runs

#### Scenario: Overlapping runs of one task
- **WHEN** the session task is running and a second run of the session task is requested in the same runner
- **THEN** the second request returns a skipped result with the task-busy error
- **AND** the first run is unaffected

### Requirement: Sweeps can run on a schedule
The scheduled sweeper SHALL run each task on the task's own interval, or on the sweeper's default interval when the task has none. The sweeper SHALL have no default interval of its own, and a task left with no interval SHALL fail construction. By default the first run of each task SHALL wait one interval, and an option SHALL make each task run once at start. A tick that arrives while the same task is still running SHALL be skipped, not queued. An optional distributed lock SHALL be consulted with a key derived from the task name before each run. Without a lock, every process SHALL sweep independently.

#### Scenario: Consumer default interval
- **WHEN** the sweeper is built with a default interval of 10 minutes, it starts, and 10 minutes pass
- **THEN** each task without its own interval has run once

#### Scenario: Task interval
- **WHEN** the `login-attempts` task has a 1-minute interval, the sweeper's default is 10 minutes, and 3 minutes pass
- **THEN** the `login-attempts` task has run three times and every other task has not run

#### Scenario: No interval anywhere
- **WHEN** a sweeper is built with no default interval over a task with no interval
- **THEN** construction fails with the no-interval error naming the task

#### Scenario: No boot-time sweep by default
- **WHEN** the sweeper starts with default options
- **THEN** no task runs before the first interval has passed

#### Scenario: Consumer asks for a boot-time sweep
- **WHEN** the sweeper starts with run-at-start enabled
- **THEN** every task runs once at start

#### Scenario: Slow run skips ticks
- **WHEN** a task's run takes longer than two of its intervals and then completes
- **THEN** exactly one run of that task has happened, with no queued runs firing back to back afterwards

#### Scenario: Distributed lock consulted
- **WHEN** the sweeper is configured with a distributed lock and the session task's interval passes
- **THEN** the lock is requested with a key naming the session task before the task runs

### Requirement: Each run is reported
Each task run SHALL produce a result carrying the task name, the number removed, whether it was skipped, its error, and its elapsed time measured with the runner's clock. By default a successful run SHALL be logged at debug level with its count, and a failed run at error level. A consumer-supplied observer SHALL receive every result, synchronously and after the log record, for manual and scheduled runs alike.

#### Scenario: Observer sees counts
- **WHEN** a consumer registers an observer and the session task removes 3 records
- **THEN** the observer receives a result named `sessions` with 3 removed and no error

#### Scenario: Default logging
- **WHEN** no observer is registered and a task fails
- **THEN** an error-level log record names the task and the error

### Requirement: Wiring mistakes fail at construction
Construction of the runner SHALL fail with a configuration error when any of the following holds:
- there are no tasks;
- a task has an empty name, no purge operation or a negative interval;
- two tasks share a name;
- the run timeout is negative.

#### Scenario: Empty runner
- **WHEN** a runner is built with no tasks
- **THEN** construction fails, because a runner with no tasks would appear to work while reclaiming nothing

#### Scenario: Duplicate names
- **WHEN** a runner is built with two tasks named `sessions`
- **THEN** construction fails naming `sessions`

#### Scenario: Missing purge operation
- **WHEN** a runner is built with a task named `audit` that has no purge operation
- **THEN** construction fails naming `audit`

### Requirement: The scheduled sweeper starts and stops cleanly
Starting the scheduled sweeper twice SHALL fail with an already-started error. Starting it after shutdown SHALL fail with an already-shut-down error. Scheduled runs SHALL carry the values of the context given to start, but SHALL NOT be cancelled when that context is: only shutdown ends them. Shutdown SHALL stop scheduling, cancel the context of any run in progress, and wait for it to return, but no longer than the context given to shutdown allows, returning an error wrapping that context's error if it is done first. The wait SHALL also be bounded by the sweeper's stop timeout, which defaults to 10 seconds and is replaceable by an option; a purge that outlasts it SHALL make shutdown return an error saying so. The sweeper SHALL be shut down once, and every shutdown call, concurrent or later, SHALL return that one shutdown's result once it is known. Shutdown SHALL be idempotent and SHALL release every goroutine the sweeper owns, whether or not it was started. A start that fails partway SHALL leave the sweeper shut down, not partially scheduled.

#### Scenario: Built and never started
- **WHEN** a sweeper is built and then shut down without being started
- **THEN** no goroutine owned by the sweeper remains

#### Scenario: Shutdown stops runs
- **WHEN** a started sweeper is shut down and several intervals pass
- **THEN** no task runs after shutdown returned

#### Scenario: Restart refused
- **WHEN** a sweeper that was shut down is started again
- **THEN** start fails with the already-shut-down error

#### Scenario: Cancelled start context
- **WHEN** a sweeper is started with a request context that is then cancelled, and a task's interval passes
- **THEN** the task still runs, and its purge receives a context that is not cancelled

#### Scenario: Shutdown cancels a running purge
- **WHEN** a started sweeper is shut down while a task's purge is running
- **THEN** that purge's context is cancelled, and shutdown returns after the purge returns

#### Scenario: Consumer bounds the shutdown
- **WHEN** a started sweeper is shut down with a context that expires while a purge ignores its cancellation and keeps running
- **THEN** shutdown returns an error wrapping that context's error

#### Scenario: Purge outlasts the stop timeout
- **WHEN** a started sweeper with a 1-second stop timeout is shut down while a purge ignores its cancellation for longer than that, and is then shut down again
- **THEN** both calls return the error saying a running purge outlasted the stop timeout

### Requirement: Expired username reservations are swept
The system SHALL provide an expiry task that deletes username reservations whose end is at or before the administration service's current time, through the service that recorded them, under the stable default name `username-reservations` and with no scheduling interval. A reservation is not an identity record: the task SHALL delete no user and no other identity record.

#### Scenario: Expired and live reservations
- **WHEN** one username reservation ended an hour ago and another ends in an hour, and the `username-reservations` task runs
- **THEN** the task reports one removal, and the live reservation still refuses its username

#### Scenario: Identity records untouched
- **WHEN** every expiry task runs against a store holding users, roles and a live reservation
- **THEN** no user, role or live reservation is deleted

### Requirement: A lockout purge keeps what another policy on the same store still counts
Durable attempt stores SHALL record with each failure, and each consecutive-failure count, how long its lockout policy keeps it. A purge SHALL delete only rows past their own retention, whichever policy's task runs. Two lockout policies with different windows over one database SHALL therefore never shorten each other's lock on the failures each records itself.

#### Scenario: Hourly and daily policies share a table
- **WHEN** a daily policy and an hourly policy record into the same durable attempt store, `ada` has five failures recorded by the daily policy two hours ago, and the hourly policy's expiry task runs
- **THEN** the five failures are not deleted, and the daily policy still denies `ada`

#### Scenario: Streaks of two retentions
- **WHEN** two capped policies keep counts for 7 days and for 30 days in one durable store, a count kept by the 30-day policy has its newest failure 10 days ago, and the 7-day policy's task runs
- **THEN** that count is not deleted

### Requirement: A panicking observer or logger does not stop a run
A panic raised by the consumer's run observer or by the run's logger while a task is reported SHALL be recovered and logged once. The remaining tasks of the run SHALL still run, and the scheduled sweeper's process SHALL NOT crash.

#### Scenario: Observer panics on the first task
- **WHEN** a run has tasks `a` and `b`, and the observer panics when `a` is reported
- **THEN** `b` still runs and is reported
- **AND** the run returns without panicking

#### Scenario: Scheduled sweeper survives
- **WHEN** a scheduled sweeper's observer panics on every report
- **THEN** the process keeps running and the next scheduled run starts
