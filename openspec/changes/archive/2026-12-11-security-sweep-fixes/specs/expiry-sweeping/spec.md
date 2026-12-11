## ADDED Requirements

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
