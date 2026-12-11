## ADDED Requirements

### Requirement: An allow that carries a reason or names a challenge is a deny
The engine SHALL treat a decision whose outcome is allow but which carries a reason, or names a challenge kind, as a contract violation, and SHALL deny it. The deny carries the policy's reason, sanitised as other policy reasons are, or the denied error when there is none. Allow is the zero outcome, so a policy that forgets to set its outcome SHALL NOT pass a refusal or a challenge as an allow.

#### Scenario: Reason with the outcome left unset
- **WHEN** a consumer policy returns a decision carrying the reason `outside office hours` and no outcome
- **THEN** the phase is denied, and the reason matches `outside office hours`

#### Scenario: Challenge kind with the outcome left unset
- **WHEN** a consumer policy returns a decision naming the second-factor challenge and no outcome
- **THEN** the phase is denied

#### Scenario: Plain allow
- **WHEN** a consumer policy returns a decision with no outcome, no reason and no challenge
- **THEN** the policy allows

### Requirement: A negative session count is a failed count
The concurrent session policy SHALL treat a negative count from its session counter as a failed count, and SHALL deny with a too-many-sessions reason wrapping an error that names the impossible count.

#### Scenario: Counter answers minus one
- **WHEN** a policy with a maximum of 3 evaluates a login and the session counter answers −1 with no error
- **THEN** post-authentication is denied, and the reason matches the too-many-sessions error

### Requirement: Concurrent failed attempts record no more failures than the lockout allows
The lockout SHALL record a failure through the attempt store's atomic charge, before the password is checked, and only while no wait is owed and the window is below its ceiling. An attempt whose charge is refused SHALL be refused as locked without its password being checked. A success SHALL clear the identifier as before. An attempt that decides nothing, a dependency failure or a caller that ended its request, SHALL refund its charge.

#### Scenario: Burst at the moment a wait lapses
- **WHEN** `ada` has five failures, the wait they owe has just passed, and 40 logins for `ada` with wrong passwords arrive at the same time, from any number of sources and replicas sharing the attempt store
- **THEN** exactly one of them has its password checked, and `ada` has six failures
- **AND** the other 39 are refused as locked

#### Scenario: Owner's login after paced bursts
- **WHEN** an attacker sends a burst of 8 wrong passwords for `ada` each time her wait lapses, for 24 hours
- **THEN** `ada`'s failures in the window stay below the ceiling, and her correct password is accepted once her wait lapses

#### Scenario: Concurrent correct logins of one user
- **WHEN** `ada` has no failures and 8 logins for `ada` with her correct password arrive at the same time on one replica, with a failure threshold of 5
- **THEN** every one of them succeeds, and `ada` has no failures afterwards

#### Scenario: Outage refunds the charge
- **WHEN** a login's charge is taken and the password check then fails as a dependency failure
- **THEN** the login fails as a dependency failure, and the failure count is what it was before the login

### Requirement: Only a judged-wrong password advances the consecutive count
With a consecutive-failure cap configured, the consecutive count SHALL advance only for an attempt whose password was judged wrong. A charge that is refunded, or never judged, SHALL leave the count, its hold and its lock reports unchanged.

#### Scenario: Abandoned logins do not build a consecutive count
- **WHEN** the lockout has a consecutive-failure cap of 6, and 6 logins for `ada` each take their charge and then end before the password is judged
- **THEN** `ada`'s consecutive count is what it was before those logins, `ada` is not held, and no lock is reported
- **AND** her next login has its password checked

### Requirement: Held identifiers stay in the default attempt store until cleared
The documentation SHALL state that the default in-memory attempt store never ages out an identifier held by the consecutive-failure cap, so that held identifiers can fill it. Once they have, every new identifier SHALL be refused, as a full store fails closed, until a hold is cleared or the process restarts. A durable attempt store SHALL be named as the remedy.

#### Scenario: Store full of held identifiers
- **WHEN** the default store with capacity 3 holds three identifiers held by a cap of 6, and a login for a new username fails a year later
- **THEN** the login is denied as on any store error

#### Scenario: Durable store
- **WHEN** the same sequence runs against a durable attempt store
- **THEN** the login for the new username is judged on its own failures

## MODIFIED Requirements

### Requirement: Purging attempts cannot disarm lockout
The lockout policy SHALL purge stale attempts by each row's own retention, handing the store only the policy's own clock, so that no caller can supply a cutoff. Each failure SHALL be kept until the instant it was recorded plus the window of the policy that recorded it, and a purge SHALL remove only failures past that retention, whichever policy runs it. When a cap is configured, each consecutive count SHALL be kept until its newest failure plus the retention of the policy that advanced it; a purge SHALL remove only counts past it and SHALL never remove a hold. When the configured attempt store cannot purge, the purge SHALL fail with a purge-unsupported error rather than report zero removed. The default in-memory attempt store SHALL be able to purge. An attempt store SHALL refuse a zero instant and delete nothing.

#### Scenario: Recent attempts survive a purge
- **WHEN** failures for `ada` were recorded 5 and 20 minutes ago with a 15-minute window, and the policy purges through a store that can purge
- **THEN** only the 20-minute-old failure is removed

#### Scenario: Default in-memory store
- **WHEN** a policy using the default in-memory attempt store purges, with failures for `ada` recorded 5 and 20 minutes ago and a 15-minute window
- **THEN** only the 20-minute-old failure is removed

#### Scenario: Zero cutoff
- **WHEN** an attempt store that can purge is asked to delete what expired at the zero time
- **THEN** it refuses and deletes nothing

#### Scenario: Inactive counts are purged, holds are kept
- **WHEN** the policy is configured with a cap of 100 and the default retention, `ada` has a count of ten with its newest failure 31 days ago, `bob` became held 31 days ago, and the policy purges through a store that can purge
- **THEN** the count for `ada` is removed, and `bob` is still held

#### Scenario: Consumer store that cannot purge
- **WHEN** a policy using a consumer's attempt store that cannot purge purges
- **THEN** the purge-unsupported error is returned
