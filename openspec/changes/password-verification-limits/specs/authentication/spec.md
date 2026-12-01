# Spec Delta

## ADDED Requirements

### Requirement: Concurrent password verifications are bounded by default
The built-in password authenticator SHALL run at most a fixed number of password verifications at once, by default the usable processor count (at least one). A slot SHALL be taken before the user is resolved and cover the reference verification. An attempt waiting past the wait bound, two seconds by default, or whose context ends, SHALL be refused as busy without resolving or verifying. Slots and wait SHALL be replaceable; slots below one or a negative wait fail construction.

#### Scenario: Burst beyond the slots
- **WHEN** an authenticator with 2 slots and a wait of 0 receives 10 concurrent attempts whose verifications are held in flight
- **THEN** at most 2 verifications run at once, and the other attempts are refused with the busy error without a user lookup

#### Scenario: Waiting attempt gets a slot
- **WHEN** an authenticator with 1 slot and a wait of 2 seconds receives a second attempt while the first verification takes 100 milliseconds
- **THEN** the second attempt waits and is judged normally

#### Scenario: Unknown users take slots too
- **WHEN** the slots are all held by attempts for unknown usernames
- **THEN** an attempt for a known user waits or is refused as busy, the same as one for an unknown user

#### Scenario: Context ends while waiting
- **WHEN** an attempt's context is cancelled while it waits for a slot
- **THEN** it is refused with an error matching both the busy error and the context's error, and no slot leaks

#### Scenario: Invalid configuration
- **WHEN** the consumer sets 0 slots, or a negative wait
- **THEN** construction fails with a configuration error naming the setting

#### Scenario: Default slots
- **WHEN** the authenticator is built without the option on a process whose usable processor count is 4
- **THEN** it holds 4 slots and a wait of two seconds
