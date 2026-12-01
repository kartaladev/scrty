# Spec Delta

## ADDED Requirements

### Requirement: Concurrent password verifications are bounded by default
The built-in password authenticator SHALL run at most a fixed number of password verifications at once, by default `GOMAXPROCS` at construction and at least one. An attempt that cannot take a slot within the wait bound, two seconds by default, or whose context has ended, SHALL be refused with the busy error without loading the user or verifying anything. The slots and the wait SHALL be replaceable; slots below one or a negative wait SHALL fail construction.

#### Scenario: Burst beyond the slots
- **WHEN** an authenticator with 2 slots and a wait of 0 receives 10 concurrent attempts whose verifications are held in flight
- **THEN** at most 2 verifications run at once, and the other attempts are refused with the busy error without a user lookup

#### Scenario: Waiting attempt gets a slot
- **WHEN** an authenticator with 1 slot and a wait of 2 seconds receives a second attempt while the first verification takes 100 milliseconds
- **THEN** the second attempt waits and is judged normally

#### Scenario: Context already ended
- **WHEN** an attempt arrives with a cancelled context while a slot is free
- **THEN** it is refused with an error matching both the busy error and the context's error, and takes no slot

#### Scenario: Context ends while waiting
- **WHEN** an attempt's context is cancelled while it waits for a slot
- **THEN** it is refused with an error matching both the busy error and the context's error, and no slot leaks

#### Scenario: Invalid configuration
- **WHEN** the consumer sets 0 slots, or a negative wait
- **THEN** construction fails with a configuration error naming the setting

#### Scenario: Default slots
- **WHEN** the authenticator is built without the option where `GOMAXPROCS` is 4
- **THEN** it holds 4 slots and a wait of two seconds

### Requirement: A verification slot can be taken ahead of the verification
The built-in password authenticator, and an authentication manager over it, SHALL offer a way to take a verification slot before the attempt, subject to the same wait and busy refusal. A verification or decoy made under a slot taken this way SHALL NOT take another. A decoy made without a held slot SHALL wait for one bounded only by its context, so it always spends its work unless the context ends.

#### Scenario: Slot taken ahead
- **WHEN** a caller takes a slot from an authenticator with 1 slot and then authenticates under it
- **THEN** the attempt is judged without waiting for a second slot

#### Scenario: Decoy without a held slot
- **WHEN** a decoy verification is asked while every slot is held, with a context that does not end
- **THEN** it waits for a slot and performs one full verification against the reference hash

#### Scenario: Another authenticator's slot
- **WHEN** a caller holds a slot of one authenticator and authenticates through another
- **THEN** the second authenticator takes its own slot
