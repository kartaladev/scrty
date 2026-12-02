# Spec Delta

## ADDED Requirements

### Requirement: Concurrent password derivations are bounded by default
The built-in password authenticator SHALL run at most a fixed number of password derivations at once (verifications, decoys and the encode of a hash upgrade), by default `GOMAXPROCS` at construction and at least one. A verification, decoy or upgrade encode made without a held slot SHALL wait for one bounded only by its context, and SHALL never be refused as busy. The slots and the acquisition wait SHALL be replaceable; slots below one or a negative wait SHALL fail construction.

#### Scenario: Derivations bounded
- **WHEN** an authenticator with 2 slots receives 10 concurrent direct attempts whose derivations are held in flight
- **THEN** at most 2 derivations run at once, and the others wait without being refused

#### Scenario: Decoy without a held slot
- **WHEN** a decoy verification is asked while every slot is held, with a context that does not end
- **THEN** it waits for a slot and performs one full verification against the reference hash

#### Scenario: Context ends while waiting
- **WHEN** a direct attempt's context is cancelled while it waits for a slot
- **THEN** it fails with an error matching the context's error, and no slot leaks

#### Scenario: Upgrade encode
- **WHEN** a successful login's hash upgrade is encoded while every slot is held
- **THEN** the encode waits for a slot, and releases it before the upgraded hash is written

#### Scenario: Invalid configuration
- **WHEN** the consumer sets 0 slots, or a negative wait
- **THEN** construction fails with a configuration error naming the setting

#### Scenario: Default slots
- **WHEN** the authenticator is built without the option where `GOMAXPROCS` is 4
- **THEN** it holds 4 slots and an acquisition wait of two seconds

### Requirement: A verification slot is taken ahead and only that can be refused as busy
The authenticator SHALL offer taking a slot before an attempt. Taking one SHALL check the context first, wait at most the acquisition wait, two seconds by default, and otherwise refuse with the busy error. Derivations under a held slot SHALL NOT take another, only until it is released. An authentication manager SHALL take the slot of the member that decides passwords, and SHALL grant one without waiting when none offers slots.

#### Scenario: Busy at acquisition
- **WHEN** a caller asks for a slot of an authenticator with 1 slot and a wait of 0 while that slot is held
- **THEN** it is refused with the busy error

#### Scenario: Context already ended
- **WHEN** a caller asks for a slot with a cancelled context while a slot is free
- **THEN** it is refused with an error matching both the busy error and the context's error, and takes no slot

#### Scenario: Re-entry under a held slot
- **WHEN** a caller holds the only slot and then authenticates, through a manager, under it
- **THEN** the attempt is judged without waiting for a second slot

#### Scenario: Released slot is not reused
- **WHEN** a caller releases its slot and then authenticates with the same context while another caller holds the only slot
- **THEN** the attempt waits for a slot

#### Scenario: Manager without slots
- **WHEN** a manager none of whose members offers slots is asked for one
- **THEN** it grants one at once, and the release does nothing
