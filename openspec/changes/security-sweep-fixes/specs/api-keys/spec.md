## MODIFIED Requirements

### Requirement: A key expires when issued with a lifetime
A key issued with a positive lifetime SHALL expire at its issue time plus that lifetime, and SHALL be accepted only while now is not after its expiry. A key issued with a lifetime of zero SHALL never expire, and this SHALL be documented on the issuance operation. A negative lifetime SHALL be refused with the configuration error and no key SHALL be stored, because it is what a deadline already in the past produces.

#### Scenario: Expired key
- **WHEN** a key is issued with a lifetime of 7 days and verified 8 days later
- **THEN** verification fails with the verification-failed error

#### Scenario: Non-expiring key
- **WHEN** a key is issued with a lifetime of zero and verified 5 years later
- **THEN** verification succeeds

#### Scenario: Negative lifetime
- **WHEN** a key is issued with a lifetime of minus one hour
- **THEN** issuance fails with an error matching the configuration error and no key is stored
