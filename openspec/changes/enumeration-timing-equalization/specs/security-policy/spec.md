## MODIFIED Requirements

### Requirement: Lockout counts against the resolved account
At every password login, with or without login by email, an identifier that resolves to a user SHALL be locked, counted, held and cleared under that user's identifier, before the pre-authentication phase runs, so the username and the email share one budget and one hold. An identifier that resolves to no user SHALL be counted under the identifier in the form the loader matches it (`identity-model`), so case variants that would reach one account share one budget whether an account exists or not.

#### Scenario: Shared budget
- **WHEN** login by email is on with a threshold of 5, three failures were made with `ada` and two with `ada@example.com`, her verified email
- **THEN** pre-authentication for `ada@example.com` is denied as locked, and so is pre-authentication for `ada`

#### Scenario: Held account through its email
- **WHEN** `ada` is held by the failure-streak cap and her verified email is presented
- **THEN** pre-authentication is refused as held, and no password is compared

#### Scenario: Unknown identifier
- **WHEN** login by email is on and `nobody@example.com` fails five times
- **THEN** the failures are counted under `nobody@example.com`

#### Scenario: Case variants of an unknown email
- **WHEN** login by email is on and `Nobody@Example.com`, `NOBODY@example.com` and `nobody@example.COM` fail, with no account for that address
- **THEN** all three failures are counted under `nobody@example.com`, as case variants of an account's email are counted under that account

#### Scenario: Username-only login
- **WHEN** login by email is off, and five failures were made with `ada`, which names a user
- **THEN** the failures are counted under `ada`'s user identifier, and pre-authentication for `ada` is denied as locked

#### Scenario: Identifier shaped like an account key
- **WHEN** `ada` has five failures in the window, and the unknown identifier `user:` followed by `ada`'s user identifier is presented
- **THEN** pre-authentication for that identifier is allowed, and its failures are counted apart from `ada`'s

#### Scenario: Known and unknown cost the same
- **WHEN** one wrong password is posted for `ada`, which names a user, and one for the unknown identifier `nobody`
- **THEN** both make the same lockout store calls in the same order, and each charges two failures in one write, before the password is checked

#### Scenario: Account without a user identifier
- **WHEN** the loader answers `ada` with a record whose user identifier is empty
- **THEN** the attempt is refused as for an unknown identifier and counted under `ada` as presented

#### Scenario: Full in-memory store
- **WHEN** login by email is on, the in-memory attempt store is full and holds `ada`'s account record, and five wrong passwords are posted for her, each typed as a different case variant of her email
- **THEN** the five failures are counted under her account, and pre-authentication for `ada` is denied as locked

## ADDED Requirements

### Requirement: An unknown identifier's charge writes as much as a known one's
A login for an identifier that names no user SHALL charge two failure rows, as one for a user does: under its key, and, when that equals the identifier as typed, under a shadow key from its dummy subject (`identity-model`). A refund SHALL remove both. A shadow key SHALL never be judged, reported, cleared or shown as a user, and SHALL age out with the window. This holds for form login and Basic, and for an attempt store without a charge.

#### Scenario: Shadow row for an unknown identifier
- **WHEN** a wrong password is posted for the unknown identifier `nobody`
- **THEN** two failures are charged in one write, one under `nobody` and one under the shadow key, and pre-authentication for `nobody` reads only `nobody`'s count

#### Scenario: Refund removes the shadow
- **WHEN** a login for the unknown identifier `nobody` takes its charge and the client then hangs up before the password is checked
- **THEN** both failures are removed, and `nobody`'s count is what it was before the login

#### Scenario: Attempt store without a charge
- **WHEN** the consumer's attempt store offers neither a charge nor a pair write, and a wrong password is posted for `nobody`
- **THEN** one failure is recorded under `nobody` and one under the shadow key, as two are for a user

#### Scenario: Observer not told of the shadow
- **WHEN** the consumer supplies an observer and `nobody` fails a fifth time within the window
- **THEN** the observer is told that `nobody` is locked with five failures, and is told nothing about the shadow key

#### Scenario: Basic authentication
- **WHEN** Basic authentication refuses a password for `ada`, which names a user, and for the unknown identifier `nobody`
- **THEN** both make the same lockout store calls and each charges two failures
