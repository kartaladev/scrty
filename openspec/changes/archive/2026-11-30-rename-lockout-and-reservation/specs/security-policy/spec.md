# Spec Delta

## RENAMED Requirements

- FROM: `### Requirement: With email login, lockout counts against the resolved account`
- TO: `### Requirement: Lockout counts against the resolved account`

## MODIFIED Requirements

### Requirement: Lockout counts against the resolved account
At every password login, with or without login by email, an identifier that resolves to a user SHALL be locked, counted, held and cleared under that user's identifier, before the pre-authentication phase runs, so the username and the email share one budget and one hold. An identifier that resolves to no user SHALL be counted under the identifier as presented.

#### Scenario: Shared budget
- **WHEN** login by email is on with a threshold of 5, three failures were made with `ada` and two with `ada@example.com`, her verified email
- **THEN** pre-authentication for `ada@example.com` is denied as locked, and so is pre-authentication for `ada`

#### Scenario: Held account through its email
- **WHEN** `ada` is held by the failure-streak cap and her verified email is presented
- **THEN** pre-authentication is refused as held, and no password is compared

#### Scenario: Unknown identifier
- **WHEN** login by email is on and `nobody@example.com` fails five times
- **THEN** the failures are counted under `nobody@example.com`

#### Scenario: Username-only login
- **WHEN** login by email is off, and five failures were made with `ada`, which names a user
- **THEN** the failures are counted under `ada`'s user identifier, and pre-authentication for `ada` is denied as locked

#### Scenario: Identifier shaped like an account key
- **WHEN** `ada` has five failures in the window, and the unknown identifier `user:` followed by `ada`'s user identifier is presented
- **THEN** pre-authentication for that identifier is allowed, and its failures are counted apart from `ada`'s

#### Scenario: Known and unknown cost the same
- **WHEN** a refused password is recorded once for `ada`, which names a user, and once for the unknown identifier `nobody`
- **THEN** both refusals make the same lockout store calls in the same order, and each records both of its failures in one write

#### Scenario: Account without a user identifier
- **WHEN** the loader answers `ada` with a record whose user identifier is empty
- **THEN** the attempt is refused as for an unknown identifier and counted under `ada` as presented

#### Scenario: Full in-memory store
- **WHEN** login by email is on, the in-memory attempt store is full and holds `ada`'s account record, and five wrong passwords are posted for her, each typed as a different case variant of her email
- **THEN** the five failures are counted under her account, and pre-authentication for `ada` is denied as locked

### Requirement: Resolving an identifier for lockout loads the user once
At every password login, the user found while resolving the identifier for lockout SHALL be the user the provider authenticates, without a second load, so a user changed between the two cannot be locked under one account and authenticated as another.

#### Scenario: One load
- **WHEN** login by email is on and `ada@example.com` is presented
- **THEN** the username lookup and the email lookup are each made at most once for the attempt

#### Scenario: One load without login by email
- **WHEN** login by email is off and `ada` is presented
- **THEN** the username lookup is made exactly once for the attempt

#### Scenario: Lookup fails before the lockout
- **WHEN** the username lookup fails with a connection error
- **THEN** the attempt is refused as unavailable after one decoy verification, the lockout is not consulted, and no failure is recorded

### Requirement: Lockout transitions can be observed
By default, the lockout policy SHALL report nothing. A consumer SHALL be able to supply an observer, told of every recorded failure that leaves its key locked (owing a wait, at the ceiling, or under the sliding lock), of the failure that makes a key held, of every clearing of a key that had failures in the window, and of every clearing that lifts a hold. Each report SHALL carry the key (the account, else the identifier as submitted), the kind, the failure count and the time. The observer SHALL NOT be able to change any decision or error.

#### Scenario: No observer by default
- **WHEN** a policy built with no observer records a fifth failure for `ada`
- **THEN** the failure is recorded and nothing else is reported

#### Scenario: Threshold reached
- **WHEN** the consumer supplies an observer, and four failures then a fifth for `ada` are recorded within the window
- **THEN** the observer is told nothing for the first four, and is told that `ada` is locked with five failures at the time of the fifth

#### Scenario: Each further locking failure is reported
- **WHEN** the consumer supplies an observer, `ada` has five failures in the window, and a sixth is recorded
- **THEN** the observer is told that `ada` is locked with six failures

#### Scenario: Ceiling reached
- **WHEN** the consumer supplies an observer, and a hundredth failure for `ada` is recorded within the window
- **THEN** the observer is told that `ada` is at the ceiling with one hundred failures

#### Scenario: Cleared
- **WHEN** the consumer supplies an observer, `ada` has three failures in the window, and its failures are cleared
- **THEN** the observer is told that `ada` was cleared

#### Scenario: Clearing nothing is not reported
- **WHEN** the consumer supplies an observer, `ada` has no failures in the window, and its failures are cleared
- **THEN** the observer is told nothing

#### Scenario: Unknown and known identifiers are reported alike
- **WHEN** the consumer supplies an observer, and five failures are recorded for `ada`, which has an account, and five for `nobody`, which does not
- **THEN** the observer is told that each is locked, with the same kind and count, the report for `ada` naming her account and the report for `nobody` naming the identifier

#### Scenario: Held
- **WHEN** the consumer supplies an observer, the policy is configured with a cap of 20, and the twentieth consecutive failure for `ada` is recorded
- **THEN** the observer is told that `ada` is held with twenty failures, once

#### Scenario: Hold lifted
- **WHEN** the consumer supplies an observer, `ada` is held, and its failures are cleared
- **THEN** the observer is told that the hold on `ada` was lifted

## ADDED Requirements

### Requirement: A rename leaves lockout state with the account
A username change SHALL NOT move, clear or copy lockout state. The renamed account SHALL keep its failures, its consecutive count and any hold under its new username and its email. The old username, once another user holds it, SHALL resolve to that user and carry none of the renamed account's state.

#### Scenario: Held account renamed
- **WHEN** `ada` is held by the failure-streak cap and is renamed to `ada.lovelace`
- **THEN** pre-authentication for `ada.lovelace` is denied as held

#### Scenario: Next holder of the old username
- **WHEN** `ada`, held, is renamed to `ada.lovelace`, and a new user is then created with the username `ada`
- **THEN** pre-authentication for `ada` is allowed

#### Scenario: Old username with no holder
- **WHEN** `ada` is renamed to `ada.lovelace`, and five failures are then made with `ada`, which names no user
- **THEN** pre-authentication for `ada` is denied as locked, as for any unknown identifier, and `ada.lovelace` is not affected

### Requirement: Lockout state is read and written only under a key that names an account or an identifier
The lockout policy's record, reset and attempt view SHALL accept only a key that names an account or an identifier. A missing key, or a string that is neither kind, SHALL be refused with an invalid-key error before the attempt store is called, so a failure recorded under a bare username is never silently left unjudged. An administrator's unlock SHALL clear an account by its user identifier.

#### Scenario: Bare username through the view
- **WHEN** a consumer records a failure through the policy's attempt view under the string `ada`
- **THEN** the call fails with the invalid-key error and the store is not called

#### Scenario: Missing key
- **WHEN** the policy's reset is called with no key
- **THEN** the call fails with the invalid-key error and nothing is cleared

#### Scenario: Unlock by account
- **WHEN** `ada` is held and the policy's reset is called with her account
- **THEN** pre-authentication for `ada` and for her verified email is allowed
