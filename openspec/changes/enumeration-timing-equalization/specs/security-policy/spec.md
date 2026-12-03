## MODIFIED Requirements

### Requirement: Lockout counts against the resolved account
At every password login, with or without login by email, an identifier that resolves to a user SHALL be locked, counted, held and cleared under that user's identifier, before the pre-authentication phase runs, so the username and the email share one budget and one hold. An identifier that resolves to no user, or to a record without a user identifier, SHALL be locked, counted, held and cleared under the dummy account derived from the identifier as presented (`identity-model`), so a refusal for it makes the same store calls, writes the same number of failures, and locks and holds on the same terms as a refusal for a user. The policy input SHALL carry that dummy account as its account, recognisable as a dummy subject. Where the authenticator resolves no identifiers, attempts SHALL be counted under the identifier as presented, as before.

#### Scenario: Shared budget
- **WHEN** login by email is on with a threshold of 5, three failures were made with `ada` and two with `ada@example.com`, her verified email
- **THEN** pre-authentication for `ada@example.com` is denied as locked, and so is pre-authentication for `ada`

#### Scenario: Held account through its email
- **WHEN** `ada` is held by the failure-streak cap and her verified email is presented
- **THEN** pre-authentication is refused as held, and no password is compared

#### Scenario: Unknown identifier
- **WHEN** login by email is on and `nobody@example.com` fails five times
- **THEN** the failures are counted under the dummy account derived from `nobody@example.com`, and pre-authentication for `nobody@example.com` is denied as locked

#### Scenario: Username-only login
- **WHEN** login by email is off, and five failures were made with `ada`, which names a user
- **THEN** the failures are counted under `ada`'s user identifier, and pre-authentication for `ada` is denied as locked

#### Scenario: Identifier shaped like an account key
- **WHEN** `ada` has five failures in the window, and the unknown identifier `user:` followed by `ada`'s user identifier is presented
- **THEN** pre-authentication for that identifier is allowed, and its failures are counted apart from `ada`'s

#### Scenario: Known and unknown cost the same
- **WHEN** a refused password is recorded once for `ada`, which names a user, and once for the unknown identifier `nobody`
- **THEN** both refusals make the same lockout store calls in the same order, and each records two failures in one write

#### Scenario: Account without a user identifier
- **WHEN** the loader answers `ada` with a record whose user identifier is empty
- **THEN** the attempt is refused as for an unknown identifier and counted under the dummy account derived from `ada`

#### Scenario: Full in-memory store
- **WHEN** login by email is on, the in-memory attempt store is full and holds `ada`'s account record, and five wrong passwords are posted for her, each typed as a different case variant of her email
- **THEN** the five failures are counted under her account, and pre-authentication for `ada` is denied as locked

#### Scenario: No identifier resolution
- **WHEN** the consumer's authenticator resolves no identifiers and `ada` fails five times
- **THEN** the failures are counted under `ada` as presented

## ADDED Requirements

### Requirement: A dummy account is never reported as a user
A lockout observer report, a security event and a log record for an attempt counted under a dummy account SHALL name the identifier as submitted, as they did before for an identifier that resolved to no user, and SHALL NOT name the dummy account as a user.

#### Scenario: Observer told of an unknown identifier's lock
- **WHEN** the consumer supplies an observer and `nobody` fails a fifth time within the window
- **THEN** the observer is told that `nobody`, as submitted, is locked with five failures, and nothing names a user

#### Scenario: Failed-login event for an unknown identifier
- **WHEN** a sink watches events and `nobody` fails a login
- **THEN** the failed-login event carries no user
