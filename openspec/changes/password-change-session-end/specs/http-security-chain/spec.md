## ADDED Requirements

### Requirement: A password change ends the user's other sessions unless the consumer opts out
By default, a password change at the resolve endpoint SHALL end every other session of the user before the consumer's change function runs, keeping the caller's sign-in and its rotated successor. If ending them fails, the request SHALL fail as a dependency failure and the function SHALL NOT run. A consumer SHALL be able to opt out; the opt-out's documentation SHALL state that sessions signed in with the old password then survive.

#### Scenario: Default ends other sessions
- **WHEN** `ada` is signed in on two devices and changes her password at the resolve endpoint from the first
- **THEN** the second device's session is refused afterwards, and the first device's session, rotated by the change, keeps working

#### Scenario: Other users untouched
- **WHEN** `ada` changes her password under the default
- **THEN** `bob`'s sessions keep working

#### Scenario: Ending fails
- **WHEN** the session store fails while ending `ada`'s other sessions during a change
- **THEN** the request fails as a dependency failure, the consumer's change function is not called, and `ada`'s password is unchanged

#### Scenario: Consumer opts out
- **WHEN** the consumer configures the opt-out, and `ada` changes her password from the first device
- **THEN** the second device's session keeps working

#### Scenario: Composes with cookie rotation
- **WHEN** the chain delivers sessions by cookie with rotation on password change, and `ada` changes her password
- **THEN** the response sets the cookie to the rotated successor, that successor works, and her other sessions are refused
