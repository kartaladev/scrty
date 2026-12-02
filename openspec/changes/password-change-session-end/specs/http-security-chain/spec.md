## ADDED Requirements

### Requirement: A password change ends the user's other sessions unless the consumer opts out
By default, after the consumer's change function succeeds at the resolve endpoint, the chain SHALL end every other session of the user, keeping the session the request arrived with and its rotated successor. A refused change SHALL end nothing. A failure to end them SHALL NOT undo the change: it SHALL be logged and reported as a security event. A consumer SHALL be able to opt out; the opt-out's documentation SHALL state that other sessions then survive.

#### Scenario: Default ends other sessions
- **WHEN** `ada` is signed in on two devices and changes her password at the resolve endpoint from the first
- **THEN** the second device's session is refused afterwards, and the first device's session keeps working

#### Scenario: Other users untouched
- **WHEN** `ada` changes her password under the default
- **THEN** `bob`'s sessions keep working

#### Scenario: Refused change ends nothing
- **WHEN** `ada`'s change is refused by the consumer's change function, for example because the new password was used before
- **THEN** her other sessions keep working

#### Scenario: Ending fails
- **WHEN** the session store fails while ending `ada`'s other sessions after her change
- **THEN** the change succeeds, her new password authenticates, and a security event reports that her sessions were not ended

#### Scenario: Consumer opts out
- **WHEN** the consumer configures the opt-out, and `ada` changes her password from the first device
- **THEN** the second device's session keeps working

#### Scenario: Composes with cookie rotation
- **WHEN** the chain delivers sessions by cookie with rotation on password change, and `ada` changes her password
- **THEN** the response sets the cookie to the rotated successor, the successor works, the arriving session keeps working within its grace window, and her other sessions are refused

#### Scenario: Old-password sign-in during the change
- **WHEN** a sign-in with `ada`'s old password completes while her change function runs
- **THEN** that sign-in's session is refused once the change has succeeded

## MODIFIED Requirements

### Requirement: A password change keeps provider grants unless the consumer chooses otherwise
By default a password change through the chain SHALL NOT revoke the user's provider grants, except that when the change ends the user's other sessions, the grants those sign-ins hold without `offline_access` SHALL end with them, as when the user ends their other sessions. A consumer MAY configure the password change to revoke every grant of the user. A failure to revoke them SHALL then fail the change as a dependency failure, before the new password is written.

#### Scenario: Default
- **WHEN** a user resolves a required password change, under the default
- **THEN** the user's grants holding `offline_access`, and the grants of the caller's own sign-in, keep working

#### Scenario: Grants of ended sign-ins
- **WHEN** a user holds a grant without `offline_access` from another sign-in, and changes their password under the default
- **THEN** that grant is refused afterwards

#### Scenario: Consumer revokes on password change
- **WHEN** the consumer configures the change to revoke grants, and a user resolves a required password change
- **THEN** every grant of that user is refused afterwards
