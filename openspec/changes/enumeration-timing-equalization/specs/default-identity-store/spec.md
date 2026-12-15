## ADDED Requirements

### Requirement: Loading a user costs one round trip whether the user is found or not
Loading a user by username, by email or by user reference SHALL make exactly one statement to the database, whether a user is found or not, and whatever organization, group and grants the user has, while returning the complete stored record as before. This holds for every default store over every supported driver. Input that returns before any statement, such as an empty or unstorable value, SHALL return before any statement for every user alike.

#### Scenario: Found and missing cost the same
- **WHEN** `ada`, who has an organization in a group and two grants, is loaded by username, and so is `nobody`, who does not exist
- **THEN** each load makes exactly one statement, and `ada`'s result carries her organization, group and both grants

#### Scenario: Email change survives the single statement
- **WHEN** `ada`'s email changed an hour ago and she is loaded by verified email
- **THEN** the load makes exactly one statement, and the record carries when her email changed, so a reset request still meets the email-change cool-down

#### Scenario: Loading by email
- **WHEN** a user is loaded by verified email, and so is an address no user holds
- **THEN** each load makes exactly one statement

#### Scenario: Grants keep their order in the single statement
- **WHEN** a user with three grants, the second one primary and the other two at the same position, is loaded
- **THEN** the primary grant is listed first, then the others by position and then by grant identifier, as before

#### Scenario: Times survive any session time zone
- **WHEN** a user whose grant has a validity window is loaded over a connection whose session time zone is not UTC
- **THEN** the window's start and end equal the stored instants to the microsecond
