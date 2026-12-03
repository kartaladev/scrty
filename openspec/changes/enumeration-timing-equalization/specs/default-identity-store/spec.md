## ADDED Requirements

### Requirement: Loading a user costs one round trip whether the user is found or not
Loading a user by username, by email or by user reference SHALL make exactly one statement to the database, whether a user is found or not, and whatever organization, group and grants the user has, while returning the complete stored record as before. This holds for every default store over every supported driver. Input that returns before any statement, such as an empty or unstorable value, SHALL return before any statement for every user alike.

#### Scenario: Found and missing cost the same
- **WHEN** `ada`, who has an organization in a group and two grants, is loaded by username, and so is `nobody`, who does not exist
- **THEN** each load makes exactly one statement, and `ada`'s result carries her organization, group and both grants

#### Scenario: Loading by email
- **WHEN** a user is loaded by verified email, and so is an address no user holds
- **THEN** each load makes exactly one statement

#### Scenario: Grants keep their order in the single statement
- **WHEN** a user with three grants, the second one primary, is loaded
- **THEN** the primary grant is listed first, then the others in their stored order
