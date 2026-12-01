# Spec Delta

## ADDED Requirements

### Requirement: The last holder of a protected privilege cannot be removed
A consumer SHALL be able to name protected privileges, each a group, a resource and a privilege. When at least one user holds a protected privilege, any administrative change that would leave none holding it SHALL fail with the last-holder error and change nothing. By default no privilege SHALL be protected.

#### Scenario: Default protects nothing
- **WHEN** no privilege is protected and the only user holding `settings/roles/update` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Last holder deactivated
- **WHEN** `settings/roles/update` is protected, `root` is its only holder, and an administrator deactivates `root`
- **THEN** the call fails with the last-holder error and `root` is still active

#### Scenario: Another holder remains
- **WHEN** `settings/roles/update` is protected, `root` and `ops` both hold it, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Protected and unprotected privileges
- **WHEN** `settings/roles/update` is protected and a change removes the last holder of an unprotected privilege
- **THEN** the change succeeds

### Requirement: A holder is judged as the privilege authorizer judges a request
A user SHALL count as a holder of a protected privilege when the user is active and not deleted, and the user's primary assignment is in force at the time of the change, and that assignment's role either is a super role or grants the privilege with scope all. Group, resource and privilege names SHALL be compared as the authorizer compares them. A non-primary assignment, an assignment not yet started or already ended, and a grant with scope own SHALL NOT count.

#### Scenario: Super role counts
- **WHEN** `settings/roles/update` is protected, `admin` holds a super role and `root` holds a role granting the privilege, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Own scope does not count
- **WHEN** the only other user with `settings/roles/update` holds it with scope own, and the last scope-all holder is deactivated
- **THEN** the call fails with the last-holder error

#### Scenario: Non-primary grant does not count
- **WHEN** `ops` holds the granting role only as a non-primary assignment, and the only primary holder is deleted
- **THEN** the call fails with the last-holder error

#### Scenario: Expired assignment does not count
- **WHEN** `ops`'s granting assignment ended yesterday, and the only other holder is deactivated
- **THEN** the call fails with the last-holder error

#### Scenario: Names compared as the authorizer does
- **WHEN** `Settings / Roles / Update` is protected and the granting role stores `settings/roles/update`
- **THEN** that role's holders count as holders

### Requirement: Every administrative change that can remove a holder is judged
The protection SHALL judge every change that can remove a holder: replacing a role's grants, clearing a role's super flag, deleting a role with force, removing an assignment, adding a primary assignment, marking another assignment primary, deactivating a user, deleting a user, and importing a user. A change that cannot remove a holder SHALL NOT be judged.

#### Scenario: Grant replacement removes the privilege
- **WHEN** role `admin` is the only granting role, its only user is `root`, and its grants are replaced without `settings/roles/update`
- **THEN** the call fails with the last-holder error and the role's grants and version are unchanged

#### Scenario: Scope downgraded to own
- **WHEN** role `admin`'s grant of the protected privilege is replaced with scope own, and no other holder exists
- **THEN** the call fails with the last-holder error

#### Scenario: Primary moved away
- **WHEN** `root`'s primary assignment is the only holding one, and another of `root`'s assignments is marked primary
- **THEN** the call fails with the last-holder error

#### Scenario: Super flag cleared
- **WHEN** the only holder holds a super role whose role grants nothing else, and the role's super flag is cleared
- **THEN** the call fails with the last-holder error

#### Scenario: Import deactivates the last holder
- **WHEN** an import writes `root` as inactive and `root` is the only holder
- **THEN** the import fails with the last-holder error and `root` is unchanged

#### Scenario: Unrelated change is not judged
- **WHEN** `root` is the only holder and an administrator changes `root`'s display name
- **THEN** the change succeeds

### Requirement: An installation with no holder is not blocked
When no user holds a protected privilege before a change, the protection SHALL NOT refuse the change.

#### Scenario: Fresh installation
- **WHEN** `settings/roles/update` is protected and no user holds it yet, and an administrator removes an unrelated assignment
- **THEN** the change succeeds

### Requirement: Last-holder protection holds under concurrency
Changes that can remove a holder of the same protected privilege SHALL be judged one after another, so that concurrent changes can never together leave no holder when each alone would have left one.

#### Scenario: Two administrators remove the two last holders at once
- **WHEN** `root` and `ops` are the only holders, and `root` is deactivated and `ops`'s holding assignment is removed at the same time, repeated over many rounds
- **THEN** in every round exactly one change succeeds, the other fails with the last-holder error, and at least one holder remains

### Requirement: The protection judges holders at the time of each change
Holders SHALL be counted as of the change being made. An assignment that stops being in force later, because its end date passes, SHALL NOT be prevented by the protection.

#### Scenario: Holder's assignment expires
- **WHEN** `root` is the only holder through an assignment ending tomorrow, and no change is made
- **THEN** after tomorrow no user holds the privilege, and the protection reported nothing

### Requirement: A last-holder refusal is its own administration reason
A change refused by the protection SHALL fail with an error identifiable as the last-holder reason and no other administration reason. Its text SHALL name the protected privilege and SHALL NOT name any user.

#### Scenario: Refusal text
- **WHEN** deactivating `root` is refused by the protection of `settings/roles/update`
- **THEN** the error matches the last-holder reason, matches no other administration reason, names `settings/roles/update`, and does not contain `root`
