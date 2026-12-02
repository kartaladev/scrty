# Spec Delta

## MODIFIED Requirements

### Requirement: Administration errors carry one reason each
Every administration failure the application can act on SHALL be identifiable by exactly one reason: not found, already exists (naming the field), still assigned, stale update, unknown privilege, invalid input, no actor, sessions not revoked (for a committed rename, deactivation, deletion or administrator's password set whose opted-in session or grant revocation failed), or last holder (for a change refused by last-holder protection). A storage failure SHALL match none of them. Error text SHALL NOT contain a username, email, attribute value or password hash.

#### Scenario: Storage outage
- **WHEN** the store's connection fails during an update
- **THEN** the error matches none of the administration reasons

#### Scenario: No identifiers in text
- **WHEN** creating `ada@example.com` fails because the email is taken
- **THEN** the error text does not contain `ada@example.com`

#### Scenario: Sessions not revoked
- **WHEN** a rename commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, and the text contains neither username

#### Scenario: Sessions not revoked after a deletion
- **WHEN** the deletion of `ada` commits and the configured session revoker then fails
- **THEN** the error matches the sessions-not-revoked reason and the revoker's error, `ada` loads as not found, and one user-deleted event was emitted

#### Scenario: Last holder
- **WHEN** deactivating `root` is refused by the protection of group `settings`, resource `roles`, privilege `update`
- **THEN** the error matches the last-holder reason and no other, names `settings/roles/update`, and does not contain `root`

## ADDED Requirements

### Requirement: The last holder of a protected privilege cannot be removed
A consumer SHALL be able to name protected privileges, each a group, a resource and a privilege. When at least one user holds a protected privilege, any administrative change that would leave none holding it SHALL fail with the last-holder error and change nothing. By default no privilege SHALL be protected.

#### Scenario: Default protects nothing
- **WHEN** no privilege is protected and the only user holding group `settings`, resource `roles`, privilege `update` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Last holder deactivated
- **WHEN** that privilege is protected, `root` is its only holder, and an administrator deactivates `root`
- **THEN** the call fails with the last-holder error and `root` is still active

#### Scenario: Another holder remains
- **WHEN** that privilege is protected, `root` and `ops` both hold it, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Protected and unprotected privileges
- **WHEN** one privilege is protected and a change removes the last holder of another, unprotected privilege
- **THEN** the change succeeds

#### Scenario: Second of two protected privileges
- **WHEN** two privileges are protected and a change removes the last holder of the second only
- **THEN** the call fails with the last-holder error naming the second

### Requirement: A holder is judged as the default privilege authorizer judges a request
A user SHALL count as a holder when active and not deleted, and the first primary assignment in force at the time of the change, by assignment order, has a non-blank role that is a super role or grants the privilege with scope all. Names SHALL be compared as the default authorizer does, trimming and folding ASCII only; scope and role names exactly. Non-primary or out-of-force assignments and own scope SHALL NOT count.

#### Scenario: Super role counts
- **WHEN** `admin` holds a super role and `root` holds a granting role, and `root` is deactivated
- **THEN** the deactivation succeeds

#### Scenario: Own scope does not count
- **WHEN** the only other user with the privilege holds it with scope own, and the last scope-all holder is deactivated
- **THEN** the call fails with the last-holder error

#### Scenario: Non-primary grant does not count
- **WHEN** `ops` holds the granting role only as a non-primary assignment, and the only primary holder is deleted
- **THEN** the call fails with the last-holder error

#### Scenario: Assignment window boundaries
- **WHEN** at the time of the change one assignment's end equals that time and another's start equals that time
- **THEN** the first does not count and the second counts

#### Scenario: Names folded as ASCII only
- **WHEN** the protected privilege is `update` and the only granting row stores `Update\t`, and another stores `update` spelled with a non-ASCII letter that folds to `u`
- **THEN** the first row's holders count and the second row's do not

### Requirement: Every administrative change that can remove a holder is judged
The protection SHALL judge every change that can remove a holder: replacing a role's grants, clearing a role's super flag, deleting a role with force, removing an assignment, adding a primary assignment, marking another assignment primary, deactivating a user, deleting a user, importing a user, and an identity-port update that names roles. A change that cannot remove a holder SHALL NOT be judged and SHALL NOT wait on the protection.

#### Scenario: Grant replacement removes the privilege
- **WHEN** role `admin` is the only granting role, its only user is `root`, and its grants are replaced without the privilege
- **THEN** the call fails with the last-holder error and the role's grants and version are unchanged

#### Scenario: Scope downgraded to own
- **WHEN** role `admin`'s grant of the protected privilege is replaced with scope own, and no other holder exists
- **THEN** the call fails with the last-holder error

#### Scenario: Same grants re-sent
- **WHEN** role `admin`'s grants are replaced with exactly the grants it has, and `root` is its only holder
- **THEN** the call succeeds

#### Scenario: Primary moved away
- **WHEN** `root`'s primary assignment is the only holding one, and another of `root`'s assignments is marked primary
- **THEN** the call fails with the last-holder error

#### Scenario: Super flag cleared
- **WHEN** the only holder holds a super role that grants nothing else, and the role's super flag is cleared
- **THEN** the call fails with the last-holder error

#### Scenario: Import deactivates the last holder
- **WHEN** an import writes `root` as inactive and `root` is the only holder
- **THEN** the import fails with the last-holder error and `root` is unchanged

#### Scenario: Unrelated change does not wait
- **WHEN** a judged change of the protected privilege holds its serialisation point, and an administrator changes `root`'s display name
- **THEN** the display-name change completes without waiting for the judged change

### Requirement: An installation with no holder is not blocked
When no user holds a protected privilege before a change, the protection SHALL NOT refuse the change, and the store SHALL log, without user identifiers, that the protected privilege has no holder.

#### Scenario: Fresh installation
- **WHEN** a privilege is protected and no user holds it yet, and an administrator removes an unrelated assignment
- **THEN** the change succeeds and a log line names the privilege as having no holder

#### Scenario: Already-inactive last holder deleted
- **WHEN** the only user with the granting role is already inactive, and that user is deleted
- **THEN** the deletion succeeds

### Requirement: Last-holder protection holds under concurrency
Changes that can remove a holder of the same protected privilege SHALL be judged one after another, so that concurrent changes can never together leave no holder when each alone would have left one.

#### Scenario: Two administrators remove the two last holders at once
- **WHEN** `root` and `ops` are the only holders, and `root` is deactivated and `ops`'s holding assignment is removed at the same time, repeated over many rounds
- **THEN** in every round exactly one change succeeds, the other fails with the last-holder error, and at least one holder remains

### Requirement: The protection judges holders at the time of each change
Holders SHALL be counted at the store's clock time of the change. An assignment that stops being in force later, because its end date passes, SHALL NOT be prevented by the protection.

#### Scenario: Holder's assignment expires
- **WHEN** `root` is the only holder through an assignment ending at a time T, and the store's clock is later than T when an unrelated assignment is removed
- **THEN** the removal succeeds, since no holder was in force before it
