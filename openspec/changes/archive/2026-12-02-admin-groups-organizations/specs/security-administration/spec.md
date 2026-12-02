# Spec Delta

## MODIFIED Requirements

### Requirement: Users can be listed with search, filters and bounded pages
Listing users SHALL accept a search text, an active filter, a role filter, an attribute filter by exact match, an organization filter, a group filter, and a page size. Search SHALL match username, display name and email, ignoring case, with the search text's wildcard characters taken literally. The organization filter SHALL keep users whose organization is the one named; the group filter SHALL keep users whose organization belongs to the group named. By default, pages SHALL be continued by an opaque cursor; a caller MAY instead page by offset. Deleted users SHALL NOT be listed.

#### Scenario: Search is literal
- **WHEN** users `a_b` and `axb` exist and the list is searched for `a_b`
- **THEN** only `a_b` is listed

#### Scenario: Filter by role and attribute
- **WHEN** the list is filtered to role `sales` and attribute `job_title` equal to `Manager`
- **THEN** only live users holding a `sales` grant and that attribute value are listed

#### Scenario: Paging
- **WHEN** 120 users match and the page size is 50
- **THEN** three pages are returned in a stable order, and the third holds 20 users and no cursor

#### Scenario: Filter by organization
- **WHEN** `ada` belongs to organization `acme`, `bob` to `globex` and `cy` to none, and the list is filtered to `acme`
- **THEN** only `ada` is listed

#### Scenario: Filter by group
- **WHEN** organizations `acme` and `initech` belong to group `suppliers`, and the list is filtered to group `suppliers`
- **THEN** exactly the live users of `acme` and `initech` are listed

#### Scenario: Organization and group that do not meet
- **WHEN** the list is filtered to organization `acme` and to group `surveyors`, which `acme` is not in
- **THEN** the list is empty and the call succeeds

#### Scenario: Unknown organization filter
- **WHEN** the list is filtered to an organization identifier that names no organization
- **THEN** the list is empty and the call succeeds

#### Scenario: Identifier the store cannot represent
- **WHEN** the list is filtered to an organization identifier the store cannot represent
- **THEN** the call fails with the invalid-input error

### Requirement: Matching users can be counted
The service SHALL count the live users that match a filter's search, active, role, attribute, organization and group criteria, by the same rules as listing. A filter's page size, offset and cursor SHALL NOT affect the count. Deleted users SHALL NOT be counted.

#### Scenario: Count beside a page
- **WHEN** 999 live users match a search and the list is asked for offset 0 with a page size of 10
- **THEN** the page holds 10 users and the count of the same filter is 999

#### Scenario: Deleted users are not counted
- **WHEN** 3 users match a search and one of them is soft-deleted
- **THEN** the count is 2

#### Scenario: Count by group
- **WHEN** group `suppliers` has two organizations with 4 and 3 live users
- **THEN** the count filtered to group `suppliers` is 7

## ADDED Requirements

### Requirement: Groups and organizations are administered as services
The library SHALL offer a group service and an organization service that create, read, list, update and delete records. A group SHALL carry an identifier, a name and whether it is internal; an organization SHALL carry an identifier, a name and an optional group. Each record SHALL carry a version. Every write SHALL name its actor. Identifiers SHALL be opaque to the services; the store decides which it can represent.

#### Scenario: Create a group
- **WHEN** an administrator creates a group named `Suppliers` that is not internal, giving no identifier
- **THEN** the group is stored with a generated identifier and version 1, and is returned

#### Scenario: Create with a given identifier
- **WHEN** an administrator creates an organization with identifier `6f1c2a52-6a3e-4c55-9d1e-0c1f3b5a7e21`
- **THEN** the organization is stored under that identifier

#### Scenario: Identifier taken
- **WHEN** an administrator creates a group with an identifier another group already has
- **THEN** the call fails with the already-exists error naming the identifier field and nothing is written

#### Scenario: Identifier the store cannot represent
- **WHEN** an organization is created with the identifier `acme-1` on a store whose identifiers are UUIDs
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Read an unknown record
- **WHEN** a group is read by an identifier no group has
- **THEN** the call fails with the not-found error

#### Scenario: Write without an actor
- **WHEN** an organization is created with no actor in the context
- **THEN** the call fails with the no-actor error and nothing is written

#### Scenario: Invalid name
- **WHEN** a group is created with a blank name, a name longer than the library's text bound, or a name containing a NUL character
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Names are not unique
- **WHEN** two organizations are created with the name `Acme`
- **THEN** both are stored with distinct identifiers

#### Scenario: Consumer identifier generator and page bounds
- **WHEN** the consumer gives the services its own identifier generator and page bounds
- **THEN** created records use the generator's identifiers and lists use those bounds

### Requirement: Group and organization updates are conditional on the version the caller read
Every update or delete of a group or an organization SHALL name the version the caller read. When the stored version differs, the call SHALL change nothing and fail with the stale-update error. An update that names no field SHALL fail with the invalid-input error. A committed update SHALL raise the version by one, and when it changed no stored value SHALL emit its event with no changed field.

#### Scenario: Stale rename
- **WHEN** two administrators read group `Suppliers` at version 3 and both rename it
- **THEN** the first rename succeeds at version 4 and the second fails with the stale-update error

#### Scenario: Empty change
- **WHEN** an organization is updated with a change that names no field
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Same values re-sent
- **WHEN** an organization at version 2 is updated with its current name and group
- **THEN** the call succeeds at version 3 and one organization-updated event names no field

### Requirement: An organization names only an existing group
Creating or updating an organization with a group SHALL succeed only when that group exists at the time of the write; an empty group SHALL mean none. A group that does not exist SHALL fail the call with the invalid-input error and change nothing.

#### Scenario: Unknown group
- **WHEN** an organization is created naming a group identifier no group has
- **THEN** the call fails with the invalid-input error and nothing is written

#### Scenario: Clearing the group
- **WHEN** organization `acme` in group `suppliers` is updated with no group
- **THEN** `acme` is stored with no group, and a user of `acme` loads with an organization that has no group

### Requirement: A group or organization still referenced cannot be deleted
Deleting a group that a stored organization names, or an organization that a live user names, SHALL fail with the still-assigned error and change nothing. A soft-deleted user SHALL NOT count as a reference. Deletion SHALL remove the record; there is no forced deletion.

#### Scenario: Organization with users
- **WHEN** an administrator deletes organization `acme` while live user `ada` belongs to it
- **THEN** the call fails with the still-assigned error and `acme` still exists

#### Scenario: Organization with live and deleted users
- **WHEN** organization `acme` has one soft-deleted user and one live user, and it is deleted
- **THEN** the call fails with the still-assigned error

#### Scenario: Group with organizations
- **WHEN** an administrator deletes group `suppliers` while organization `acme` names it
- **THEN** the call fails with the still-assigned error

#### Scenario: Only deleted users remain
- **WHEN** the only users of organization `acme` are soft-deleted and `acme` is deleted
- **THEN** the deletion succeeds

#### Scenario: Delete then read
- **WHEN** an unreferenced organization is deleted
- **THEN** reading it fails with the not-found error and one organization-deleted event was emitted

### Requirement: Groups and organizations can be listed with search and bounded pages
Listing groups and listing organizations SHALL accept a search text matching the name, ignoring case, with wildcard characters taken literally and bounded as user searches are, and a page size bounded as user pages are, continued by an opaque cursor that only the same kind of list accepts. Listing organizations SHALL also accept a group filter. Lists SHALL be returned in a stable order.

#### Scenario: Organizations of a group
- **WHEN** organizations `acme` and `initech` belong to `suppliers` and `globex` to `surveyors`, and organizations are listed filtered to `suppliers`
- **THEN** exactly `acme` and `initech` are listed

#### Scenario: Literal search
- **WHEN** groups `a_b` and `axb` exist and groups are searched for `a_b`
- **THEN** only `a_b` is listed

#### Scenario: Page size above the bound
- **WHEN** groups are listed with a page size above the service's maximum
- **THEN** the call fails with the invalid-input error

#### Scenario: Cursor of another list
- **WHEN** a cursor returned by a group list is given to the organization list
- **THEN** the call fails with the invalid-input error

### Requirement: Group and organization changes reach signed-in users on their next request
A committed change to a group or an organization SHALL be visible in the principal of every user of that organization from the next time the user's identity is loaded. No session SHALL be ended by such a change.

#### Scenario: Group becomes internal
- **WHEN** group `suppliers` is updated to internal while `ada` of `acme` in `suppliers` is signed in
- **THEN** `ada`'s next request carries an organization whose group is internal, and her session is unchanged
