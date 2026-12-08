# default-identity-store Specification

## Purpose

Provides an optional, ready-to-use PostgreSQL implementation of scrty's identity ports (user loading, role privilege loading, user provisioning and MFA requirement lookup) and of the optional password-history port, plus a public conformance suite that proves any implementation of those ports, the consumer's included, keeps the same rules.

## Requirements

### Requirement: Loading a user returns the complete stored record
Loading a user by username SHALL return:
- the user's identifier as the canonical lowercase UUID string;
- display name, username and the stored password hash, byte for byte;
- the email and its verification time, each empty when none is stored;
- the active flag, the primary role name and the password-changed-at time (zero when none is stored);
- the organization, with its group when it has one;
- every assigned role grant.

Grants SHALL be returned primary first, then in their stored order. Each grant SHALL carry its identifier, name, primary flag, super-role flag and validity window unchanged. The store SHALL NOT filter grants by validity window, and SHALL NOT interpret the active flag; those decisions belong to authentication and authorization.

#### Scenario: Fully populated user
- **WHEN** a user `ada` with an organization in a group, two role grants (the second one primary, with a validity window), a stored password-changed-at time and a verified email is loaded by username
- **THEN** the result carries all of those values as stored
- **AND** the primary grant is listed first and names the primary role

#### Scenario: Organization without a group
- **WHEN** a user whose organization belongs to no group is loaded
- **THEN** the result carries the organization with no group

#### Scenario: Organization reference that resolves to nothing
- **WHEN** a user whose stored organization reference names no stored organization is loaded
- **THEN** the result has no organization and loading does not fail

#### Scenario: Inactive user is returned, not hidden
- **WHEN** a user whose active flag is false is loaded
- **THEN** the store returns the record with the active flag false and no error

### Requirement: An unknown user is reported distinctly from a storage failure
Loading an unknown username SHALL fail with the identity model's user-not-found error. A storage failure SHALL fail with an error that does not match user-not-found and that wraps the underlying cause. The store SHALL NOT return a partial record when any part of the record fails to load.

#### Scenario: Unknown username
- **WHEN** a username that has no stored user is loaded
- **THEN** loading fails with the user-not-found error

#### Scenario: Database unavailable
- **WHEN** a user is loaded while the users table cannot be read
- **THEN** loading fails with an error that is not the user-not-found error
- **AND** no record is returned

#### Scenario: Grants or organization cannot be read
- **WHEN** the user row is readable but the assigned roles, the organization or the group cannot be read
- **THEN** loading fails with an error and no record is returned

### Requirement: Usernames are loaded exactly and are unique ignoring case
The store SHALL store a username exactly as supplied and load by username exactly as given, with no case folding, trimming or Unicode normalization. It SHALL refuse to store a username that equals another user's username ignoring case, deleted users included, with the user-already-exists error, decided by the write. Case SHALL be compared with the database's `lower()`, the comparison the store's other case-insensitive checks use. A consumer that normalizes usernames before calling the store gets matching on the normalized form.

#### Scenario: Case differs
- **WHEN** a user is provisioned as `Alice` and then loaded as `alice`
- **THEN** loading fails with the user-not-found error

#### Scenario: Case differs on provisioning
- **WHEN** a user `alice` exists, and a user is provisioned as `Alice`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Deleted user keeps the folded name
- **WHEN** the user `alice` is soft-deleted, and a user is provisioned as `ALICE`
- **THEN** provisioning fails with the user-already-exists error

#### Scenario: Concurrent case variants
- **WHEN** eight callers provision `bob`, `Bob` and `BOB` at once
- **THEN** exactly one user is created, and every other call fails with the user-already-exists error

#### Scenario: Consumer normalizes usernames
- **WHEN** a consumer lowercases every username before provisioning and before loading, and provisions `Alice` then loads `ALICE`
- **THEN** both calls use `alice` and the load returns the provisioned user

### Requirement: Loading role privileges groups them by resource
Loading privileges for a role name SHALL return every stored privilege entry for that role, grouped by resource group and resource, with groups ordered by resource group and then resource. Each entry SHALL carry its privilege name and granted flag; entries whose granted flag is false SHALL be returned, not dropped. When the role has no stored privilege entries, loading SHALL fail with the identity model's privileges-not-found error. A storage failure SHALL fail with a different error.

#### Scenario: Grouped privileges
- **WHEN** role `auditor` has privileges `read` (granted) and `export` (not granted) on resource `invoice` in group `billing`, and `read` (granted) on resource `ledger` in group `accounts`
- **THEN** loading returns the `accounts/ledger` group first and the `billing/invoice` group second
- **AND** the `billing/invoice` group carries both `read` granted and `export` not granted

#### Scenario: Role with no privileges
- **WHEN** privileges are loaded for a role name with no stored entries
- **THEN** loading fails with the privileges-not-found error

### Requirement: Provisioning is create-only and a collision is a refusal
Provisioning SHALL create a new user and SHALL fail with the identity model's user-already-exists error when the username is taken. A refused provision SHALL leave the stored user and their grants exactly as they were. Detecting the collision SHALL be part of the write itself, so that concurrent provisions of the same new username produce exactly one user, and every other caller receives the user-already-exists error rather than a driver or constraint error.

#### Scenario: Taken username
- **WHEN** `bob` is provisioned with name `Original` and role `admin`, and `bob` is provisioned again with name `Impostor` and role `root`
- **THEN** the second call fails with the user-already-exists error
- **AND** loading `bob` returns name `Original` with the single grant `admin`

#### Scenario: Concurrent double submit
- **WHEN** eight callers provision the same new username at the same moment
- **THEN** exactly one call succeeds and returns the created record
- **AND** every other call fails with the user-already-exists error, and none fails with a driver or constraint error

### Requirement: A provisioned user starts from safe defaults
A newly provisioned user SHALL:
- be active;
- have no password-changed-at time, unless the caller names one;
- have the MFA-required flag false;
- have the password hash stored verbatim and never hashed by the store, with an empty hash stored when none is given;
- have the organization reference stored as given. An organization reference SHALL be a UUID in canonical lowercase text, as the store returns identifiers; any other reference SHALL be refused before anything is written, with an error that does not contain the reference.

Role names SHALL produce one grant per occurrence, in the order given, with only the first grant primary, the first name as the primary role, and no super role or validity window. An email address passed to provisioning SHALL NOT be stored by this store and SHALL never be used as a lookup key. Provisioning SHALL return the complete stored record.

#### Scenario: Provision with every field
- **WHEN** a user is provisioned with a name, roles `admin` then `auditor`, an organization and a password hash
- **THEN** the returned record is active, carries each supplied value, names `admin` as primary, and has a zero password-changed-at time
- **AND** a requirement lookup for the user reports not required

#### Scenario: Repeated role name
- **WHEN** a user is provisioned with roles `admin`, `admin`
- **THEN** the record holds two grants named `admin` with distinct identifiers, and only the first is primary

### Requirement: An empty username is refused
Provisioning and updating SHALL both refuse an empty username with an error that is neither user-already-exists nor user-not-found, and SHALL write nothing.

#### Scenario: Empty username on provision
- **WHEN** a user is provisioned with the username `""`
- **THEN** provisioning fails with an error and no user row is created

#### Scenario: Empty username on update
- **WHEN** an update is requested for the username `""`
- **THEN** the update fails with an error that is not user-not-found

### Requirement: Updating amends only the fields the caller names
Updating SHALL amend an existing user, writing only the fields the caller explicitly named. A field the caller did not name SHALL be left as stored, whatever its value. Updating an unknown username SHALL fail with the user-not-found error and SHALL NOT create a user. A successful update SHALL return the complete stored record after the change, not only the amended fields. An update that names no field SHALL write nothing and SHALL return the complete stored record.

#### Scenario: Rename only
- **WHEN** a user provisioned with name `Original`, roles `admin` and `auditor`, an organization and password hash `h1` is updated naming only the name `Renamed`
- **THEN** the returned record has name `Renamed` and still carries both grants, the primary role, the organization, password hash `h1`, the active flag and the identifier

#### Scenario: Unknown user
- **WHEN** an update names the name `Ghost` for a username that is not stored
- **THEN** the update fails with the user-not-found error
- **AND** a subsequent load of that username fails with the user-not-found error

#### Scenario: Update naming nothing
- **WHEN** an update names no field
- **THEN** no stored value changes and the complete stored record is returned

### Requirement: The password-age clock moves only when the caller names it
Provisioning and updating SHALL write the password-changed-at time only when the caller names it, and SHALL store the named value as given. Naming a zero time SHALL clear the stored value. A password hash written without naming the time SHALL leave the stored time unchanged. This keeps a password mirrored from an external identity provider on every login from exempting that user from password-age policy, while a local change records itself by naming both. The store SHALL return whatever value it holds.

#### Scenario: Password write on a user with no password change recorded
- **WHEN** a user with no password-changed-at time is updated naming only a new password hash
- **THEN** the new hash is stored
- **AND** the stored password-changed-at time is still zero

#### Scenario: Recorded rotation survives a mirrored password write
- **WHEN** a user's password-changed-at time was recorded 400 days ago, and the user is then updated naming only a new password hash
- **THEN** the stored password-changed-at time is still 400 days ago

#### Scenario: Local change names the time
- **WHEN** a user is updated naming a new password hash and a password-changed-at time `T`
- **THEN** the new hash is stored and the returned and stored password-changed-at time is `T`

#### Scenario: Provisioning names the time
- **WHEN** a user is provisioned naming a password-changed-at time `T`
- **THEN** the returned record's password-changed-at time is `T`

#### Scenario: Naming a zero time clears it
- **WHEN** a user with a stored password-changed-at time is updated naming the zero time
- **THEN** the stored password-changed-at time is zero

### Requirement: A role list that names nothing leaves grants untouched
An update SHALL leave the stored grants, including their identifiers, super-role flags and validity windows, and the primary role, completely untouched when the caller does not name roles, names an empty role list, or names only empty role names. There SHALL be no way to remove every grant through an update.

#### Scenario: Roles not named
- **WHEN** a user with grants `admin` and `auditor` is updated naming only the name
- **THEN** both grants keep their identifiers, order and primary flags

#### Scenario: Empty role list from a filtered claim
- **WHEN** a user whose `admin` grant is a super role is updated naming an empty role list
- **THEN** the user still holds the `admin` grant with its super-role flag and validity window, and `admin` is still the primary role

#### Scenario: Only empty role names
- **WHEN** a user with grants `admin` and `auditor` is updated naming roles `""`, `""`
- **THEN** both grants are unchanged and `admin` is still the primary role

### Requirement: Naming roles rebuilds grants without escalating privilege
When an update names at least one non-empty role name, the store SHALL rebuild the grant list as follows:
- **Order and primary:** grants follow the order given; the first surviving name is primary and becomes the primary role.
- **Empty and repeated names:** empty names are skipped, and a repeated name collapses to its first occurrence.
- **A name with an existing grant:** the grant keeps its identifier, super-role flag and validity window. Only its primary flag moves.
- **A name with no existing grant:** it gets a new grant with a new identifier, no super role and no validity window.
- **Duplicate stored grants:** when the user holds more than one grant with the same name, the first in stored order is kept, and the attributes of later duplicates are discarded, never promoted.

#### Scenario: Reorder preserves a super role
- **WHEN** a user holding `admin` (a super role with a validity window) then `auditor` is updated naming roles `auditor`, `admin`
- **THEN** `auditor` is first, primary and the primary role
- **AND** `admin` keeps its identifier, super-role flag and validity window, and is not primary

#### Scenario: New role does not inherit privileges
- **WHEN** a user holding super-role grant `admin` is updated naming roles `admin`, `viewer`
- **THEN** `viewer` has a new identifier, no super role and no validity window

#### Scenario: Empty and repeated names
- **WHEN** a user holding `admin` is updated naming roles `""`, `viewer`, `viewer`, `""`
- **THEN** the user holds exactly one grant, `viewer`, and it is primary

#### Scenario: Stored duplicates collapse to the first
- **WHEN** a user holding two `admin` grants, the first a super role and the second not, is updated naming role `admin`
- **THEN** the user holds one `admin` grant carrying the first grant's identifier, super-role flag and validity window

### Requirement: Grant order does not depend on identifier order
The stored order of a user's grants SHALL be the order in which they were given, independent of the identifiers assigned to them, including when the identifier generator is replaced by one whose identifiers do not sort in creation order.

#### Scenario: Consumer generator with descending identifiers
- **WHEN** the store is configured with a consumer identifier generator that returns identifiers in descending order, and a user is provisioned with roles `admin`, `auditor`, `viewer`
- **THEN** loading the user returns the grants in the order `admin`, `auditor`, `viewer`

#### Scenario: First stored duplicate under a consumer generator
- **WHEN** the store uses a generator with descending identifiers, a user is provisioned with roles `admin`, `admin`, the first `admin` grant is made a super role, and the user is updated naming role `admin`
- **THEN** the surviving grant is the first one, carrying the super-role flag

### Requirement: Store-owned identifiers come from a replaceable generator
The store SHALL assign identifiers to the users and grants it creates, using the default UUIDv7 generator when none is configured. A consumer-configured generator's identifiers SHALL be used exactly as returned. When the generator fails, the operation SHALL fail with an error wrapping the generator's error and SHALL write nothing. A user's identifier SHALL be exposed to the rest of scrty as its canonical lowercase UUID string.

#### Scenario: Default generator
- **WHEN** a user is provisioned with no generator configured
- **THEN** the user's identifier is a canonical lowercase UUID string whose version field is `7`

#### Scenario: Consumer generator
- **WHEN** the store is configured with a generator that returns `00000000-0000-4000-8000-000000000001` for the next user
- **THEN** the provisioned user's identifier is exactly `00000000-0000-4000-8000-000000000001`

#### Scenario: Generator fails mid-provision
- **WHEN** the generator succeeds for the user and fails for the user's second grant
- **THEN** provisioning fails with an error wrapping the generator's error
- **AND** loading that username fails with the user-not-found error

### Requirement: Concurrent updates of one user serialise
Concurrent updates that rebuild the same user's grants SHALL be applied one after another, so the final grant set is exactly the one named by the update that committed last. Updates to different users SHALL NOT block each other.

#### Scenario: Revoke races re-assert
- **WHEN** a user holds `admin`, one update naming `viewer` has rebuilt the grants but not committed, and a second update naming `admin` starts, and the first then commits before the second
- **THEN** the user finally holds exactly `admin`
- **AND** does not also hold `viewer`

### Requirement: MFA requirement lookup reads the user's flag and fails closed
Looking up whether a user must use a second factor SHALL return the user's stored MFA-required flag.
- **Unknown user:** fails with the user-not-found error, never "not required".
- **Reference that is not a valid UUID string:** fails with the user-not-found error, not a driver error.
- **Storage failure:** fails with an error, never "not required".

The flag SHALL be read fresh on each lookup. Losing a user's MFA enrolment SHALL NOT change it. No port call SHALL write the flag; the consumer's own user management owns it.

#### Scenario: Flag set by the consumer
- **WHEN** the consumer's user management sets the MFA-required flag for a user and the requirement is then looked up
- **THEN** the lookup reports required

#### Scenario: Unknown or malformed user reference
- **WHEN** the requirement is looked up for `not-a-uuid`, or for a well-formed UUID with no stored user
- **THEN** the lookup fails with the user-not-found error

#### Scenario: Identity tables missing
- **WHEN** the requirement is looked up while the users table does not exist
- **THEN** the lookup fails with an error that is not the user-not-found error
- **AND** it does not report "not required"

### Requirement: Errors do not carry user-supplied identifiers
Errors returned by the store SHALL NOT include the username or password hash in their message text, and SHALL NOT pass through driver detail text that echoes stored values. The driver's own error value SHALL NOT be reachable through the returned error's chain, because its detail fields can carry a failing row's values; the returned text MAY keep the driver's primary message and its SQLSTATE code. On the provisioning path a username is often an email address, and errors are routinely logged.

#### Scenario: Collision error text
- **WHEN** provisioning `ada@example.test` fails because the username is taken
- **THEN** the error matches the user-already-exists error
- **AND** its message does not contain `ada@example.test`

#### Scenario: Constraint failure does not expose the failing row
- **WHEN** a write fails on a database constraint whose driver error carries the failing row's values in its detail
- **THEN** the returned error's text contains neither the username nor the hash
- **AND** no error in its chain is the driver's error value

#### Scenario: Organization reference that is not a canonical UUID
- **WHEN** provisioning or updating names an organization reference that is not a UUID in canonical lowercase text
- **THEN** the call fails and nothing is written
- **AND** the error does not contain the reference

### Requirement: The store takes part in the caller's transaction
Every port operation SHALL read and write through the caller's ambient transaction when the context carries one, following the `security-state-stores` capability's ambient transaction contract, including a consumer-supplied transaction resolver. A provisioning or update call that fails inside a caller's transaction SHALL undo only its own writes and SHALL leave the caller's transaction usable, with the caller's earlier writes intact. Outside a caller's transaction, provisioning and updating SHALL each be atomic across all tables they touch.

#### Scenario: Loaders see uncommitted rows
- **WHEN** a user, a grant, a privilege entry and the MFA-required flag are written inside a caller's transaction that is not committed
- **THEN** the user loader, role loader and requirement lookup see them when called with that transaction's context
- **AND** report not-found when called with a context that carries no transaction

#### Scenario: Failed provision inside a caller's transaction
- **WHEN** a caller writes an unrelated row in its transaction, then a provision in the same transaction fails partway through writing grants, then the caller commits
- **THEN** provisioning fails with an error and no part of the provisioned user is stored
- **AND** the commit succeeds and the unrelated row is stored

#### Scenario: Consumer transaction manager
- **WHEN** the store is configured with a consumer transaction resolver that returns the consumer's current transaction handle, and a user is provisioned inside a transaction the consumer's manager later rolls back
- **THEN** loading that username after the rollback fails with the user-not-found error

### Requirement: Wiring mistakes fail at construction
Constructing a store SHALL fail with a configuration error when it is given no database handle, or an explicitly passed absent identifier generator, transaction resolver or clock. No such mistake SHALL surface first at a port call.

#### Scenario: Missing database handle
- **WHEN** a store is constructed without a database handle
- **THEN** construction returns a configuration error and no store

### Requirement: The identity migration set is independent of security state
The identity tables SHALL ship as their own migration set, recorded in a version table distinct from the security-state set's.
- **Independence:** applying the identity set SHALL NOT require the security-state set, and applying the security-state set SHALL NOT require it.
- **No foreign keys:** no identity table SHALL declare a foreign key, to another identity table or to a security-state table.
- **Rollback:** rolling back the identity set SHALL remove only the identity tables and their version records.
- **Version table:** its name SHALL be replaceable through the migration runner's options.

#### Scenario: Identity set alone
- **WHEN** only the identity migration set is applied to an empty database
- **THEN** the users, roles, assigned roles, organizations, groups, resource privileges and password history tables exist
- **AND** no security-state table exists

#### Scenario: Consumer with their own user tables
- **WHEN** a consumer applies only the security-state migration set
- **THEN** no identity table and no identity version table is created

#### Scenario: Rollback leaves security state intact
- **WHEN** both sets are applied and the identity set is rolled back
- **THEN** every identity table is gone and every security-state table and its version records remain

#### Scenario: Consumer-named version table
- **WHEN** the identity set is applied with the version table name overridden to `app_identity_versions`
- **THEN** the applied versions are recorded in `app_identity_versions`

### Requirement: Every shipped adapter passes the identity-port conformance suite
The `database/sql`, `pgx` and `gorm` implementations of the store SHALL each pass the full identity-port conformance suite against PostgreSQL, including its ambient-transaction part and its password-history part, with every case run and none skipped.

#### Scenario: Adapter parity
- **WHEN** the conformance suite, including its password-history part, runs against each of the three adapters
- **THEN** every case passes for all three

### Requirement: The conformance suite is usable against any port implementation
The identity-port conformance suite SHALL be public and SHALL test any implementation of the user loader, role loader, user provisioner and MFA requirement lookup, not only scrty's. It SHALL be the identity ports' one public suite, and SHALL drive the implementation only through the ports, plus hooks the implementer supplies for state the ports cannot create or faults they cannot cause:
- a user's role grants with their identifiers, super-role flags and validity windows;
- an organization with its group;
- privilege entries;
- the MFA-required flag;
- a failing user load and a failing requirement lookup.

The suite SHALL NOT assume scrty's table layout, and SHALL support a single database hosting a whole run. Every hook SHALL be required. A missing hook SHALL fail the suite immediately with a message naming it, rather than skip the cases that need it. The ambient-transaction part SHALL additionally require hooks that begin a caller-owned transaction, write an unrelated row inside it, report whether that row was stored, and make a grant write fail.

#### Scenario: Consumer verifies their own store
- **WHEN** a consumer runs the suite against their own implementation of the four ports over their own user tables, supplying every hook
- **THEN** the suite exercises every rule in this capability that is observable through the ports and reports each rule as its own named case

#### Scenario: Missing seeding hook
- **WHEN** the suite is run without the MFA-required seeding hook
- **THEN** the suite fails before running any case, naming the missing hook

#### Scenario: Known defects are caught
- **WHEN** the suite is run against an implementation with any one of these defects:
  - it stamps the password-changed-at time on a password write that does not name it;
  - it ignores a named password-changed-at time;
  - it overwrites an existing user on a username collision;
  - it returns only the amended fields from an update;
  - it rebuilds grants from scratch, dropping super roles;
  - it keeps the last of duplicate stored grants;
  - it reports an unknown user as not requiring MFA
- **THEN** at least one case fails by assertion for that defect

### Requirement: The store keeps password history for the reuse guard
The store SHALL implement the password-history port, keeping each user's retired password hashes in their own table:
- **Reading:** returns up to the requested number of the user's retired hashes, newest first, byte for byte. A well-formed user reference with no entries returns none and no error.
- **Retiring:** records the hash as the user's newest entry, then removes every entry of that user beyond the newest number the caller keeps. A hash identical to the user's newest entry adds nothing. Keeping zero records nothing and removes every entry.
- **Order:** the order of entries is the order in which they were retired, independent of the identifier generator and of clock ties.
- **Bound:** after a retire that does not overlap another retire of the same user, that user holds no more entries than the caller asked to keep. Overlapping retires of one user may leave one extra entry, which that user's next retire prunes.
- **Malformed reference:** a user reference that is not a valid UUID string fails reading with an error, never with an empty history.
- **Storage failure:** fails with an error, never with an empty history.

#### Scenario: Newest first and bounded
- **WHEN** hashes `h1`, `h2`, `h3` and `h4` are retired for a user in that order, each keeping 3
- **THEN** reading 3 entries returns `h4`, `h3`, `h2`
- **AND** the store holds exactly those three rows for the user

#### Scenario: Order under a consumer generator
- **WHEN** the store uses a generator with descending identifiers, and `h1` then `h2` are retired for a user
- **THEN** reading returns `h2` before `h1`

#### Scenario: Same bytes retired twice
- **WHEN** `h1` is retired for a user, and `h1` is retired again, each keeping 3
- **THEN** the user holds exactly one entry, `h1`

#### Scenario: Keeping zero
- **WHEN** a user holds entries `h1` and `h2`, and `h3` is retired keeping 0
- **THEN** the user holds no entries

#### Scenario: Malformed reference or unavailable table
- **WHEN** history is read for `not-a-uuid`, or while the password history table does not exist
- **THEN** reading fails with an error and returns no entries

### Requirement: No port call of the identity store records password history
Provisioning and updating SHALL NOT read, record or prune password history, including when a password hash is written. Only the password-history port writes history, so a password mirrored from an identity provider on every login never enters it.

#### Scenario: Mirrored password write
- **WHEN** a user's password hash is updated through the provisioner five times
- **THEN** the user has no password history entries

### Requirement: Password history is credential material and is removed with the user
The store SHALL keep history hashes with the same handling as the stored password hash. It SHALL NOT write them to a log record, SHALL NOT include them in error text, and SHALL return them only through the port's read. It SHALL remove every entry of a user when asked to forget that user's history. Because the identity tables declare no foreign keys, the consumer's user deletion is responsible for asking, and the store's documentation SHALL say so beside the grants the deletion also removes.

#### Scenario: History deleted with the user
- **WHEN** the consumer's user deletion removes a user holding three history entries, and asks the store to forget that user's history in the same transaction
- **THEN** reading that user's history returns none
- **AND** another user's history is unchanged

#### Scenario: Error text carries no hash
- **WHEN** retiring a hash fails because the table cannot be written
- **THEN** the error's text contains no part of the hash and not the user reference

### Requirement: Password history takes part in the caller's transaction
The password-history port SHALL read and write through the caller's ambient transaction under the same rules as the identity ports. Retiring SHALL be atomic: the insert and the pruning SHALL both happen or neither SHALL. A retire that fails inside a caller's transaction SHALL undo only its own writes and SHALL leave the caller's transaction usable.

#### Scenario: Password write and history commit together
- **WHEN** a caller, in one transaction, retires a user's current hash and updates the user's password through the provisioner, then rolls back
- **THEN** the user's password and history are both as they were before the transaction

### Requirement: The conformance suite tests any password-history implementation
The identity-port conformance suite SHALL include a separate, public password-history part that tests any implementation of the password-history port through the port alone, plus a hook that begins a caller-owned transaction. It SHALL cover newest-first order, the read bound, pruning, the same-bytes rule, keeping zero, forgetting a user, the per-user boundary and ambient-transaction rollback. Running the identity-port part SHALL NOT require the password-history part's hooks.

#### Scenario: Consumer verifies their own history store
- **WHEN** a consumer runs the password-history part against their own implementation over their own table
- **THEN** each rule runs as its own named case

#### Scenario: Known history defect is caught
- **WHEN** the password-history part is run against an implementation that returns entries oldest first, or that never prunes
- **THEN** at least one case fails by assertion

### Requirement: A password update can be conditional on the stored hash
Updating a user SHALL accept an option naming the password hash the caller expects to replace. With it, the store SHALL write the new password only when the stored hash still equals the expected one, deciding it in the write itself rather than by a preceding read, and SHALL otherwise change nothing and report a distinct not-updated result that is not a storage failure. The password-changed time SHALL NOT move on a conditional update unless the caller names it. Every shipped identity store SHALL honour the option, and the conformance suite SHALL check it. A shipped store SHALL refuse the option when no new password is named, and when it is given to provisioning, since neither has a stored hash to compare.

#### Scenario: Hash unchanged
- **WHEN** a user's stored hash is `H1` and an update names `H2` as the new password conditional on `H1`
- **THEN** the stored hash becomes `H2`

#### Scenario: Password changed meanwhile
- **WHEN** a user's stored hash was `H1`, a password change stored `H3`, and an update names `H2` conditional on `H1`
- **THEN** the stored hash stays `H3`, and the update reports not-updated without a storage error

#### Scenario: Concurrent conditional updates
- **WHEN** two updates conditional on the same stored hash run at the same time
- **THEN** exactly one changes the stored hash, and the other reports not-updated

#### Scenario: Consumer store ignoring the condition
- **WHEN** a consumer runs the conformance suite against a store that writes the password whatever the stored hash is
- **THEN** the suite fails, naming the conditional-update check

### Requirement: Every relation the identity set creates carries the scrty_ prefix
Every table, index, index-backed constraint and sequence the identity set creates, the password history's identity sequence included, SHALL be named with the `scrty_` prefix. The identity version table SHALL keep its default or consumer-chosen name; its default SHALL be `scrty_identity_migrate`. A consumer may apply the set in a schema of their own, which the identity store finds through `search_path`.

#### Scenario: Identity set alone
- **WHEN** only the identity set is applied to an empty database
- **THEN** `scrty_users`, `scrty_roles`, `scrty_assigned_roles`, `scrty_organizations`, `scrty_groups`, `scrty_resource_privileges` and `scrty_password_history` exist
- **AND** no table, index or sequence the set created has a name without the prefix
- **AND** its applied versions are recorded in `scrty_identity_migrate`

#### Scenario: Consumer's own users table
- **WHEN** the identity set has been applied, and the consumer then creates their own `users` table in the same schema
- **THEN** the table is created
- **AND** the identity store keeps reading and writing only `scrty_users`

### Requirement: Provisioning refuses a username that is another user's email
Provisioning, and an update that names a username, SHALL fail with the user-already-exists error when the username equals the email of another live user, ignoring case, and SHALL write nothing. The identity ports SHALL still not store an email they are given; only the administration services set it.

#### Scenario: Federated username equal to a local email
- **WHEN** local user `bob` has email `carol@example.com` and a federated login provisions the username `carol@example.com`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Email named to provisioning
- **WHEN** a user is provisioned naming the email `ada@example.com`
- **THEN** the stored user has no email

### Requirement: The store never returns a deleted user to a loader
Loading by username and by user reference SHALL report a soft-deleted user as not found. The MFA requirement lookup SHALL report a deleted user as the lookup reports an unknown one.

#### Scenario: Deleted by username
- **WHEN** `ada` is soft-deleted and loaded by username
- **THEN** the store returns the user-not-found error

### Requirement: The store loads a user by verified email
The store SHALL implement the email loader: it SHALL match the email ignoring case among live users whose email is verified, and return the complete stored record as loading by username does.

#### Scenario: Verified email
- **WHEN** `ada`'s email `ada@example.com` was verified and the store is asked for `ADA@example.com`
- **THEN** it returns `ada`'s complete record

### Requirement: Privilege scopes are stored with the grant
The store SHALL store each privilege's scope and return it from loading role privileges. A privilege written without a scope SHALL load with scope `all`.

#### Scenario: Stored scope
- **WHEN** `update` on `crm/lead` is granted to `sales` with scope `own` and the role's privileges are loaded
- **THEN** the entry for `crm/lead` carries `update` granted with scope `own`

#### Scenario: Grant from before the migration
- **WHEN** a privilege row inserted by a statement that names no scope is loaded
- **THEN** it carries scope `all`

### Requirement: The store implements every administration port
The store SHALL implement the user, import, role, grant, assignment, group and organization administration ports, and SHALL pass the administration conformance suite, as every shipped adapter does.

#### Scenario: Adapters pass the suite
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions

### Requirement: The administration conformance suite tests any implementation
The test module SHALL publish an administration conformance suite a consumer can run against their own implementation of the administration ports, covering versions, serialisation, soft deletion, email and username uniqueness, import idempotence, the primary-grant hand-over, the user filters by organization and group, and, for an implementation that offers them, group and organization references.

#### Scenario: Consumer implementation
- **WHEN** a consumer runs the suite against an implementation that ignores the version on update
- **THEN** the stale-update case fails

#### Scenario: Consumer user store ignores the organization filter
- **WHEN** a consumer runs the user suite against a user store that ignores the organization filter
- **THEN** the organization-filter case fails

#### Scenario: Consumer implementation ignores references
- **WHEN** a consumer runs the group and organization suites against an implementation that deletes an organization a live user names
- **THEN** the still-referenced case fails

#### Scenario: Fixture without group support
- **WHEN** a consumer runs the group and organization suites with a fixture that does not provide group and organization stores
- **THEN** the run fails before any case with the hook-unsupported error

### Requirement: The identity set is a baseline followed by later migrations
The identity set SHALL consist of one baseline migration that creates every identity relation, the administration columns and tables included, directly under its `scrty_` name, followed by the migrations added after it. No migration of the set SHALL create a relation under an unprefixed name at any point, so the set applies to a schema that already holds a consumer's `users` or `roles` table. Later schema changes SHALL be added as new migrations after the baseline.

#### Scenario: Beside a consumer's users table
- **WHEN** the identity set is applied to a schema that already holds the consumer's own `users` table with rows
- **THEN** applying succeeds and `scrty_users` exists
- **AND** the consumer's `users` table and its rows are unchanged

#### Scenario: One migration recorded
- **WHEN** the identity set is applied to an empty database
- **THEN** its version table records the baseline exactly once, first, followed by each later migration of the set exactly once

### Requirement: The identity baseline produces the schema of the earlier chain
The schema the identity baseline creates SHALL equal the schema the identity set's earlier migrations produced once all were applied: the same tables and their persistence, the same columns in the same order with their types, nullability, defaults and identity generation, the same index names and definitions, the same sequences, and the same constraint definitions. Only the names of constraints that no index backs MAY differ.

#### Scenario: Catalog equivalence
- **WHEN** the identity baseline is applied to an empty database
- **THEN** its tables, columns, indexes, sequences and constraint definitions match the recorded inventory of the earlier chain's final schema

### Requirement: The identity baseline does not adopt existing relations
The identity baseline SHALL fail when the schema already holds any relation it creates, and SHALL then leave no relation of its own behind and record no applied version. It SHALL NOT detect or upgrade a database migrated by an earlier release; such a database is recreated. A database migrated by the previous release's identity baseline SHALL be refused in the same way, never read as already migrated.

#### Scenario: Relation already present
- **WHEN** the identity set is applied to a database that already holds a relation the baseline creates late in its order, such as `scrty_username_reservations`
- **THEN** applying fails
- **AND** none of the set's other relations exists and no version is recorded

#### Scenario: Database migrated by the previous release
- **WHEN** the identity set is applied to a database that the previous release's identity migrations were applied to, holding users
- **THEN** applying fails, and no new version is recorded
- **AND** the existing relations and their rows are unchanged

### Requirement: Provisioning refuses a reserved username
Provisioning SHALL fail with the identity model's user-already-exists error, and write nothing, when the username equals, ignoring case, a username reserved by a live reservation that an administrative rename recorded, so a just-in-time provisioned user cannot take a name a still-valid token may carry.

#### Scenario: Reserved username provisioned
- **WHEN** `ada` was renamed under a live reservation, and a user is provisioned with the username `ada`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Case variant of a reserved username
- **WHEN** `ada` was renamed under a live reservation, and a user is provisioned with the username `ADA`
- **THEN** provisioning fails with the user-already-exists error and no user is created

#### Scenario: Expired reservation
- **WHEN** the reservation of `ada` has ended by the store's clock, and a user is provisioned with the username `ada`
- **THEN** provisioning succeeds

### Requirement: The identity baseline records username reservations
The identity baseline SHALL create the username reservations relation, under the `scrty_` prefix and with no foreign key, holding at most one reservation per username with the user who released it and the end of the reservation.

#### Scenario: Fresh database
- **WHEN** the identity set is applied to an empty database
- **THEN** the reservations relation exists and is empty

#### Scenario: One reservation per username
- **WHEN** a second reservation is written for a username that already has one
- **THEN** the write is refused, and the first reservation is unchanged

### Requirement: Administrative deletes of groups and organizations are serialised with administrative references
An administration-port deletion of a group or organization SHALL be serialised with concurrent administration-port writes that reference it: of the two, either the deletion fails with the still-assigned error, or the write fails with the invalid-input error. Identity-port writes SHALL keep their documented behaviour, where a missing reference loads as none.

#### Scenario: Assignment races a delete
- **WHEN** organization `acme` has no users, and a deletion of `acme` and an administrative update setting `ada`'s organization to `acme` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds, and no live user names a deleted organization

#### Scenario: Group reference races a delete
- **WHEN** group `suppliers` is named by no organization, and a deletion of `suppliers` and the creation of an organization naming `suppliers` run at the same time, repeated over many rounds
- **THEN** in every round exactly one of them succeeds

#### Scenario: Caller transaction at a stricter isolation
- **WHEN** an organization deletion runs inside a caller's transaction at repeatable read
- **THEN** it fails with the isolation error and changes nothing

### Requirement: Group and organization records carry a version on a populated database
The migration that adds versions to groups and organizations SHALL apply to a database whose group and organization tables hold rows, giving each existing row version 1, and SHALL add the indexes the reference checks read. Rolling it back SHALL remove what it added, bounded by a lock timeout, tolerate an object already gone, and leave the rows readable.

#### Scenario: Upgrade a populated database
- **WHEN** the new migration is applied to a database migrated by the baseline, holding groups, organizations and users
- **THEN** every existing group and organization loads with version 1, and users still load with their organization and group

#### Scenario: Rollback
- **WHEN** the new migration is rolled back
- **THEN** the version columns and the added indexes are gone and every row is still readable through the baseline's queries

### Requirement: The store enforces configured last-holder protection
The shipped identity stores SHALL accept a set of protected privileges at identity-store construction only, and SHALL enforce last-holder protection inside the transaction of every judged write. A blank group, resource or privilege, or the option given to a store that is not an identity store, SHALL fail construction with a configuration error; privileges equal under the default authorizer's name comparison SHALL be treated as one.

#### Scenario: Blank privilege name
- **WHEN** an identity store is constructed with a protected privilege whose resource is blank
- **THEN** construction fails with a configuration error

#### Scenario: Option on another store
- **WHEN** the session store is constructed with protected privileges
- **THEN** construction fails with a configuration error

#### Scenario: Role rebuild through the identity port
- **WHEN** a privilege is protected, `root` is its only holder, and an identity-port update names roles for `root` that do not include the holding role
- **THEN** the update fails with the last-holder error and `root`'s grants are unchanged

#### Scenario: Caller's transaction
- **WHEN** protection is configured and a judged write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

### Requirement: The administration conformance suite covers last-holder protection
The test module SHALL publish last-holder cases, sequential and concurrent, that run against any implementation whose fixture offers protection; a fixture that does not SHALL fail the last-holder run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation without serialisation
- **WHEN** the cases run against an implementation that counts holders without a serialisation point
- **THEN** the concurrent case fails

#### Scenario: Fixture without protection
- **WHEN** the last-holder cases run with a fixture that cannot build a protected store
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions

### Requirement: The store enforces the write guards when configured
The shipped identity stores SHALL accept the write guards at identity-store construction only, and SHALL judge every write of their administration store ports inside its own transaction, beside last-holder protection. The option given to a store that is not an identity store SHALL fail construction with a configuration error. A guarded store SHALL also offer the target check and report the guards on.

#### Scenario: Option on another store
- **WHEN** the session store is constructed with the write guards
- **THEN** construction fails with a configuration error

#### Scenario: Every write path judged
- **WHEN** the guards are on and a non-super actor calls each write of the user, import, role, grant, assignment, group and organization ports in turn, except the purge of ended username reservations
- **THEN** every call fails with the escalation reason naming `super-actor` and nothing is written

#### Scenario: Caller's transaction
- **WHEN** the guards are on and a guarded write runs inside a caller's transaction at an isolation stricter than read committed
- **THEN** the write fails with the isolation error and changes nothing

### Requirement: Guarded writes hold under concurrency
Under the guards, a write SHALL be serialised with a concurrent clearing of its actor's role's super flag, committing before it or being judged after it; two writes that each remove one of the last two super-role holders SHALL NOT both commit; and concurrent writes locking the same or several roles SHALL complete without a deadlock between them.

#### Scenario: Demotion races a write that removes no holder
- **WHEN** `ann` holds super role `sec` and `root`'s active role is super role `ops`, and `ann` clears the super flag of `ops` while `root` updates `carol`'s display name
- **THEN** either `root`'s update commits before the clearing, or it is judged after the clearing and fails with the escalation reason naming `super-actor`

#### Scenario: Last two super-role holders removed at once
- **WHEN** `ann` and `ben` are the only super-role holders, and `ann` deactivates `ben` while `ben` deactivates `ann`
- **THEN** exactly one deactivation commits and the other fails with the last-holder reason

#### Scenario: Super administrators update each other's roles
- **WHEN** `ann`, whose active role is super role `ops`, updates the description of role `sec` while `ben`, whose active role is super role `sec`, updates the description of role `ops`
- **THEN** both updates complete and neither fails with a deadlock

#### Scenario: Super administrators update their shared role
- **WHEN** `ann` and `ben`, both with active role `ops`, update the description of `ops` at the same time
- **THEN** neither fails with a deadlock: both commit, or one commits and the other fails with the stale-update reason

### Requirement: The administration conformance suite covers the write guards
The test module SHALL publish write-guard cases, sequential and concurrent, as an entry point of their own that the existing conformance entry points do not run; they SHALL run against any implementation whose fixture offers the guards, and a fixture that does not SHALL fail the run before any case. The shipped stores SHALL pass them on every supported PostgreSQL version.

#### Scenario: Implementation that trusts the principal
- **WHEN** the cases run against an implementation that judges the actor by the principal's super flag instead of the stored one
- **THEN** the demotion case fails

#### Scenario: Implementation that reads the actor's role without a lock
- **WHEN** the cases run against an implementation that reads the actor's role flag without locking its row
- **THEN** the demotion race case fails

#### Scenario: Implementation that folds role names
- **WHEN** the cases run against an implementation that matches the actor's role name ignoring letter case
- **THEN** the look-alike case fails

#### Scenario: Implementation that leaves a write path unjudged
- **WHEN** the cases run against an implementation that does not judge one of the ports' write methods
- **THEN** that method's case fails

#### Scenario: Implementation without last-super protection
- **WHEN** the cases run against an implementation that lets the last super-role holder be deactivated
- **THEN** the last-super case fails

#### Scenario: Fixture without the guards
- **WHEN** the write-guard cases run with a fixture that cannot build a guarded store
- **THEN** the run fails before any case with the hook-unsupported error

#### Scenario: Existing suites unaffected
- **WHEN** a consumer's fixture without the guard hook runs the existing administration conformance entry point
- **THEN** no write-guard case runs and the run is not failed for the missing hook

#### Scenario: Shipped stores
- **WHEN** the cases run against the sqlstore, pgxstore and gormstore identity stores
- **THEN** every case passes on the oldest and newest supported PostgreSQL versions

### Requirement: The store records when a user's email changed
The shipped identity stores SHALL record the store clock's time whenever a write changes a user's email by more than ASCII letter case, through administration or import, and SHALL return it with the user's details. Adding an email to a user who had none, and removing one, SHALL count as a change. Creating a user SHALL record none. The shipped stores never write an email given through the identity port, so that path records nothing; a consumer store that does write it SHOULD record the time.

#### Scenario: Administrative change
- **WHEN** `ada`'s email is changed through the user administration service at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: A Unicode variant that folds to the same address
- **WHEN** `ada`'s email `ada@icorp.example` is changed to `ada@İcorp.example` at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time and her email is no longer verified

#### Scenario: Letter case only
- **WHEN** `ada`'s email changes only in letter case
- **THEN** her email change time is unchanged

#### Scenario: Email added or removed
- **WHEN** an email is added to `ada`, who had none, or her email is removed, at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: Import changes the email
- **WHEN** an import changes an existing user's email at 10:00 by the store clock
- **THEN** her details carry 10:00 as the email change time

#### Scenario: Created user
- **WHEN** `bo` is created with an email
- **THEN** his details carry the zero email change time

#### Scenario: Conformance
- **WHEN** the administration conformance suite runs against the sqlstore, pgxstore and gormstore identity stores
- **THEN** its email-change-time cases pass on the oldest and newest supported PostgreSQL versions
