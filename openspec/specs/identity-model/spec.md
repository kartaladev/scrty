# identity-model Specification

## Purpose

Defines who a caller is inside scrty: the principal and user details, roles, privileges, organizations, credential types and first-factor kinds. It also defines the contracts of the ports through which a consumer supplies users, role privileges, user creation and amendment, and the MFA requirement from their own data.

## Requirements

### Requirement: The user reference is opaque and consumer-owned
The library SHALL treat a user reference as an opaque string: it SHALL store, compare and return it byte-for-byte, and SHALL NOT parse it, change its case, trim it or derive meaning from its format. Role, organization and group identifiers SHALL follow the same rules.

#### Scenario: Arbitrary format round trip
- **WHEN** user details whose reference is `Tenant-7/ÅSA:0042 ` are mapped to a principal
- **THEN** the principal carries exactly `Tenant-7/ÅSA:0042 `, including the trailing space

#### Scenario: References differing only in case
- **WHEN** user references `abc` and `ABC` are compared
- **THEN** they are different users

### Requirement: A principal carries no password hash
Mapping user details to a principal SHALL carry the user reference, display name, username, roles and organization. It SHALL set the active role to the primary role when one is present, and SHALL NOT carry the password hash. Mapping absent user details SHALL yield no principal.

#### Scenario: Password hash is dropped
- **WHEN** user details holding a password hash are mapped to a principal
- **THEN** no field of the principal holds the hash

#### Scenario: Active role defaults to primary
- **WHEN** user details with roles `viewer` and `admin`, where `admin` is primary, are mapped to a principal
- **THEN** the principal's active role is `admin`

#### Scenario: No details
- **WHEN** absent user details are mapped
- **THEN** no principal is returned

### Requirement: Principals distinguish human users from services
Every principal SHALL have a kind that is either a human user or a service. A principal whose kind was not set SHALL be a human user. Service principals SHALL carry their granted scopes. A human user's principal SHALL carry scopes only when the request was authenticated by an access token, and they SHALL then be exactly the scopes granted to that token.

#### Scenario: Default kind
- **WHEN** a principal is created without a kind
- **THEN** it reports that it is not a service

#### Scenario: Service principal
- **WHEN** a service principal is created with scope `reports:read`
- **THEN** it reports that it is a service and carries `reports:read`

#### Scenario: User authenticated by an access token
- **WHEN** a user's request is authenticated by an access token granted `openid employees:read`
- **THEN** the principal is a human user carrying exactly `openid` and `employees:read`

#### Scenario: User authenticated by a session
- **WHEN** a user's request is authenticated by a session token or a session reference
- **THEN** the principal carries no scopes

### Requirement: Roles, privileges and organizations are carried as data
An assigned role SHALL carry an identifier, a name, whether it is primary, whether it is a super role, a start date and a valid-until date. A resource privilege entry SHALL carry a group, a resource and named privileges, each granted or not and each with a scope. An organization SHALL carry an identifier, a name and an optional group, which carries an identifier, a name and whether it is internal. The identity model SHALL carry these values unchanged and SHALL NOT decide access from them. The library SHALL NOT supply any default organization.

#### Scenario: Role attributes preserved
- **WHEN** a loader returns a role `ops` that is a super role, valid from 2030-01-01 until 2030-06-01, and the details are mapped to a principal
- **THEN** the principal's role `ops` reports super role, start 2030-01-01 and valid-until 2030-06-01

#### Scenario: No default organization
- **WHEN** user details with no organization are mapped to a principal
- **THEN** the principal has no organization

#### Scenario: Scope preserved
- **WHEN** a role loader returns `update` on `crm/lead` granted with scope `own`
- **THEN** the privilege entry carries scope `own` unchanged

### Requirement: Inactive is the zero state of user details
User details SHALL report a user as active only when the loader explicitly marks them active.

#### Scenario: Loader omits the active state
- **WHEN** a loader returns user details without setting the active state
- **THEN** the details report the user as inactive

### Requirement: Principal travels through a request context
The library SHALL attach a principal to a request context and read it back. An optional read of a context without a principal SHALL report that none is present. A mandatory read of such a context SHALL panic with a "no principal" error value that a recovering caller can identify.

#### Scenario: Attach and read
- **WHEN** a principal for user `u-1` is attached to a context and read from a child context
- **THEN** the principal read is for `u-1`

#### Scenario: Optional read without a principal
- **WHEN** the optional read is used on a context with no principal
- **THEN** it reports that no principal is present

#### Scenario: Mandatory read without a principal
- **WHEN** the mandatory read is used on a context with no principal and the panic is recovered
- **THEN** the recovered value is identifiable as the "no principal" error

### Requirement: Presented credentials report their type and can be cleaned up
Every presented credential SHALL report its credential type and SHALL provide a cleanup operation that wipes its sensitive material and reports any failure. The credential types `username-password` and `jwt` SHALL be named.

#### Scenario: Password credential cleanup
- **WHEN** a username-and-password credential is cleaned up
- **THEN** its password material is wiped and cleanup reports no error

### Requirement: First-factor kinds map to channels and exemptions
The library SHALL name the first-factor kinds `password`, `magic-link`, `oidc`, `basic`, `api-key`, `recovery`, `passkey`, `access-token` and `external-access-token`, and the channels `knowledge`, `email`, `authenticator-app`, `federated`, `machine` and `public-key`. It SHALL map kinds to channels as follows:
- `password` and `basic` report `knowledge`;
- `magic-link` reports `email`;
- `oidc` reports `federated`;
- `api-key` reports `machine`;
- `passkey` reports `public-key`, the channel of credentials an authenticator holds as a key pair and proves by signing a challenge;
- `recovery`, the kind of a session an account recovery produces, reports no channel, because the recovery rested on two proofs of different kinds rather than on one channel;
- `access-token`, the kind of a request authenticated by an access token the chain's own provider issued, reports no channel, because the token rests on the sign-in that made its grant;
- `external-access-token`, the kind of a request authenticated by an access token another issuer issued, reports `federated`, because the sign-in behind it happened at that issuer.

The `authenticator-app` channel SHALL be the channel of second factors that use an authenticator app, such as TOTP, and `email` SHALL also be the channel of email-delivered second factors. The `public-key` channel SHALL also be the channel of the passkey second factor, so a passkey second factor after a passkey login is on the first factor's own channel. These kinds and channels SHALL be the complete vocabulary scrty uses. Other capabilities, including multi-factor authentication and security policy, SHALL reference these values and SHALL NOT define kinds or channels of their own.

Only `api-key` SHALL report itself as exempt from an MFA requirement. `oidc`, `recovery` and `passkey` SHALL NOT be exempt. How a login on the `federated` channel meets an MFA requirement SHALL be decided by the federated-assurance rules of the `security-policy` capability, not by its kind. The empty kind and every kind the library does not name SHALL report no channel and SHALL NOT be exempt. `access-token` and `external-access-token` SHALL NOT be exempt either; the `security-policy` capability decides how an access-token caller meets an MFA requirement, from the sign-in its token records.

#### Scenario: Authenticator-app channel
- **WHEN** the channel vocabulary is listed
- **THEN** it contains `authenticator-app` for authenticator-app second factors such as TOTP
- **AND** no first-factor kind reports `authenticator-app`

#### Scenario: Password login
- **WHEN** the kind `password` is examined
- **THEN** it reports channel `knowledge` and is not exempt

#### Scenario: Exempt kinds
- **WHEN** the kinds `oidc` and `api-key` are examined
- **THEN** `api-key` reports `machine` and is exempt
- **AND** `oidc` reports `federated` and is not exempt

#### Scenario: Forgotten kind fails closed
- **WHEN** the empty kind is examined
- **THEN** it reports no channel and is not exempt

#### Scenario: Consumer-defined kind
- **WHEN** a consumer's kind `smart-card` is examined
- **THEN** it reports no channel and is not exempt

#### Scenario: Recovery kind
- **WHEN** the kind `recovery` is examined
- **THEN** it reports no channel and is not exempt

#### Scenario: Passkey kind
- **WHEN** the kind `passkey` is examined
- **THEN** it reports channel `public-key` and is not exempt

#### Scenario: Access-token kind
- **WHEN** the kind `access-token` is examined
- **THEN** it reports no channel and is not exempt

#### Scenario: External access-token kind
- **WHEN** the kind `external-access-token` is examined
- **THEN** it reports channel `federated` and is not exempt

### Requirement: User loader contract
A user loader SHALL load user details by username and by user reference. The library SHALL pass the username, and the user reference, exactly as presented. A flow that recorded a user reference SHALL load by that reference, never by a username, because a username is a reusable handle. The one exception is a signed bearer the consumer has explicitly configured to read its tokens' subject as a username: it loads by that username, and refuses a user who does not own the session. When no user matches, the loader SHALL return a "user not found" error that callers can identify. Input the loader's store cannot represent, such as text the database's encoding cannot hold, SHALL be reported as "user not found", because no user can match it, so that a client cannot cause a load failure with its own input. Any other failure SHALL be returned as an error that is not identifiable as "user not found". Details loaded by user reference SHALL carry exactly the reference asked for.

#### Scenario: Username passed unchanged
- **WHEN** a login presents the username ` Alice@Example.COM`
- **THEN** the loader receives exactly ` Alice@Example.COM`

#### Scenario: Unknown user
- **WHEN** a conforming loader is asked for a username that does not exist
- **THEN** it returns an error identifiable as "user not found"

#### Scenario: Loading by user reference
- **WHEN** a conforming loader is asked for user reference `U-1 ` of an existing user
- **THEN** it returns that user's details, whose user reference is exactly `U-1 `

#### Scenario: Unknown user reference
- **WHEN** a conforming loader is asked for a user reference that does not exist
- **THEN** it returns an error identifiable as "user not found"

#### Scenario: Reference is not case-folded
- **WHEN** a conforming loader holds user reference `u-1` and is asked for `U-1`
- **THEN** it returns an error identifiable as "user not found"

#### Scenario: Input the store cannot represent
- **WHEN** a conforming loader over a database whose encoding cannot hold `€` is asked for the username `ada€`
- **THEN** it returns an error identifiable as "user not found", not a database failure

### Requirement: Role loader contract
A role loader SHALL return the resource privileges effective for a role name. When the role has no privileges, it SHALL return a "privileges not found" error that callers can identify.

#### Scenario: Role with privileges
- **WHEN** a conforming role loader is asked for a role granting `read` on resource `invoice` in group `billing`
- **THEN** it returns an entry for `billing`/`invoice` with `read` granted

#### Scenario: Role without privileges
- **WHEN** a conforming role loader is asked for a role with no privileges
- **THEN** it returns an error identifiable as "privileges not found"

### Requirement: Provisioning is create-only and the collision is enforced by the write
A user provisioner SHALL create a user from a required username and optional display name, email, role names, organization, already-hashed password and password-changed time. It SHALL return the created details, which SHALL be active.
- A taken username SHALL return a "user exists" error that callers can identify, and SHALL leave the existing user unchanged.
- The collision SHALL be decided by the write itself, so concurrent requests for one username create exactly one user.
- The first role name SHALL be the primary role, and each occurrence of a name SHALL create its own grant.
- The password hash SHALL be stored exactly as given.
- The password-changed time SHALL be stored only when the caller names it, and SHALL be zero otherwise.
- The email SHALL NOT be used to look up or match a user.
- An empty username SHALL be refused.
- Error messages SHALL NOT include the username.

#### Scenario: Username taken
- **WHEN** a conforming provisioner is asked to create `alice` while `alice` exists
- **THEN** it returns an error identifiable as "user exists"
- **AND** the existing `alice` is unchanged

#### Scenario: Concurrent creation
- **WHEN** two requests to create `bob` reach a conforming provisioner at the same time
- **THEN** exactly one succeeds
- **AND** the other returns an error identifiable as "user exists"

#### Scenario: Roles and hash
- **WHEN** `carol` is created with roles `editor`, `viewer` and a password hash `H`
- **THEN** her details hold `editor` as primary and `viewer` as not primary, with password exactly `H`

#### Scenario: Error does not reveal the username
- **WHEN** creating `dave@example.com` fails because the username is taken
- **THEN** the error message does not contain `dave@example.com`

#### Scenario: Password-changed time named at creation
- **WHEN** `erin` is created naming a password hash and a password-changed time `T`
- **THEN** her details hold password-changed time `T`

### Requirement: Updating amends only named fields of an existing user
A user provisioner SHALL amend an existing user by username, writing only the fields the caller named, whatever values they hold. Every other stored field SHALL be left unchanged. Updating an unknown username SHALL return a "user not found" error and SHALL NOT create a user. A successful update SHALL return the complete stored record. The password-changed time SHALL be written only when the caller names it, like any other field. Naming the password without naming the time SHALL leave the stored time unchanged, so a password mirrored from an identity provider on every login never moves it, and a local change records itself by naming both. Naming the zero time SHALL clear it. The identity model SHALL offer one option that names both the password and the password-changed time, for a local change, distinct from the option that names the password alone. The library's own federated-login paths SHALL name the password alone. Concurrent updates of the same user SHALL be serialized, so the final state equals the last writer's result.

#### Scenario: Unnamed field untouched
- **WHEN** a user with organization `acme` and password `H1` is updated naming only the password `H2`
- **THEN** the user's password is `H2` and the organization is still `acme`

#### Scenario: Unknown user
- **WHEN** a conforming provisioner updates `nobody`
- **THEN** it returns an error identifiable as "user not found"
- **AND** no user `nobody` exists afterwards

#### Scenario: Complete record returned
- **WHEN** a user with roles and an organization is updated naming only the display name
- **THEN** the returned details include the user's roles and organization as stored

#### Scenario: Password-changed time preserved
- **WHEN** a user whose password-changed time is 2030-01-01 is updated naming a new password and not the time
- **THEN** the stored password-changed time is still 2030-01-01

#### Scenario: Local change names the time
- **WHEN** a user whose password-changed time is 2030-01-01 is updated with the local-change option, naming a new password and the time 2031-06-01
- **THEN** the stored and returned password-changed time is 2031-06-01

#### Scenario: Federated login never names the time
- **WHEN** a federated login mirrors a changed password onto a linked user, or provisions a user just in time with a password
- **THEN** the provisioner call names the password and does not name the password-changed time

### Requirement: Role updates never silently strip grants
When an update names roles, empty names SHALL be skipped and repeated names SHALL collapse to their first occurrence. When no name survives, the stored grants SHALL be left untouched. When names survive, the grants SHALL be rebuilt in the given order, with the first name primary. A surviving name that matches an existing grant SHALL keep that grant's identifier, super-role flag, start date and valid-until date. When stored grants contain a repeated name, the first stored grant SHALL be the one kept.

#### Scenario: Empty role list
- **WHEN** a user with super role `admin` is updated naming an empty role list, or only the name `""`
- **THEN** the user's grants are unchanged

#### Scenario: Existing grant keeps its attributes
- **WHEN** a user holding super role `admin` and role `viewer` is updated naming roles `viewer`, `admin`
- **THEN** `viewer` is primary
- **AND** `admin` is still a super role with its original identifier and validity dates

#### Scenario: Concurrent role rebuilds
- **WHEN** one update revokes `admin` in favour of `viewer` while another re-asserts `admin` on the same user
- **THEN** the final grants equal exactly one of the two requested role sets

### Requirement: MFA requirement is looked up by user reference and lives with the user
The MFA requirement lookup SHALL report, for a user reference, whether that user is required to use a second factor. The requirement SHALL be recorded with the user, not with any MFA enrolment, so removing an enrolment does not change it. The requirement SHALL NOT be part of the user details produced at authentication. A lookup failure SHALL be returned as an error, not as "not required". A user reference that names no stored user, including one the implementation cannot parse, SHALL be answered with a "user not found" error and SHALL NOT be answered as "not required".

#### Scenario: Enrolment removed
- **WHEN** a user marked as requiring MFA loses their MFA enrolment
- **THEN** the lookup still reports the user as required

#### Scenario: Lookup failure
- **WHEN** a conforming lookup cannot reach its backend
- **THEN** it returns an error and no answer

#### Scenario: Unknown user
- **WHEN** a conforming lookup is asked about a user reference that names no stored user
- **THEN** it returns an error identifiable as "user not found"
- **AND** it does not report the user as not required

#### Scenario: Stored user with no requirement recorded
- **WHEN** a conforming lookup is asked about a stored user whose requirement was never set
- **THEN** it reports the user as not required, with no error

### Requirement: The identity package ships no implementation of an identity port
The identity model SHALL define the user loader, role loader, user provisioner and MFA requirement lookup as contracts only. The `identity` package SHALL NOT ship an implementation of any of them, in memory or otherwise, and SHALL provide the configuration error value that a component returns when a port it needs was not supplied, naming that port. An in-memory provisioner that also loads users SHALL be available to tests only. Implementations the library offers outside the `identity` package, such as the optional default identity store, SHALL be opt-in: a component SHALL use one only when the consumer supplies it, and SHALL never fall back to one when a port was not supplied.

Whether a particular component refuses to be constructed without a port is that component's own requirement; the `authentication` capability states it.

#### Scenario: No bundled implementation
- **WHEN** the `identity` package's public surface is inspected
- **THEN** it exposes no in-memory or empty implementation of any identity port

#### Scenario: The missing-port error names the port
- **WHEN** the configuration error for an unsupplied user loader is produced
- **THEN** it names the user loader
- **AND** it is identifiable as a missing-port error

#### Scenario: No fallback to the default identity store
- **WHEN** a component that needs a user loader is constructed without one, in a program that also links the default identity store
- **THEN** construction fails with the missing-port error naming the user loader

### Requirement: User details carry an email and when it was verified
User details SHALL carry an email address and the time it was verified, each empty when unknown. A loader that does not store an email SHALL return them empty. The model SHALL NOT treat an email as verified unless the time is set.

#### Scenario: Unverified email
- **WHEN** a loader returns details with email `ada@example.com` and no verification time
- **THEN** the details report the email as not verified

### Requirement: Email loader contract
An optional email loader SHALL load user details by email, matching it ignoring case, only among users that are not deleted and whose email is verified. A miss SHALL return the user-not-found error, and input the store cannot represent SHALL be reported as not found. Any other failure SHALL NOT be identifiable as not found.

#### Scenario: Case-insensitive match
- **WHEN** user `ada` has verified email `Ada@Example.com` and the loader is asked for `ada@example.COM`
- **THEN** it returns `ada`'s details

#### Scenario: Unverified email
- **WHEN** user `ada` has email `ada@example.com` with no verification time and the loader is asked for it
- **THEN** it returns the user-not-found error

### Requirement: A deleted user is not found
A user loader SHALL report a soft-deleted user as not found, by username and by user reference alike.

#### Scenario: Deleted user by reference
- **WHEN** a conforming loader is asked for the reference of a deleted user
- **THEN** it returns an error identifiable as "user not found"

### Requirement: A principal can be built for a point in time
Mapping user details to a principal for a given time SHALL keep only the role grants whose start date, when set, is not after that time and whose valid-until date, when set, is after it. The active role SHALL be the first kept primary grant, or none. The existing mapping without a time SHALL be unchanged.

#### Scenario: Expired primary grant
- **WHEN** `ada`'s primary grant `sales` ended yesterday, she also holds `audit`, and her details are mapped for now
- **THEN** her principal holds only `audit` and has no active role

#### Scenario: Grant not yet started
- **WHEN** `ada`'s primary grant `sales` starts tomorrow and her details are mapped for now
- **THEN** her principal does not hold `sales`

#### Scenario: Primary grant without dates
- **WHEN** `ada`'s primary grant `sales` has no start date and no end date, and her details are mapped for any time
- **THEN** her principal holds `sales` as its active role

#### Scenario: Boundary
- **WHEN** a grant's valid-until date is exactly the mapping time
- **THEN** the grant is not kept

### Requirement: User details carry when the email last changed
A user's details SHALL carry the time the email last changed by more than letter case, as the store records it, and the zero time when the store records none. The library SHALL treat the zero time as unknown, never as a recent change.

#### Scenario: Recorded change
- **WHEN** a store recorded that `ada`'s email changed at 2026-12-04T10:00Z and her details are loaded
- **THEN** the details carry that time

#### Scenario: Unknown
- **WHEN** a consumer store records no change time
- **THEN** the details carry the zero time
