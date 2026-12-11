package admin

import (
	"context"
	"time"

	"github.com/kartaladev/scrty/identity"
)

//go:generate mockgen -destination=userstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin UserStore

// UserStore is the storage the user administration service writes through.
//
// Every method that takes a version changes nothing and returns ErrStaleUpdate
// when the stored version differs, and ErrNotFound when no live user has the
// identifier. A store signals a taken username or email with an error matching
// ErrAlreadyExists (see AlreadyExistsError). The service validates input
// before calling; a store need not repeat those checks. Every write that
// changes something increases the version: UpdateUser, SetActive when it
// changes the flag, SetPassword and DeleteUser.
//
// A user identifier argument the store cannot represent (scrty's stores hold
// them as UUIDs) names no user: the store answers ErrNotFound, never a storage
// error. A cursor's AfterID, an Organization.ID, or an organization or group
// filter it cannot represent is ErrInvalidInput instead (see ListUsers). Error
// text never carries a value: a store does not pass on a driver's detail, such
// as a unique violation's DETAIL line, which quotes the conflicting username
// or email.
//
// A user write that names an organization (CreateUser, and UpdateUser with
// change.Organization naming one) must name one that exists when the store
// writes: otherwise the call is ErrInvalidInput and nothing is written. The
// store holds the organization until the write commits (FOR KEY SHARE in
// scrty's stores), so a concurrent OrganizationStore.DeleteOrganization cannot
// remove it in between. Clearing the organization is always allowed. The
// identity port's writes are the exception: they take no lock and check
// nothing, and a dangling reference loads as no organization.
//
// An implementer must honour UserQuery.Organization and UserQuery.Group in
// both ListUsers and CountUsers. A store that ignores either lists and counts
// more users than asked for, and fails the user and organization cases of the
// conformance suite.
type UserStore interface {
	// ListUsers returns up to query.Limit live users ordered by
	// (lower(username), id). When query.AfterUsername is not empty it returns
	// only users strictly after the pair (lower(AfterUsername), AfterID) in that
	// order. AfterUsername is the username as stored: the store lower-cases both
	// sides in its own query, so the order and the comparison agree.
	//
	// query.Search matches username, display name and email as a substring,
	// ignoring case, and is literal: a store that searches with LIKE escapes
	// its %, _ and \ characters. query.AfterID and an Organization.ID come
	// from caller input the service only bounds, as do query.Organization and
	// query.Group: a store that cannot represent such a value (scrty's stores
	// hold identifiers as UUIDs) answers an error matching ErrInvalidInput,
	// never a storage error.
	//
	// A non-empty query.Organization keeps only users whose organization has
	// that identifier, and a non-empty query.Group only users whose
	// organization belongs to that group; given together, both must hold. An
	// identifier no record has matches nothing and is no error. A store that
	// ignores either filter lists more users than asked for, and fails the
	// conformance suite's user cases.
	//
	// A non-zero query.Offset skips that many users, in the same order, before
	// the page: one listing serves the cursor and the offset page, so the two
	// cannot drift apart. An offset past the last match is an empty result and
	// no error. The store refuses a negative offset, and a non-zero offset
	// together with a non-empty AfterUsername or AfterID (an offset and a
	// cursor are alternatives), with an error matching ErrInvalidInput, before
	// it queries anything. The service already refuses both; the store checks
	// again because a direct caller need not have gone through it.
	ListUsers(ctx context.Context, query UserQuery) ([]User, error)

	// CountUsers returns how many live users match query's Search, Active,
	// Role, Attribute, Organization and Group, by the rules of ListUsers. It ignores query.Limit,
	// query.Offset and the After fields, which describe a page, not a match. A
	// soft-deleted user is never counted. The count is a read of its own: it
	// is not taken in the same snapshot as a page, and the service refuses a
	// negative count. It scans every matching user, so its cost grows with the
	// number of matches and it is bounded only by the deadline of ctx.
	//
	// A consumer store that embeds a scrty store and overrides ListUsers, for
	// example to hide users from a tenant, inherits CountUsers unchanged, so
	// counts bypass that override. Override CountUsers too.
	CountUsers(ctx context.Context, query UserQuery) (int64, error)

	// GetUser returns the live user with the identifier.
	GetUser(ctx context.Context, id identity.UserID) (User, error)

	// CreateUser stores the user under the identifier the service set.
	//
	// It refuses, as an AlreadyExistsError naming the field: a username any
	// user has, deleted or not, compared ignoring letter case
	// (FieldUsername). Uniqueness ignoring case is part of this contract, so
	// "Alice" is refused beside "alice", and a store that compares exactly
	// fails the public conformance suite. The fold is the store's case
	// mapping, at least ASCII; scrty's PostgreSQL stores use lower(), which
	// follows the database's ctype (under C or POSIX only ASCII letters fold),
	// and a consumer store may fold more but not less. The stored username
	// keeps the typed case, and LoadByUsername still matches exactly
	// (FieldUsername); a username a live reservation holds (see
	// UsernameRelease), compared ignoring case (FieldUsername); an email a live
	// user has, ignoring case (FieldEmail); a username equal to a live user's
	// email, ignoring case (FieldUsername); and an email equal to a live
	// user's username, ignoring case (FieldEmail). A deleted user's username stays taken, but no longer
	// blocks an email. The refusal is decided by the write, so concurrent
	// creations produce one user. An Organization.ID the store cannot
	// represent is ErrInvalidInput.
	CreateUser(ctx context.Context, user NewUser) (User, error)

	// UpdateUser applies the named fields, in one write under the version
	// check, and increases the version. Either everything the change names is
	// written, or nothing is.
	//
	// A change naming a username (change.Username) also writes it, under the
	// rules of CreateUser: a username another user holds, deleted or not,
	// compared ignoring case, a username a live reservation holds, compared
	// ignoring case, for a user other than this one, or one equal to another
	// live user's email ignoring case, is an AlreadyExistsError with
	// FieldUsername. The user's own username and email never clash, so a
	// change of case only to its own username is allowed. A user renamed back
	// onto a username it released, or a case variant of it, takes it back: no
	// reservation of its own refuses it, and the rename removes every such
	// reservation, live or ended, case variants included, in the same
	// transaction, so the name is not held for it again once it renames away
	// with a zero release. Reservation rows written before names were folded,
	// for two case variants by different releasers, each block the other's
	// releaser until they end.
	//
	// When renamed is true and release is not zero, the store records the
	// username the user had, reserved for this user until
	// release.ReservedUntil, in the same transaction as the rename: both are
	// written or neither is. It reads that username under the row lock, and
	// takes the identifier lock of it together with those of the new username
	// and email, in key order, before any check, so a creation of the old
	// username racing the rename is refused whichever commits first. A
	// reservation of that username that has ended, or that this user
	// released, is replaced. A live one another user released is kept as it
	// is: it can exist only when stores judging liveness by different clocks,
	// or a writer that skips the check, let this user take the name, and it
	// still keeps the name from everyone but its own releaser. A zero
	// release, a refused write and a write with renamed false record
	// nothing. renamed reports whether the stored username differed from the
	// named one, byte for byte, decided under the row lock; a change of case
	// only is a rename. Re-sending the current username is still a write (the
	// version increases) with renamed false, and a change naming no username
	// reports renamed false. Users.Update revokes sessions
	// (WithSessionRevocation) only when renamed is true.
	//
	// The verification time follows these rules, each decided under the row
	// lock the version comparison takes, never from an earlier read:
	//   - change.EmailVerifiedAt non-nil is stored as given; the zero time
	//     clears the stored verification time.
	//   - change.Email named and change.EmailVerifiedAt nil: the store keeps
	//     the stored verification time when the named email equals the stored
	//     one apart from ASCII letter case (A-Z against a-z) only, and clears
	//     it otherwise, so a new or cleared address never inherits the old
	//     one's verification. Any other difference is a change, including a
	//     Unicode case variant such as U+0130 or the Kelvin sign U+212A: a
	//     store must not fold with Unicode rules here (PostgreSQL's lower()
	//     under a UTF-8 ctype, strings.ToLower). Uniqueness and lookups by
	//     email still ignore case, as above. The email is stored as named, so
	//     a change of case only is written.
	//   - The store records the time of the email change
	//     (identity.Details.EmailChangedAt) on every write that changes the
	//     email by more than ASCII letter case, by the same comparison, and
	//     leaves it as it was otherwise.
	//   - A non-zero change.EmailVerifiedAt with no email left to verify (the
	//     stored email is empty and the change names none) is ErrInvalidInput
	//     and changes nothing.
	//
	// An email
	// that another live user has, or that equals another live user's
	// username, ignoring case, is an AlreadyExistsError with FieldEmail,
	// decided by the write. An Organization.ID the store cannot represent is ErrInvalidInput.
	UpdateUser(
		ctx context.Context, id identity.UserID, version int64, change UserChange, release UsernameRelease,
	) (updated User, renamed bool, err error)

	// PurgeUsernameReservations deletes every reservation whose ReservedUntil
	// is at or before before, and reports how many it deleted. A reservation
	// that has ended refuses nothing whether or not it has been purged: the
	// purge only reclaims space. A zero before is ErrInvalidInput and deletes
	// nothing.
	PurgeUsernameReservations(ctx context.Context, before time.Time) (int, error)

	// SetActive sets the active flag and increases the version. The bool
	// reports whether anything changed; a flag already at the requested value
	// writes nothing and leaves the version alone.
	//
	// With last-holder protection on, a deactivation that would leave a
	// protected privilege with no holder is an error matching ErrLastHolder
	// and changes nothing.
	SetActive(ctx context.Context, id identity.UserID, version int64, active bool) (User, bool, error)

	// DeleteUser soft-deletes the user: it keeps the record and username,
	// clears the active flag and the email, removes the attributes and the
	// password history, and increases the version.
	//
	// With last-holder protection on, a change that would leave a protected
	// privilege with no holder is an error matching ErrLastHolder and changes
	// nothing.
	DeleteUser(ctx context.Context, id identity.UserID, version int64) error

	// CurrentPasswordHash returns the user's stored password hash, empty when
	// the user has none, and ErrNotFound when no live user has the identifier.
	// The service feeds it to the password policy's reuse rule only. It is
	// credential material: never log it or put it in an error.
	CurrentPasswordHash(ctx context.Context, id identity.UserID) ([]byte, error)

	// SetPassword stores hash as the user's password, sets the
	// password-changed time to at and increases the version, in one write. It records no password
	// history: the password policy's reuse rule retires the replaced hash
	// through its own history port before this is called.
	SetPassword(ctx context.Context, id identity.UserID, version int64, hash []byte, at time.Time) (User, error)
}

//go:generate mockgen -destination=sessionrevoker_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin SessionRevoker

// SessionRevoker ends every session of a user. WithSessionRevocation gives
// one to Users, which calls it after a committed rename, deactivation,
// deletion or administrator's password set. *session.Sessions
// satisfies it as it is, so this package needs no import of session and no
// adapter.
//
// Default: none; Users revokes no session unless WithSessionRevocation gives
// a revoker, and an Importer none unless WithImportSessionRevocation does.
type SessionRevoker interface {
	// DeleteByUser removes every session of the user. It runs on a context
	// detached from the caller's cancellation (its values are kept) and
	// bounded to the library's revocation limit, after each change that
	// revokes: a rename, a deactivation, a deletion and an administrator's
	// password set, and an import that changes the password hash or
	// deactivates.
	DeleteByUser(ctx context.Context, user identity.UserID) error
}

//go:generate mockgen -destination=grantrevoker_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin GrantRevoker

// GrantRevoker revokes every provider grant of a user, offline grants
// included, recording cause. WithGrantRevocation gives one to Users, which
// calls it after a committed deactivation, deletion or administrator's
// password set. *oidcprovider.Provider satisfies it as it is, so this package
// needs no import of oidcprovider and no adapter.
//
// Default: none; Users revokes no grant unless WithGrantRevocation gives a
// revoker, and an Importer none unless WithImportGrantRevocation does.
type GrantRevoker interface {
	// RevokeUserGrants revokes every grant of user, recording cause: one of
	// "admin_deactivation", "admin_deletion" and "admin_password_set" from
	// Users, and "admin_import" from an Importer. It runs
	// on a context detached from the caller's cancellation and bounded to the
	// library's revocation limit.
	RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error
}

//go:generate mockgen -destination=importstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin ImportStore
//go:generate mockgen -destination=rolestore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin RoleStore
//go:generate mockgen -destination=grantstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin GrantStore
//go:generate mockgen -destination=assignmentstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin AssignmentStore
//go:generate mockgen -destination=recognizer_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/authenticate/password Recognizer

// ImportStore is the storage the import service writes through.
//
// The service does not interpret the identifier: its form is the store's to
// judge. A store that cannot represent one (scrty's stores require a canonical
// lower-case UUID) answers ErrInvalidInput. Error text never carries a value: a
// store does not pass on a driver's detail, such as a unique violation's DETAIL
// line, which quotes the conflicting username or email.
type ImportStore interface {
	// ImportUser creates the user under user.ID when no user has it, or
	// updates it when one does, in one transaction that locks the row, and
	// writes only when a given value differs from the stored one. It reports
	// which of the three happened. It stores PasswordHash as given, and
	// CreatedAt and UpdatedAt as given when they are not zero. A zero time
	// means "not given": on creation the store fills it with the current
	// time; on an existing user it neither compares nor writes it, so a
	// payload without times imported twice reports ImportUnchanged.
	//
	// Every other field is a value, its zero value included: an empty name
	// or email, no attributes and no roles are written as such, and a zero
	// EmailVerifiedAt clears the stored verification time, so an address
	// never stays verified on an import that does not say it is. An update
	// that writes increases the version.
	//
	// It matches by identifier only: a username, or an email, that belongs to
	// a different identifier, compared as UserStore.CreateUser compares them,
	// fails with an error matching ErrAlreadyExists
	// (see AlreadyExistsError) and writes nothing, so an import never takes
	// over another account. An identifier that belongs to a soft-deleted
	// user fails the same way with AlreadyExistsError.Field FieldID, since a
	// deleted user is never undeleted. Two concurrent imports of one new
	// identifier create one user. A role the store does not hold is
	// ErrNotFound.
	//
	// A username another user has, deleted or not, or a live reservation holds
	// for a user other than user.ID, is refused the same way, both compared
	// ignoring letter case (see UserStore.CreateUser). The import does not
	// apply the username policy. An
	// import that changes an existing user's username is a rename: with a
	// release that is not zero it records the username the user had as
	// UserStore.UpdateUser does, in the same transaction and under the same
	// locks, and takes back a username the user released as UpdateUser does,
	// removing its reservation. A creation, an unchanged import and a zero
	// release record nothing.
	//
	// With last-holder protection on, an import that would leave a protected
	// privilege with no holder (by deactivating the user or rebuilding their
	// grants) is an error matching ErrLastHolder and writes nothing.
	//
	// The result names, in Changed, which of the password hash, the active
	// flag, the username and the email an update changed, each compared with
	// the stored value byte for byte inside the same transaction and under the
	// same locks as the write, so the report describes this write and not a
	// read made before or after it. Deactivated reports that the update turned
	// the active flag from true to false. A creation and an unchanged import
	// name no field and report no deactivation. The Importer ends sign-ins on
	// that report (WithImportSessionRevocation), so a store that leaves a
	// change out of it leaves the user's sessions alive.
	ImportUser(ctx context.Context, user ImportedUser, release UsernameRelease) (ImportResult, error)
}

// RoleStore is the storage the role administration service writes through.
//
// Every method that takes a version changes nothing and returns
// ErrStaleUpdate when the stored version differs, and ErrNotFound when no role
// has the name. Role names are matched exactly: the service refuses a name
// with surrounding white space, and a store neither trims nor folds case.
// Error text never carries a value.
type RoleStore interface {
	// ListRoles returns every role ordered by name, each with the number of
	// live users assigned to it; only roles carrying label when label is not
	// empty.
	ListRoles(ctx context.Context, label string) ([]Role, error)

	// GetRole returns the role with the name.
	GetRole(ctx context.Context, name string) (Role, error)

	// CreateRole stores the role at version one. A taken name is an error
	// matching ErrAlreadyExists, with AlreadyExistsError.Field FieldRole.
	CreateRole(ctx context.Context, role Role) (Role, error)

	// UpdateRole applies the named fields and increases the version. The name
	// never changes. With last-holder protection on, clearing the super-role
	// flag when that would leave a protected privilege with no holder is an
	// error matching ErrLastHolder and changes nothing.
	UpdateRole(ctx context.Context, name string, version int64, change RoleChange) (Role, error)

	// DeleteRole removes the role. Without force, a role assigned to a live
	// user is ErrStillAssigned and nothing changes. With force, the role, its
	// grants and its assignments are removed in one transaction, and a user
	// whose primary grant was removed gets another remaining grant as primary.
	// With last-holder protection on, a forced removal that would leave a
	// protected privilege with no holder is an error matching ErrLastHolder
	// and changes nothing.
	DeleteRole(ctx context.Context, name string, version int64, force bool) error
}

// GrantStore is the storage the grant administration service writes through.
// A role's grants share the role's version, and every replacement increases
// it. Group, resource and privilege names arrive as the catalogue declares
// them (an unlisted resource being cleared arrives trimmed). Role names are
// matched exactly. Error text never carries a value.
type GrantStore interface {
	// GetGrants returns every grant of the role and the role's version. An
	// unknown role is ErrNotFound.
	GetGrants(ctx context.Context, role string) ([]Grant, int64, error)

	// ReplaceGrants replaces exactly the named resources' grants of the role,
	// in one transaction, leaving every other resource unchanged, and returns
	// the role's new version. It matches the existing rows of a resource by
	// group and resource as the authorizer reads them, surrounding white space
	// trimmed and ASCII case ignored, so clearing a resource the catalogue no
	// longer lists removes every row the authorizer would still load. The rows
	// it inserts carry the names as given. A version that differs from the stored one is
	// ErrStaleUpdate and changes nothing; concurrent replacements for one role
	// are applied one after another.
	//
	// With last-holder protection on, a change that would leave a protected
	// privilege with no holder is an error matching ErrLastHolder and changes
	// nothing.
	ReplaceGrants(ctx context.Context, role string, version int64, resources []ResourceGrants) (int64, error)
}

// AssignmentStore is the storage the assignment service writes through. A
// user's role grants share the user's version.
//
// Every method that takes a version changes nothing and returns
// ErrStaleUpdate when the stored version differs, and ErrNotFound when no live
// user has the identifier. Writes to one user's grants are applied one after
// another, and each increases the user's version. A user or grant
// identifier the store cannot represent (scrty's stores hold them as UUIDs)
// is ErrNotFound, never a storage error. Role names are matched exactly.
// Error text never carries a value.
type AssignmentStore interface {
	// ListAssignments returns the user's role grants and the user's version.
	ListAssignments(ctx context.Context, id identity.UserID) ([]*identity.AssignedRole, int64, error)

	// AddAssignment grants the role and returns the user's new version. A
	// role the store does not hold is ErrNotFound. A primary assignment
	// replaces the user's previous primary grant. With last-holder protection
	// on, a primary assignment that would leave a protected privilege with no
	// holder is an error matching ErrLastHolder and changes nothing.
	AddAssignment(ctx context.Context, id identity.UserID, version int64, assignment Assignment) (int64, error)

	// RemoveAssignment removes the grant with the identifier and returns the
	// user's new version. When it was primary, another remaining grant
	// becomes primary. An unknown grant is ErrNotFound.
	// With last-holder protection on, a change that would leave a protected
	// privilege with no holder is an error matching ErrLastHolder and changes
	// nothing.
	RemoveAssignment(ctx context.Context, id identity.UserID, version int64, grantID string) (int64, error)

	// SetPrimary marks the grant primary, and every other grant of the user
	// not primary, and returns the user's new version. An unknown grant is
	// ErrNotFound.
	// With last-holder protection on, a change that would leave a protected
	// privilege with no holder is an error matching ErrLastHolder and changes
	// nothing.
	SetPrimary(ctx context.Context, id identity.UserID, version int64, grantID string) (int64, error)
}

//go:generate mockgen -destination=groupstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin GroupStore
//go:generate mockgen -destination=organizationstore_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/admin OrganizationStore

// GroupStore is the storage the group administration service writes through.
//
// Identifiers are opaque to the service, which bounds them (MaxTextBytes, no
// NUL) and passes them on. A store that cannot represent an identifier, in an
// argument, a Group, a query or a cursor (scrty's stores require a canonical
// UUID), answers an error matching ErrInvalidInput, never a storage error and
// never ErrNotFound.
//
// Every method that takes a version changes nothing and returns ErrStaleUpdate
// when the stored version differs, and ErrNotFound when no group has the
// identifier. Every write increases the version, a write of the stored values
// included. The service validates input before calling; a store need not
// repeat those checks. Error text never carries a value: a store does not pass
// on a driver's detail, which may quote a name or an identifier.
type GroupStore interface {
	// ListGroups returns up to query.Limit groups ordered by (lower(name),
	// id). When query.AfterID is not empty it returns only groups strictly
	// after the pair (lower(AfterName), AfterID) in that order. AfterName is
	// the name as stored: the store lower-cases both sides in its own query,
	// so the order and the comparison agree.
	//
	// query.Search matches the name as a substring, ignoring case, and is
	// literal: a store that searches with LIKE escapes its %, _ and \
	// characters. A query.AfterID the store cannot represent is
	// ErrInvalidInput.
	//
	// A name over the cursor bound (1024 bytes) written outside the services makes
	// a page ending on it answer a cursor error.
	ListGroups(ctx context.Context, query GroupQuery) ([]Group, error)

	// GetGroup returns the group with the identifier, or ErrNotFound.
	GetGroup(ctx context.Context, id string) (Group, error)

	// CreateGroup stores the group at version one under group.ID, which the
	// service set: generated, or given by the caller. Version, CreatedAt and
	// UpdatedAt arrive zero; the store sets them. An identifier any group
	// holds is an AlreadyExistsError with FieldID, decided by the write, so
	// concurrent creations of one identifier store one group. Names are not
	// unique. A deleted group's identifier is free: a group created under it
	// is a new group.
	CreateGroup(ctx context.Context, group Group) (Group, error)

	// UpdateGroup applies the fields the change names, in one write under the
	// version check and the group's row lock, and increases the version. It
	// returns the group as written (updated) and as it was before the write
	// (previous), both read under that lock, never from an earlier read: the
	// service compares the two to name the fields whose value changed. A
	// change re-sending the stored values is still a write: the version
	// increases and previous equals updated in every field but Version and
	// UpdatedAt.
	//
	// A rename or a change of Internal does not block a concurrent write that
	// assigns the group (scrty's stores take FOR NO KEY UPDATE, which FOR KEY
	// SHARE does not conflict with).
	UpdateGroup(ctx context.Context, id string, version int64, change GroupChange) (updated, previous Group, err error)

	// DeleteGroup removes the group, conditional on version. While any
	// organization names the group it is ErrStillAssigned and nothing
	// changes; there is no forced deletion.
	//
	// The refusal must hold against a concurrent organization write naming
	// the group (OrganizationStore.CreateOrganization and
	// UpdateOrganization): of the two, exactly one succeeds, and the other
	// fails with ErrStillAssigned (the deletion) or ErrInvalidInput (the
	// organization write). scrty's stores lock the group row FOR UPDATE, then
	// check for a referencing organization in a separate statement, while an
	// organization write holds FOR KEY SHARE on the group. A store may refuse
	// a deletion inside a caller's transaction whose isolation would hide a
	// concurrent reference from that check.
	DeleteGroup(ctx context.Context, id string, version int64) error
}

// OrganizationStore is the storage the organization administration service
// writes through.
//
// Identifiers, versions and error text follow GroupStore's rules: an
// identifier the store cannot represent, in an argument, an Organization, a
// query or a cursor, is ErrInvalidInput; a version that differs is
// ErrStaleUpdate and changes nothing; an unknown organization is ErrNotFound;
// every write increases the version.
type OrganizationStore interface {
	// ListOrganizations returns up to query.Limit organizations ordered by
	// (lower(name), id), continued after (lower(AfterName), AfterID) when
	// query.AfterID is not empty, and matched by query.Search, as
	// GroupStore.ListGroups does. When query.Group is not empty, only the
	// organizations of that group are listed; a group identifier no group has
	// lists nothing and is no error.
	//
	// A name over the cursor bound (1024 bytes) written outside the services makes
	// a page ending on it answer a cursor error.
	ListOrganizations(ctx context.Context, query OrganizationQuery) ([]Organization, error)

	// GetOrganization returns the organization with the identifier, or
	// ErrNotFound.
	GetOrganization(ctx context.Context, id string) (Organization, error)

	// CreateOrganization stores the organization at version one under
	// organization.ID, which the service set, as GroupStore.CreateGroup
	// stores a group: a taken identifier is an AlreadyExistsError with
	// FieldID, and a deleted organization's identifier is free. A non-empty
	// organization.Group must name an existing group at the time of the
	// write, or the call is ErrInvalidInput and nothing is written; the store
	// holds the group (FOR KEY SHARE in scrty's stores) until it commits, so
	// a concurrent GroupStore.DeleteGroup cannot remove it in between.
	CreateOrganization(ctx context.Context, organization Organization) (Organization, error)

	// UpdateOrganization applies the fields the change names, in one write
	// under the version check and the organization's row lock, and increases
	// the version. It returns the organization as written (updated) and as
	// it was before the write (previous), both read under that lock, as
	// GroupStore.UpdateGroup does; re-sent values are still a write. A change
	// naming a non-empty group must name an existing group, held as
	// CreateOrganization holds it, or the call is ErrInvalidInput and
	// nothing changes; a change naming the empty group leaves the
	// organization in none.
	UpdateOrganization(
		ctx context.Context, id string, version int64, change OrganizationChange,
	) (updated, previous Organization, err error)

	// DeleteOrganization removes the organization, conditional on version.
	// While a live user names it it is ErrStillAssigned and nothing changes;
	// a soft-deleted user is not a reference. There is no forced deletion.
	//
	// The refusal must hold against a concurrent administrative user write
	// naming the organization (UserStore.CreateUser and UpdateUser): of the
	// two, exactly one succeeds, and the other fails with ErrStillAssigned
	// (the deletion) or ErrInvalidInput (the user write). scrty's stores lock
	// the organization row FOR UPDATE, then check for a live referencing user
	// in a separate statement, while a user write holds FOR KEY SHARE on the
	// organization. A store may refuse a deletion inside a caller's
	// transaction whose isolation would hide a concurrent reference from that
	// check.
	//
	// The identity port's writes (identity.UserProvisioner.Provision and
	// Update with identity.WithUserOrganization) are outside this guarantee:
	// they take no lock and check no organization, so a user they write may
	// name an organization deleted at the same time, and that reference
	// loads as no organization.
	DeleteOrganization(ctx context.Context, id string, version int64) error
}
