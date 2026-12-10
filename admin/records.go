package admin

import (
	"time"

	"github.com/kartaladev/scrty/identity"
)

// User is a user as an administrator sees it. It has no password field: a
// password hash never leaves the store through this package.
type User struct {
	ID       identity.UserID
	Username string
	// Name is the display name.
	Name  string
	Email string
	// EmailVerifiedAt is zero when the email is unverified or absent.
	EmailVerifiedAt time.Time
	Active          bool
	// Attributes are the application's own profile attributes, stored and
	// returned unchanged.
	Attributes map[string]string
	// Roles are every role grant of the user, with dates and the primary mark.
	Roles        []*identity.AssignedRole
	Organization *identity.Organization
	// Version increases on every administrative write to the user. An update
	// names the version the caller read.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// NewUser is the input of Users.Create. A user is created active, with no
// password and no roles; SetPassword and the assignment service add those.
type NewUser struct {
	// ID is set by the service from its generator; a value the caller sets
	// is replaced.
	ID       identity.UserID
	Username string
	Name     string
	// Email is optional. An empty email stores none.
	Email           string
	EmailVerifiedAt time.Time
	Attributes      map[string]string
	Organization    *identity.Organization
}

// AttributeMatch selects users by an exact attribute name and value.
type AttributeMatch struct {
	Name, Value string
}

// UserFilter is what List accepts.
type UserFilter struct {
	// Search matches username, display name and email, ignoring case. Its
	// wildcard characters are taken literally.
	Search string
	// Active, when set, keeps only users with that flag.
	Active *bool
	// Role, when set, keeps only users holding a grant of that role.
	Role string
	// Attribute, when set, keeps only users with that exact attribute.
	Attribute *AttributeMatch
	// Organization, when set, keeps only users of the organization with this
	// identifier. An identifier no organization has matches nothing; one
	// beyond MaxTextBytes or holding a NUL byte is ErrInvalidInput, and so is
	// one the store cannot represent.
	Organization string
	// Group, when set, keeps only users whose organization belongs to the
	// group with this identifier, checked as Organization is. Given together
	// with Organization, both must hold, so an organization outside the group
	// lists nothing.
	Group string
	// PageSize is the number of users to return; zero means the default.
	PageSize int
	// Cursor continues a list from the Next of the previous page.
	Cursor string
	// Offset is the number of users to skip before the page; zero, the
	// default, is the first page. It is the alternative to Cursor, and naming
	// both is ErrInvalidInput, as is a negative offset or one above the
	// service's maximum (DefaultMaxListOffset, WithMaxListOffset).
	//
	// Offset paging lets a caller jump to page n, at a cost: the store reads
	// and discards the skipped users, and users created or deleted between two
	// requests make a later page skip or repeat a user. A Cursor continues
	// after the last user seen and is the consistent way to walk a whole list;
	// use Offset for a page picker, not for an export.
	Offset int
}

// UserPage is one page of a list.
type UserPage struct {
	Users []User
	// Next continues the list by cursor. It is empty when the page was not
	// full, and always for a page listed from a non-zero offset, which has no
	// cursor to continue: a caller that wants the next offset page adds the
	// page size to the offset. A page from offset zero is the first page of the
	// default listing and carries Next as usual.
	// It is opaque, not signed: a caller that edits one only moves where a list starts, in a list
	// it may already read in full, so it grants nothing and is not an access token.
	Next string
}

// UserChange names the fields an update changes; a nil field is unchanged.
type UserChange struct {
	// Username renames the user when non-nil. Nil, the default, leaves it
	// unchanged. It is validated as NewUser.Username is (not blank, no leading
	// or trailing white space, valid UTF-8 without control characters, at most
	// MaxTextBytes), and the store refuses one another user holds as
	// UserStore.CreateUser does. A change naming only a username is a change.
	//
	// UserStore.UpdateUser writes it and reports whether the stored username
	// differed, byte for byte. Re-sending the current username is a write
	// that renames nothing.
	//
	// What a rename leaves behind:
	//   - Sessions are keyed by the user identifier and survive a rename,
	//     unless WithSessionRevocation is given.
	//   - Lockout state (failure counts, streaks and holds) stays with the
	//     account: the lockout keys it by the user identifier, which a rename
	//     does not change, so a renamed account keeps its counts and its hold
	//     under its new username, and by its email with login by email. No
	//     Reset of the old username is needed. Whoever takes the old username
	//     next resolves to their own account and starts clean. An import that
	//     renames reserves the old name only under WithImportUsernameReservation.
	//   - The standalone JWTAuthenticator in username-subject mode keeps
	//     accepting tokens naming the old username until they expire, and once
	//     another user takes that username they name that user. The user
	//     identifier as the token subject, the default, is the real fix: an
	//     identifier is never reused. A consumer that keeps the username
	//     subject gives NewUsers WithUsernameReservation, set to at least the
	//     longest lifetime of any token issued in that mode, so the old
	//     username is refused to every other user for that long. A token that
	//     outlives the period is not protected, and without the option the
	//     old username is free at once.
	Username *string
	Name     *string
	Email    *string
	// EmailVerifiedAt is set when non-nil; a pointer to the zero time clears it.
	// When Email is named and EmailVerifiedAt is nil, the store keeps the
	// stored verification time if Email equals the stored email ignoring ASCII letter case,
	// and clears it otherwise, so a new or cleared email is never verified by
	// the old address's verification (see UserStore.UpdateUser). A non-zero
	// time with no email to verify is ErrInvalidInput.
	EmailVerifiedAt *time.Time
	// Attributes replaces the whole set when non-nil; an empty non-nil map
	// removes every attribute.
	Attributes map[string]string
	// Organization is set when non-nil; a pointer to a nil organization
	// removes it.
	Organization **identity.Organization
}

// UsernameRelease is what a store records of the username a rename releases.
// The service decides it, never the caller: it is a parameter of
// UserStore.UpdateUser and ImportStore.ImportUser, not a field of UserChange or
// ImportedUser.
//
// The zero value records nothing: the released username is free at once.
type UsernameRelease struct {
	// ReservedUntil is when the reservation of the released username ends.
	// Until then the store refuses that username to every user but the one
	// who released it. A reservation is live while ReservedUntil is strictly
	// after the store's own clock, so a time already past records a
	// reservation that refuses nothing. The zero time records none.
	ReservedUntil time.Time
}

// IsZero reports whether r records no reservation.
func (r UsernameRelease) IsZero() bool { return r.ReservedUntil.IsZero() }

// UserQuery is a UserFilter the service has validated: the page size is the
// bounded Limit and the cursor is decoded into the last pair of the previous
// page. A store lists users ordered by (lower(username), id), strictly after
// (AfterUsername, AfterID) when AfterUsername is not empty, or after skipping
// Offset users when Offset is not zero. UserStore.CountUsers receives a query
// holding the filters only: Limit, Offset and the After fields are zero, and a
// store ignores them.
type UserQuery struct {
	// Search is literal text matched as a substring of the username, the
	// display name and the email, ignoring case; a store escapes its own
	// wildcard characters (%, _ and \ for LIKE).
	Search    string
	Active    *bool
	Role      string
	Attribute *AttributeMatch
	// Organization, when not empty, keeps only live users whose organization
	// has this identifier. Group, when not empty, keeps only live users whose
	// organization belongs to the group with this identifier. Both are
	// identifiers the service only bounds: one no record has matches nothing,
	// and one the store cannot represent is ErrInvalidInput.
	Organization string
	Group        string
	// AfterUsername is the username of the last user of the previous page as
	// stored, not case-folded, and AfterID its identifier; both are empty on
	// the first page. They come from a cursor the caller may have changed: a
	// store that cannot represent AfterID answers ErrInvalidInput, not a
	// storage error.
	AfterUsername string
	AfterID       identity.UserID
	// Limit is between 1 and the service's maximum page size.
	Limit int
	// Offset is the number of users to skip, in list order, before the page.
	// The service sets it only when AfterUsername and AfterID are empty, and
	// never above its maximum (WithMaxListOffset); zero is the cursor listing.
	// A store refuses a negative offset, and a non-zero one together with a
	// cursor, with ErrInvalidInput (see UserStore.ListUsers).
	Offset int
}

// ImportedUser is the input of Importer.Import: a user's values as another
// system holds them, written as given.
type ImportedUser struct {
	// ID is the user's identifier, a canonical lower-case UUID.
	ID       identity.UserID
	Username string
	Name     string
	Email    string
	// EmailVerifiedAt is written as given: a zero value clears the stored
	// verification time. Unlike CreatedAt and UpdatedAt, zero is a value, not
	// "not given", so an import never leaves an address verified that the
	// source does not say is.
	EmailVerifiedAt time.Time
	// PasswordHash is stored unchanged. It must be one the importer's
	// recogniser recognises; empty means the user has no password.
	PasswordHash []byte
	Active       bool
	// CreatedAt is the user's creation time. Zero means not given: the store
	// sets the time of the import when it creates the user, and neither
	// compares nor writes it for an existing user.
	CreatedAt time.Time
	// UpdatedAt is the last update time, not before CreatedAt when both are
	// given. Zero means not given, as for CreatedAt.
	UpdatedAt time.Time
	// Roles are the names of the roles the user holds.
	Roles      []string
	Attributes map[string]string
}

// ImportOutcome is what an import did.
type ImportOutcome uint8

// The outcomes of an import. The zero value is none of them.
const (
	// ImportCreated is a user created under the given identifier.
	ImportCreated ImportOutcome = iota + 1
	// ImportUpdated is an existing user whose values differed and were written.
	ImportUpdated
	// ImportUnchanged is an existing user whose values were all equal;
	// nothing was written.
	ImportUnchanged
)

// String returns the outcome's name.
func (o ImportOutcome) String() string {
	switch o {
	case ImportCreated:
		return "created"
	case ImportUpdated:
		return "updated"
	case ImportUnchanged:
		return "unchanged"
	default:
		return "unknown"
	}
}

// ImportChanges names, as a set of bits, the security-relevant fields an
// import changed on an existing user: the password hash, the active flag, the
// username and the email. It names fields, never their values. The zero value
// names none, which is what a creation and an unchanged import report; a
// change to any other field, such as the display name, the roles or the
// attributes, sets no bit.
type ImportChanges uint8

// The fields ImportChanges names, one bit each.
const (
	// ImportChangedPasswordHash is a stored password hash replaced by one
	// that differs byte for byte, an empty hash (no password) included.
	ImportChangedPasswordHash ImportChanges = 1 << iota
	// ImportChangedActive is the active flag turned either way.
	ImportChangedActive
	// ImportChangedUsername is the username changed, in letter case only
	// included.
	ImportChangedUsername
	// ImportChangedEmail is the email changed, in letter case only or to no
	// address included.
	ImportChangedEmail

	// importChangesAll is every defined bit; any other is a store's mistake.
	importChangesAll = ImportChangedPasswordHash | ImportChangedActive | ImportChangedUsername | ImportChangedEmail
)

// Has reports whether c names every field of fields.
func (c ImportChanges) Has(fields ImportChanges) bool { return fields != 0 && c&fields == fields }

// Fields returns the names of the fields c names, in the order of the
// constants: "password", "active", "username" and "email", the names the
// user services' events use. It returns nil when c names none, and never a
// value.
func (c ImportChanges) Fields() []string {
	var out []string

	for _, f := range []struct {
		bit  ImportChanges
		name string
	}{
		{ImportChangedPasswordHash, userFieldPassword},
		{ImportChangedActive, userFieldActive},
		{ImportChangedUsername, userFieldUsername},
		{ImportChangedEmail, userFieldEmail},
	} {
		if c.Has(f.bit) {
			out = append(out, f.name)
		}
	}

	return out
}

// ImportResult is what an import did: its outcome, the security-relevant
// fields it changed, and whether it deactivated the user.
type ImportResult struct {
	Outcome ImportOutcome
	// Changed names the security-relevant fields an update changed. It is
	// zero for ImportCreated and ImportUnchanged, and for an update that
	// changed only other fields.
	Changed ImportChanges
	// Deactivated reports that the update turned the active flag from true to
	// false; Changed then names ImportChangedActive. A reactivation sets
	// ImportChangedActive without it.
	Deactivated bool
}

// Role is a role as an administrator sees it. Its Name is the immutable key of
// its grants and assignments; DisplayName is what a "rename" changes.
type Role struct {
	Name        string
	DisplayName string
	Description string
	Labels      []string
	SuperRole   bool
	// Version increases on every write to the role and its grants.
	Version int64
	// Assigned is the number of live users holding the role; the store fills
	// it and Create ignores it.
	Assigned int
}

// RoleChange names the fields a role update changes; a nil field is unchanged.
// The name cannot change.
type RoleChange struct {
	DisplayName *string
	Description *string
	// Labels replaces the whole set when non-nil; a pointer to an empty slice
	// removes every label.
	Labels    *[]string
	SuperRole *bool
}

// Grant is one privilege a role holds on a resource.
type Grant struct {
	Group     string
	Resource  string
	Privilege string
	// Granted is false for a privilege the role explicitly does not hold.
	Granted bool
	// Scope is how far the privilege reaches; empty reads as identity.ScopeAll.
	Scope identity.Scope
}

// ResourceGrants is the complete privilege list of one resource, which
// Grants.Replace writes in place of the resource's current grants.
type ResourceGrants struct {
	Group    string
	Resource string
	// Grants is every grant the resource keeps; an empty list removes them
	// all. A grant's Group and Resource may be left empty, and then are the
	// ResourceGrants' own.
	Grants []Grant
}

// Assignment is a role grant to add to a user.
type Assignment struct {
	// Role is the role's name.
	Role string
	// Primary makes the grant the user's primary one.
	Primary bool
	// Start and End bound the grant; a zero time is unbounded. End must be
	// after Start when both are set.
	Start, End time.Time
}

// Group is a group as an administrator sees it: a grouping organizations
// belong to. Its ID is opaque to the service; the store decides which
// identifiers it can represent (scrty's stores require a canonical UUID).
// Names are not unique.
type Group struct {
	// ID identifies the group. On Groups.Create an empty ID is generated
	// (WithIDGenerator) and a given one is kept.
	ID   string
	Name string
	// Internal marks a group of the consumer's own organizations; its meaning
	// is the consumer's, and a principal carries it as identity.Group.Internal.
	Internal bool
	// Version increases on every write to the group. An update or a deletion
	// names the version the caller read.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// GroupChange names the fields a group update changes; a nil field is
// unchanged. A change naming no field is ErrInvalidInput. A field named with
// its stored value is still written: the version increases and the event
// lists the fields whose stored value changed, which may be none.
type GroupChange struct {
	Name     *string
	Internal *bool
}

// GroupFilter is what Groups.List accepts.
type GroupFilter struct {
	// Search matches the name as a substring, ignoring case. Its wildcard
	// characters are taken literally. It is at most MaxSearchBytes, without a
	// NUL byte.
	Search string
	// PageSize is the number of groups to return; zero means the default
	// (WithPageSize).
	PageSize int
	// Cursor continues a list from the Next of the previous page of a group
	// list. A cursor of another list, users or organizations, is
	// ErrInvalidInput.
	Cursor string
}

// GroupQuery is a GroupFilter the service has validated: the page size is the
// bounded Limit and the cursor is decoded into the last pair of the previous
// page.
type GroupQuery struct {
	// Search is literal text matched as a substring of the name, ignoring
	// case; a store escapes its own wildcard characters (%, _ and \ for LIKE).
	Search string
	// AfterName is the name of the last group of the previous page as stored,
	// not case-folded, and AfterID its identifier. Both are empty on the first
	// page; AfterID is never empty on a later one, while AfterName may be.
	// They come from a cursor the caller may have changed: a store that cannot
	// represent AfterID answers ErrInvalidInput, not a storage error.
	AfterName string
	AfterID   string
	// Limit is between 1 and the service's maximum page size.
	Limit int
}

// GroupPage is one page of a group list.
type GroupPage struct {
	Groups []Group
	// Next continues the list by cursor; it is empty when the page was not
	// full. It is opaque, not signed, and only a group list accepts it.
	Next string
}

// Organization is an organization as an administrator sees it. A user belongs
// to at most one organization, and an organization to at most one group. Its
// ID is opaque to the service, as a Group's is. Names are not unique.
type Organization struct {
	// ID identifies the organization. On Organizations.Create an empty ID is
	// generated (WithIDGenerator) and a given one is kept.
	ID   string
	Name string
	// Group is the identifier of the organization's group; empty means none.
	// A write naming a group that does not exist is ErrInvalidInput.
	Group string
	// Version increases on every write to the organization. An update or a
	// deletion names the version the caller read.
	Version   int64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// OrganizationChange names the fields an organization update changes; a nil
// field is unchanged. A change naming no field is ErrInvalidInput. A field
// named with its stored value is still written: the version increases and the
// event lists the fields whose stored value changed, which may be none.
type OrganizationChange struct {
	Name *string
	// Group moves the organization to the group with this identifier when
	// non-nil; a pointer to the empty string leaves it in none.
	Group *string
}

// OrganizationFilter is what Organizations.List accepts.
type OrganizationFilter struct {
	// Search matches the name as a substring, ignoring case. Its wildcard
	// characters are taken literally. It is at most MaxSearchBytes, without a
	// NUL byte.
	Search string
	// Group, when set, keeps only the organizations of the group with this
	// identifier. An identifier no group has matches nothing; one the store
	// cannot represent is ErrInvalidInput.
	Group string
	// PageSize is the number of organizations to return; zero means the
	// default (WithPageSize).
	PageSize int
	// Cursor continues a list from the Next of the previous page of an
	// organization list. A cursor of another list, users or groups, is
	// ErrInvalidInput.
	Cursor string
}

// OrganizationQuery is an OrganizationFilter the service has validated, as
// GroupQuery is a GroupFilter.
type OrganizationQuery struct {
	// Search is literal text matched as a substring of the name, ignoring
	// case; a store escapes its own wildcard characters.
	Search string
	// Group, when not empty, keeps only the organizations of that group. A
	// store that cannot represent it answers ErrInvalidInput.
	Group string
	// AfterName and AfterID continue the list as GroupQuery's do.
	AfterName string
	AfterID   string
	// Limit is between 1 and the service's maximum page size.
	Limit int
}

// OrganizationPage is one page of an organization list.
type OrganizationPage struct {
	Organizations []Organization
	// Next continues the list by cursor; it is empty when the page was not
	// full. It is opaque, not signed, and only an organization list accepts
	// it.
	Next string
}

// ProtectedPrivilege names a privilege whose last holder an identity store
// configured to protect it refuses to remove: a group, a resource and a
// privilege, compared as the default authorizer compares them (surrounding
// ASCII whitespace trimmed, ASCII letters folded, nothing wider). Every field
// is required.
//
// A user holds it, at the store's clock time once the write holds the
// protection's locks, when the user is active and
// not deleted, and the first primary assignment in force at that time (by
// assignment order; start inclusive, end exclusive) has a non-blank role that
// is a super role or grants the privilege with scope all (an empty scope or
// exactly "all"). That is how the default authorizer, loading stored roles,
// judges a request. A consumer privilege-name comparer, a consumer role
// loader and roles synchronised from claims are not mirrored, and two
// privilege rows for one resource that differ only in spelling may be
// judged differently from the request-time judgement.
//
// There is no default: no privilege is protected unless the consumer lists
// it in the identity store's WithProtectedPrivileges. The writes judged are
// those that can remove a holder: replacing a role's grants, clearing a
// role's super flag, a forced role delete, removing or re-marking an
// assignment, adding a primary assignment, deactivating or deleting a user,
// import, and an identity-port update that names roles. Holders are judged
// when a change is made, so an assignment end date that later passes is not
// refused by anything; keep one holder on an assignment with no end date, or
// on a super role. Configure every store instance that writes the same
// tables, and run judged writes in short transactions of their own.
//
// The identity database must use UTF8 encoding: the holder check trims
// Unicode whitespace as the authorizer does, which PostgreSQL does only in
// UTF8. In any other encoding every judged write fails with a storage error
// naming the encoding, and changes nothing.
type ProtectedPrivilege struct {
	Group     string
	Resource  string
	Privilege string
}
