package identity

import (
	"context"
	"time"
)

// Field names a user field an option can set.
//
// A provisioner writes exactly the fields whose option was applied, which
// UserChange.IsSet reports, so a field the caller never named is left as the store
// holds it rather than being overwritten with a zero value.
type Field uint8

// The user fields options can set.
const (
	FieldName Field = iota
	FieldEmail
	FieldRoles
	FieldOrganization
	FieldPassword
	FieldPasswordChangedAt

	fieldCount // not a field; keeps the set array in step with the list above
)

// UserChange carries the fields a Provision or Update call named, and which of them
// were named at all.
//
// Implementations decide what to write from IsSet, never from a value being
// empty: naming a field with an empty value is a request to clear it, while not
// naming it at all is a request to leave it alone, and the two are different.
type UserChange struct {
	Name         string
	Email        string
	Roles        []string
	Organization *Organization
	Password     []byte

	PasswordChangedAt time.Time

	set [fieldCount]bool

	expectedPassword []byte
	conditional      bool
}

// IsSet reports whether the caller named field.
func (u *UserChange) IsSet(field Field) bool {
	if field >= fieldCount {
		return false
	}

	return u.set[field]
}

func (u *UserChange) mark(f Field) {
	if f < fieldCount {
		u.set[f] = true
	}
}

// UserOption names one field of a Provision or Update call.
type UserOption func(*UserChange)

// WithUserName names the display name. Unnamed, it is left unchanged by Update
// and empty by Provision.
func WithUserName(name string) UserOption {
	return func(u *UserChange) { u.Name = name; u.mark(FieldName) }
}

// WithUserEmail names the email address.
//
// The email is passed through to the store and is never used to look up or match
// a user: matching on it would let a caller take over an existing account by
// claiming its address.
func WithUserEmail(email string) UserOption {
	return func(u *UserChange) { u.Email = email; u.mark(FieldEmail) }
}

// WithUserRoles names the role names, the first of which is the primary role.
//
// Naming no roles at all still counts as naming the field. On Update, naming
// no usable role name (an empty list, or only empty names) leaves every stored
// grant and the primary role untouched, so a claim a mapper filtered down to
// nothing cannot strip a user's access. On Provision, it creates a user with no
// roles.
func WithUserRoles(roles ...string) UserOption {
	return func(u *UserChange) { u.Roles = roles; u.mark(FieldRoles) }
}

// WithUserOrganization names the organization. A nil organization names the
// field, clearing it.
func WithUserOrganization(org *Organization) UserOption {
	return func(u *UserChange) { u.Organization = org; u.mark(FieldOrganization) }
}

// WithUserPassword names the already-hashed password.
//
// The hash is stored exactly as given and is never hashed again: this package
// does no hashing, and a store that re-hashed here would make every stored
// credential unverifiable.
//
// Named alone, it leaves the stored password-changed time as it was. That is
// right for a password mirrored from an identity provider, and wrong for a local
// change: use WithUserPasswordChange there, or the user is never challenged by
// password-age policy.
func WithUserPassword(hash []byte) UserOption {
	return func(u *UserChange) { u.Password = hash; u.mark(FieldPassword) }
}

// WithUserPasswordChangedAt names when the password was last changed.
//
// Unnamed, the stored time is left as it was by Update, and is zero after
// Provision: no password write moves it on its own. Name it on a local password
// change, together with the new hash (WithUserPasswordChange does both), and the
// store records the rotation that password-age policy reads. Leave it unnamed
// when the password is mirrored from an identity provider, so a mirror written
// on every federated login cannot keep a user permanently fresh. Naming the zero
// time clears it.
func WithUserPasswordChangedAt(changedAt time.Time) UserOption {
	return func(u *UserChange) { u.PasswordChangedAt = changedAt; u.mark(FieldPasswordChangedAt) }
}

// WithUserPasswordChange names a local password change: the already-hashed
// password and when it changed, together.
//
// Use it wherever the user changed their own password or an administrator reset
// it, so the change records itself for password-age policy. A password mirrored
// from an identity provider is named with WithUserPassword alone, so it never
// moves the time.
func WithUserPasswordChange(hash []byte, at time.Time) UserOption {
	return func(u *UserChange) {
		WithUserPassword(hash)(u)
		WithUserPasswordChangedAt(at)(u)
	}
}

// WithUserPasswordIf makes an Update conditional on the stored password hash:
// the update writes only while the stored hash equals expected, and otherwise
// changes nothing and returns ErrNotUpdated.
//
// The store decides the condition in the write itself, never by a read before
// it, so a password change that commits between the caller's read and this
// write is never overwritten. Two conditional updates expecting the same hash
// cannot both succeed. An empty or nil expected matches a user stored with no
// password.
//
// The condition guards the whole update, but it is meant for a password write:
// name the new hash with WithUserPassword. A shipped store refuses the
// condition without a password named, and refuses it on Provision, which has
// no stored hash to compare. It does not move the password-changed time;
// name that too (WithUserPasswordChange) for a change password-age policy
// should see. A rehash, which re-encodes the same password, names only the
// hash.
//
// Unnamed, an update writes whatever the stored hash is.
func WithUserPasswordIf(expected []byte) UserOption {
	return func(u *UserChange) {
		u.expectedPassword = expected
		u.conditional = true
	}
}

// ExpectedPassword reports the hash WithUserPasswordIf named, and whether it
// was named at all. A store that implements Update compares it with the
// stored hash in the same statement that writes, and reports ErrNotUpdated
// when they differ.
func (u *UserChange) ExpectedPassword() ([]byte, bool) {
	return u.expectedPassword, u.conditional
}

// ApplyUserOptions collects opts into a UserChange.
//
// Implementations of UserProvisioner call it to learn which fields the caller
// named. A nil option is skipped, so a caller building an option slice
// conditionally need not filter it first.
func ApplyUserOptions(opts ...UserOption) *UserChange {
	u := &UserChange{}

	for _, opt := range opts {
		if opt != nil {
			opt(u)
		}
	}

	return u
}

// UserLoader loads users from the consumer's own store.
//
// This package ships no implementation. The library's opt-in identity stores
// (in sqlstore, pgxstore and gormstore) implement it, but a component that needs a
// UserLoader and is given none fails at construction rather than falling back
// to an empty store or to one of those.
//
// Input the loader's store cannot represent, such as text the database's
// encoding cannot hold, is reported as ErrUserNotFound, since no user can
// match it. A client therefore cannot cause a load failure with its own input.
//
// A user it returns must carry its Username, the identifier the library keys lockout, sessions,
// events and logs on. A record with an empty Username is a contract violation: the password
// provider refuses it as it would an unknown user, after the same decoy password work, whether
// login by email is on or not, rather than authenticate an account it cannot name.
type UserLoader interface {
	// LoadByUsername loads the user with this username, passed exactly as
	// presented and never trimmed or case-folded: "ALICE" does not load the
	// user "alice". The library's identity stores keep usernames unique
	// ignoring case, so an exact lookup can refuse a case variant but never
	// resolve the wrong account; a consumer that wants case-insensitive
	// sign-in lower-cases usernames before writing and before loading. A miss returns ErrUserNotFound;
	// any other failure returns an error that is not ErrUserNotFound, so a caller
	// can tell "no such user" from "the store is down".
	LoadByUsername(ctx context.Context, username string) (*Details, error)

	// LoadByUserID loads the user with this reference, matched byte-for-byte and
	// never parsed, trimmed or case-folded. The same miss-versus-outage contract
	// applies: a miss returns ErrUserNotFound, and any other failure returns an
	// error that is not.
	//
	// A flow that recorded a reference and later resolves it — redeeming a
	// sign-in link, for one — must load by that reference rather than by the
	// username it was requested with. A username is a reusable handle: reissued
	// to another person, it would let a credential minted for the first
	// authenticate the second.
	LoadByUserID(ctx context.Context, id UserID) (*Details, error)
}

// RoleLoader resolves a role name to the privileges it grants.
//
// This package ships no implementation. The library's opt-in identity stores
// (in sqlstore, pgxstore and gormstore) implement it, and are used only when a consumer
// supplies one.
type RoleLoader interface {
	// LoadPrivileges returns the resource privileges effective for role. A role
	// that grants none returns ErrPrivilegesNotFound.
	LoadPrivileges(ctx context.Context, role string) ([]*ResourcePrivileges, error)
}

// UserProvisioner creates and amends users in the consumer's own store.
//
// Provision and Update are separate verbs rather than one upsert, because an
// upsert would let a caller overwrite an existing account on its first call —
// the same takeover path as matching identities by email.
//
// This package ships no implementation. The library's opt-in identity stores
// (in sqlstore, pgx and gorm) implement it, and are used only when a consumer
// supplies one.
type UserProvisioner interface {
	// Provision creates a user from a required username. A taken username returns
	// ErrUserExists and leaves the existing user untouched. The library's
	// identity stores also treat as taken a username equal to another user's
	// ignoring letter case, deleted users included, and one a live reservation
	// holds in any case; this contract does not bind a consumer's own store.
	// The collision is decided by the write itself, not by a read alone, so
	// concurrent calls for one username create exactly one user. The username
	// policy of the admin package is not applied: the username is whatever the
	// caller passes (the OIDC broker passes the provider's email claim), and
	// case-insensitive uniqueness still applies. A consumer who wants the policy
	// checks the email with admin.DefaultUsernamePolicy, or its own, in its
	// admission rule or by wrapping the provisioner. The first role name is
	// primary and each occurrence of a name creates its own grant. The password
	// hash is stored exactly as given. The password-changed time is stored only
	// when the caller names it with WithUserPasswordChangedAt (or
	// WithUserPasswordChange), and is zero otherwise, including when a password
	// is named without it. The created user is active. Errors never
	// quote the username, which is an email address on just-in-time provisioning.
	Provision(ctx context.Context, username string, opts ...UserOption) (*Details, error)

	// Update amends an existing user, writing only the fields whose option was
	// applied and leaving every other stored field as it was. An unknown username
	// returns ErrUserNotFound and creates nothing. It returns the complete stored
	// record, not only the amended columns. Concurrent updates of one user are
	// serialized.
	//
	// An update conditional on the stored hash (WithUserPasswordIf) writes only
	// while that hash is still the stored one, decided in the write itself, and
	// otherwise writes nothing and returns ErrNotUpdated, which is neither a
	// storage failure nor ErrUserNotFound.
	//
	// PasswordChangedAt is a field like any other: it is written only when the
	// caller names it with WithUserPasswordChangedAt, and naming the zero time
	// clears it. A password named without it leaves the stored time as it was, so
	// a password mirrored from an identity provider on every login never moves
	// it, while a local change records itself by naming both:
	//
	//	// a local change records itself; a mirror names only the hash
	//	store.Update(ctx, username, identity.WithUserPasswordChange(hash, now))
	//
	// A store with last-holder protection on judges an update that names
	// roles: one that would leave a protected privilege with no holder is an
	// error matching admin.ErrLastHolder and writes nothing. Inside a caller's
	// transaction stricter than READ COMMITTED, such an update is refused with
	// an error matching store.ErrIsolationTooStrong, and writes nothing.
	Update(ctx context.Context, username string, opts ...UserOption) (*Details, error)
}

// MFARequirementLookup reports whether a user must use a second factor.
//
// The requirement is recorded with the user rather than with any enrolment, so
// losing an enrolment row cannot silently clear it. Callers fail closed on an
// error rather than reading a failure as "not required".
//
// A reference that names no stored user, including one the implementation
// cannot parse, is answered with ErrUserNotFound, never with "not required":
// the reference comes from an authenticated principal, so an unknown user means
// something changed after the login, and answering false would fail open. A
// stored user with no requirement recorded is not required, with no error. Any
// other failure is an error that is not ErrUserNotFound.
//
// This package ships no implementation. The library's opt-in identity stores
// (in sqlstore, pgx and gorm) implement it, and are used only when a consumer
// supplies one.
type MFARequirementLookup interface {
	Required(ctx context.Context, userID UserID) (bool, error)
}

// EmailLoader loads users by their verified email address.
//
// It is optional: a component that looks users up by email needs one and is
// given none fails at construction, and the library supplies no default. The
// library's opt-in identity stores implement it.
//
// An email is matched ignoring case, and only among users that are not deleted
// and whose email is verified, so an address nobody has proved they control
// never resolves to an account. This is the opposite of passing an email to
// WithUserEmail, which stores it without ever matching on it.
type EmailLoader interface {
	// LoadByEmail loads the user whose verified email is email. A miss, an
	// unverified email and a deleted user all return ErrUserNotFound. Input the
	// store cannot represent, such as text its encoding cannot hold, is reported
	// as ErrUserNotFound too, since no user can match it. Any other failure
	// returns an error that is not ErrUserNotFound, so a caller can tell "no such
	// user" from "the store is down".
	LoadByEmail(ctx context.Context, email string) (*Details, error)
}
