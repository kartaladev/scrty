package admin

import (
	"errors"
	"fmt"
)

// The reasons an administration call fails for, each identifiable with
// errors.Is. A storage failure matches none of them. Error text never contains
// a username, an email, an attribute value or a password hash.
var (
	// ErrConfig is wrapped by every error a constructor in this package
	// returns for a wiring mistake. An input the caller got wrong, such as an
	// offset above the maximum, is ErrInvalidInput instead.
	ErrConfig = errors.New("admin: invalid configuration")

	// ErrNotFound reports that no live user, role, assignment, group or
	// organization has the given identifier or name.
	ErrNotFound = errors.New("admin: not found")

	// ErrAlreadyExists reports a username, email, role name, or user, group
	// or organization identifier already taken. The concrete error is an
	// AlreadyExistsError naming the field.
	ErrAlreadyExists = errors.New("admin: already exists")

	// ErrStillAssigned reports a deletion refused because the record is still
	// referenced, and nothing was deleted: a role assigned to a live user and
	// deleted without force (Roles.Delete), a group an organization names
	// (Groups.Delete), or an organization a live user names
	// (Organizations.Delete). Groups and organizations have no forced
	// deletion: remove the references first.
	ErrStillAssigned = errors.New("admin: still assigned")

	// ErrStaleUpdate reports that the stored version differs from the one the
	// caller read. Nothing was written.
	ErrStaleUpdate = errors.New("admin: stale update")

	// ErrUnknownPrivilege reports a grant that names a resource, privilege or
	// scope the catalogue does not list.
	ErrUnknownPrivilege = errors.New("admin: unknown privilege")

	// ErrInvalidInput reports input outside the documented bounds or shape,
	// including a cursor that does not decode.
	ErrInvalidInput = errors.New("admin: invalid input")

	// ErrNoActor reports a write whose context carries neither a principal nor
	// a system actor.
	ErrNoActor = errors.New("admin: no actor")

	// ErrSessionsNotRevoked reports that an account change committed but
	// ending the user's sign-ins then failed: the session revocation
	// WithSessionRevocation configures, or the grant revocation
	// WithGrantRevocation configures, returned an error or did not finish
	// within the library's revocation limit. It covers a rename (Users.Update),
	// a deactivation (Users.Deactivate), a deletion (Users.Delete), an
	// administrator's password set (Users.SetPassword), and an import that
	// changed the password hash or deactivated the user (Importer.Import,
	// with WithImportSessionRevocation or WithImportGrantRevocation, which
	// returns the ImportResult with the error). The revocation runs on
	// a context detached from the caller's cancellation, so a caller that
	// hangs up after the commit does not cause it. The error wraps every
	// revoker's error, and the deadline's when the bound passed.
	//
	// The change is committed and its event and audit record were delivered;
	// only the revocation needs retrying. Users.Update, Users.Deactivate and
	// Users.SetPassword return the updated user with the error; Users.Delete
	// returns only the error, so a match means "deleted, revocation pending".
	// Users.Deactivate retries: repeated for a user already inactive, it writes
	// nothing and emits no event, but runs the revocations again and returns
	// their outcome. The other methods do not: a second deletion is
	// ErrNotFound, and a repeated rename or password set is a new change.
	// Retry those by calling SessionRevoker.DeleteByUser and
	// GrantRevoker.RevokeUserGrants directly.
	ErrSessionsNotRevoked = errors.New("admin: the user's sign-ins were not ended")

	// ErrAuditFailed reports a write refused because its required audit
	// delivery failed (WithAuditRequired): the audit sink returned an error,
	// panicked, had not returned when the audit timeout passed, or had not
	// returned when the caller's context ended. The write was rolled back and
	// no event was reported.
	//
	// The error carries a fixed cause only: it never wraps or repeats the
	// sink's error or a panic's value, which may repeat the change's values,
	// so a sink error matching another sentinel of this package never makes
	// the returned error match it. It also matches context.DeadlineExceeded
	// when the audit timeout passed, and the caller's context error when that
	// ended first. It is a server-side failure, not the caller's: map it to
	// 500. Without WithAuditRequired, which is the default, no call returns
	// it.
	ErrAuditFailed = errors.New("admin: the audit sink failed; the change was not made")
)

// The fields an AlreadyExistsError names.
const (
	// FieldUsername is a username another user holds, deleted or not, or one
	// equal to another live user's email.
	FieldUsername = "username"
	// FieldEmail is an email another live user holds, or one equal to another
	// user's username.
	FieldEmail = "email"
	// FieldRole is a role name another role holds.
	FieldRole = "role"
	// FieldID is a user identifier an import names that belongs to a
	// soft-deleted user: a deleted user is never undeleted, so its identifier
	// cannot be imported again. It is also a group or organization identifier
	// a creation gives that another group or organization holds.
	FieldID = "id"
)

// AlreadyExistsError is the concrete error behind ErrAlreadyExists. It names
// the field that collided and never the value.
type AlreadyExistsError struct {
	// Field is FieldUsername, FieldEmail, FieldRole or FieldID.
	Field string
}

// Error returns fixed text naming the field only.
func (e AlreadyExistsError) Error() string { return "admin: already exists: " + e.Field }

// Is reports whether target is ErrAlreadyExists.
func (e AlreadyExistsError) Is(target error) bool { return target == ErrAlreadyExists }

// ErrLastHolder reports a change refused by last-holder protection: at least
// one user held a protected privilege, or with the write guards on a super
// role, before the change, and none would after it. Nothing was written. The
// concrete error from LastHolderError names the protected privilege as
// group/resource/privilege; the one from LastSuperHolderError has a fixed text
// naming neither a role nor a user. Neither reveals who the last holder is.
//
// It comes from two settings. Protection of privileges is configured
// on the identity store (the shipped stores' WithProtectedPrivileges), not on
// the services, which pass the error through unchanged. The write guards'
// last-super protection (WithWriteGuards) returns it for a change that would
// remove the last super-role holder. With neither configured, which is the
// default, no call returns it. Map it to 409 Conflict.
//
// The guarantee has stated limits: it covers only writes made through a store
// configured with the protection (several instances configured differently
// guard only their own writes, and writes that bypass the store are not
// guarded); it does not stop an assignment end date from passing; and the
// holder count mirrors the default authorizer with stored roles, not a
// consumer comparer, role loader or claim-synchronised roles. An
// installation with no holder yet is not blocked.
var ErrLastHolder = errors.New("admin: the change would leave no holder of a protected privilege")

// LastHolderError returns an error wrapping ErrLastHolder that names protected
// as group/resource/privilege, spelled as protected gives it. An identity store
// returns it for the protected privilege whose last holder the refused change
// would have removed; a store that enforces protection of its own returns it
// too.
func LastHolderError(protected ProtectedPrivilege) error {
	return fmt.Errorf("%w: %s/%s/%s", ErrLastHolder, protected.Group, protected.Resource, protected.Privilege)
}

// ErrEscalation reports a write refused by the write guards because it
// exceeds what the actor may do. The concrete error is an EscalationError
// naming the rule that refused it. Nothing was written. Its text names the
// rule and never a user, a role's holder or a value. Map it to 403 Forbidden.
//
// The guards are opt-in on the identity store; with them off, which is the
// default, no call returns it. Only a call through a guarded store does. The
// refusal is not ErrLastHolder: a change can be refused by one, the other, or
// neither.
var ErrEscalation = errors.New(escalationText)

// escalationText is the fixed text of ErrEscalation, shared with
// EscalationError so the latter never calls Error on a sentinel.
const escalationText = "admin: the change exceeds what the actor may do"

// EscalationRule names the rule an EscalationError reports. Its values are
// the stable strings RuleSuperActor and RuleSelf.
type EscalationRule string

// The rules an EscalationError names.
const (
	// RuleSuperActor is a write by an actor whose active role is not a super
	// role as stored at the time of the write.
	RuleSuperActor EscalationRule = "super-actor"
	// RuleSelf is an administrative write to the actor's own record.
	RuleSelf EscalationRule = "self"
)

// EscalationError is the concrete error behind ErrEscalation. It names the
// rule that refused the write and nothing else. It is returned and matched as
// a value: use errors.As with an admin.EscalationError target, not a pointer.
type EscalationError struct {
	// Rule is RuleSuperActor or RuleSelf.
	Rule EscalationRule
}

// Error returns fixed text naming the rule only.
func (e EscalationError) Error() string { return escalationText + ": " + string(e.Rule) }

// Unwrap returns ErrEscalation, so errors.Is matches it and nothing else.
func (e EscalationError) Unwrap() error { return ErrEscalation }

// lastSuperHolderError is the concrete error LastSuperHolderError returns.
type lastSuperHolderError struct{}

func (lastSuperHolderError) Error() string {
	return "admin: the change would remove the last super-role holder"
}

func (lastSuperHolderError) Unwrap() error { return ErrLastHolder }

// LastSuperHolderError returns the error a guarded identity store gives a
// change that would leave no live holder of a super role. It matches
// ErrLastHolder and no other reason, and its text is fixed: it names neither a
// role nor a user, so a refused deactivation does not reveal who the last
// holder is.
func LastSuperHolderError() error { return lastSuperHolderError{} }
