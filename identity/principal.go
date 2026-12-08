// Package identity defines who a caller is inside scrty: the principal exposed
// to application code, the details a user store returns, and the ports through
// which a consumer supplies users, role privileges and the multi-factor
// requirement from their own data.
//
// A user reference is opaque and consumer-owned. scrty stores, compares and
// returns it byte-for-byte, and never parses it, changes its case, trims it or
// derives meaning from its format. Role, organization and group identifiers
// follow the same rule.
package identity

import (
	"context"
	"time"
)

// UserID references a user in the consumer's own data.
//
// It is opaque: scrty never parses it, so any format a consumer's store uses
// travels through unchanged. Two references that differ only in case are two
// different users.
type UserID string

// AssignedRole is a role granted to a user.
//
// SuperRole, StartDate and ValidUntil are carried as data. What they mean for
// access is the authorization capability's decision, not this package's.
type AssignedRole struct {
	ID         string
	Name       string
	Primary    bool
	SuperRole  bool
	StartDate  time.Time
	ValidUntil time.Time
}

// Privilege is one named privilege and whether a role holds it.
//
// A privilege that is not granted is carried as refused rather than omitted, so
// a caller can tell "refused" apart from "not mentioned".
type Privilege struct {
	Name    string
	Granted bool

	// Scope is how far the grant reaches. Empty reads as ScopeAll; see
	// EffectiveScope.
	Scope Scope
}

// Scope is how far a granted privilege reaches.
//
// The identity model carries it unchanged. Which scopes a check accepts is the
// authorization capability's decision.
type Scope string

// The defined scopes.
const (
	// ScopeAll reaches every record of the resource. It is what an empty scope
	// reads as, so a loader that records no scope grants as before.
	ScopeAll Scope = "all"

	// ScopeOwn reaches only the records the caller owns.
	ScopeOwn Scope = "own"
)

// EffectiveScope returns the scope the grant carries, reading empty as
// ScopeAll. Any other value, including one this library does not define, is
// returned as stored: the model does not interpret it.
func (p Privilege) EffectiveScope() Scope {
	if p.Scope == "" {
		return ScopeAll
	}

	return p.Scope
}

// ResourcePrivileges are the privileges a role holds on one resource.
//
// Like AssignedRole, this is data the identity model carries unchanged. Whether
// a privilege permits a particular request is the authorization capability's
// decision, not this package's.
type ResourcePrivileges struct {
	Group      string
	Resource   string
	Privileges []Privilege
}

// Group is a grouping an organization belongs to.
type Group struct {
	ID       string
	Name     string
	Internal bool
}

// Organization is the organization a user belongs to.
//
// scrty supplies no default: a user whose store reports no organization has
// none.
type Organization struct {
	ID    string
	Name  string
	Group *Group
}

// Kind distinguishes a human user from a machine caller.
//
// The zero value is KindUser, so a principal built without a kind is a human
// user rather than an unknown one. That is deliberate: a caller who forgets to
// set the kind gets the more restricted identity, since service principals are
// the ones that carry scopes and skip a second factor.
type Kind uint8

// The principal kinds.
const (
	KindUser Kind = iota
	KindService
)

// Principal is the identity scrty exposes outward, to interceptors and to
// application code.
//
// It never carries the password hash. Use PrincipalFromDetails to obtain one
// from a store's record.
type Principal struct {
	ID           UserID
	Name         string // the display name, not the username
	Username     string
	Roles        []*AssignedRole
	ActiveRole   *AssignedRole
	Organization *Organization
	Kind         Kind
	Scopes       []string // granted scopes: a service principal's, or an access token's on a user principal
}

// IsService reports whether p is a machine caller rather than a human user.
func (p Principal) IsService() bool { return p.Kind == KindService }

// Details is the record a user store returns.
//
// It carries the password hash, so it stays on the library's own call paths and
// is never handed outward.
type Details struct {
	ID           UserID
	Name         string // the display name, not the username
	Username     string
	Password     []byte
	Active       bool // false unless the store marks the user active
	Roles        []*AssignedRole
	Organization *Organization

	// PasswordChangedAt is when the password was last changed, as the store
	// records it; a password-age policy reads it to refuse a stale credential.
	// Provision and Update write it only when the caller names it with
	// WithUserPasswordChangedAt or WithUserPasswordChange; a password written
	// without it leaves it as stored (zero on Provision), so a mirrored password
	// never moves it. Naming the zero time clears it.
	//
	// It stays on Details and never reaches Principal: it is record-keeping for
	// the library's own call paths, not part of the outward identity.
	PasswordChangedAt time.Time

	// Email is the user's email address, empty when the store holds none.
	Email string

	// EmailVerifiedAt is when the email was verified, zero when unknown or not
	// verified. The email is never treated as verified unless this is set.
	EmailVerifiedAt time.Time

	// EmailChangedAt is when the email last changed by more than ASCII letter case,
	// as the store records it. Zero means unknown: no change is recorded, which
	// is also what a store that does not record it returns, and what an email
	// changed before the store began recording reads as. A reader treats zero
	// as unknown, never as a recent change. A consumer store should record it
	// whenever a write changes the email beyond ASCII letter case, or the
	// recently-changed-email protection of an administrator-triggered password
	// reset has nothing to judge. A user created with an email carries zero.
	//
	// Like PasswordChangedAt it stays on Details and never reaches Principal.
	EmailChangedAt time.Time
}

// EmailVerified reports whether the email carries a verification time. A nil
// receiver is not verified.
func (d *Details) EmailVerified() bool {
	return d != nil && !d.EmailVerifiedAt.IsZero()
}

// PrincipalFromDetails maps a store's record to the outward principal.
//
// It drops the password hash, and sets the active role to the primary role when
// the record has one. Where a record flags several roles primary, the first in
// the record wins; the library does not reject the record, because role data is
// carried rather than decided. A nil grant is skipped: there is no grant to
// carry, and a principal holding one would panic in the first caller that reads
// its roles. Absent details yield no principal.
//
// The principal owns everything it carries. Its grants, its organization and
// that organization's group are copies, so application code holding a principal
// cannot write through it into the record the store returned — nor, where that
// record came from a cache, into the store. The active role is one of the
// principal's own grants, so writing through it reaches no further either. The
// copy is deliberately not just of the role slice: the grants are pointers, and
// cloning only the slice would still hand over the record's own grant objects.
func PrincipalFromDetails(details *Details) *Principal {
	if details == nil {
		return nil
	}

	p := &Principal{
		ID:           details.ID,
		Name:         details.Name,
		Username:     details.Username,
		Organization: cloneOrganization(details.Organization),
	}

	if len(details.Roles) > 0 {
		p.Roles = make([]*AssignedRole, 0, len(details.Roles))
	}

	for _, r := range details.Roles {
		if r == nil {
			continue
		}

		grant := *r
		p.Roles = append(p.Roles, &grant)

		if grant.Primary && p.ActiveRole == nil {
			p.ActiveRole = &grant
		}
	}

	return p
}

// ValidAt reports whether the grant is in force at the given time: its start
// date, when set, is not after at, and its valid-until date, when set, is after
// at. A grant valid until exactly at is no longer valid. A nil grant is not
// valid.
func (r *AssignedRole) ValidAt(at time.Time) bool {
	if r == nil {
		return false
	}

	if !r.StartDate.IsZero() && r.StartDate.After(at) {
		return false
	}

	return r.ValidUntil.IsZero() || r.ValidUntil.After(at)
}

// PrincipalFromDetailsAt maps a store's record to the outward principal as of
// the given time.
//
// It keeps only the grants ValidAt reports in force. The active role is the
// first kept primary grant; when the primary grant is not in force the principal
// has no active role, and a non-primary grant is never promoted in its place.
// Everything else follows PrincipalFromDetails, including the copies it makes:
// the caller's details are not modified. Absent details yield no principal.
func PrincipalFromDetailsAt(details *Details, at time.Time) *Principal {
	if details == nil {
		return nil
	}

	filtered := *details
	filtered.Roles = make([]*AssignedRole, 0, len(details.Roles))

	for _, r := range details.Roles {
		if r.ValidAt(at) {
			filtered.Roles = append(filtered.Roles, r)
		}
	}

	return PrincipalFromDetails(&filtered)
}

// cloneOrganization copies an organization and the group it points at.
//
// Both are pointers, so copying the Organization value alone would leave the
// principal's group aliasing the record's.
func cloneOrganization(o *Organization) *Organization {
	if o == nil {
		return nil
	}

	out := *o

	if o.Group != nil {
		group := *o.Group
		out.Group = &group
	}

	return &out
}

// principalContextKey is unexported, so nothing outside this package can attach
// or overwrite the principal a context carries.
type principalContextKey struct{}

// WithPrincipal returns a copy of ctx carrying principal.
//
// An authentication interceptor calls this once it has resolved the caller;
// everything downstream reads the principal back rather than re-resolving it.
func WithPrincipal(ctx context.Context, principal *Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

// PrincipalFromContext returns the principal ctx carries, reporting whether one
// was present.
//
// It reports false for a context carrying a nil principal, so a caller that
// checks ok is never handed a nil to dereference.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalContextKey{}).(*Principal)

	return p, ok && p != nil
}

// MustPrincipalFromContext returns the principal ctx carries, and panics with
// ErrNoPrincipal when there is none.
//
// It is for handlers that run behind an authentication interceptor, where a
// missing principal is a wiring mistake rather than a runtime condition: the
// interceptor either resolved a caller or refused the request, so reaching a
// handler without one means the chain was assembled wrongly. Callers that can
// legitimately run unauthenticated use PrincipalFromContext instead.
func MustPrincipalFromContext(ctx context.Context) *Principal {
	p, ok := PrincipalFromContext(ctx)
	if !ok {
		panic(ErrNoPrincipal)
	}

	return p
}
