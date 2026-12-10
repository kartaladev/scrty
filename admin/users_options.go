package admin

import (
	"context"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/pkg/id"
)

//go:generate mockgen -destination=idgenerator_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/pkg/id Generator
//go:generate mockgen -destination=history_mock_test.go -package=admin_test -typed github.com/kartaladev/scrty/authenticate/password History

// The defaults of NewUsers. Each is replaceable by the option named beside it.
const (
	// DefaultPageSize is the page size of a list that names none (WithPageSize).
	DefaultPageSize = 50
	// DefaultMaxPageSize is the largest page a list may ask for (WithPageSize).
	DefaultMaxPageSize = 500
	// DefaultMaxListOffset is the largest offset a list may skip
	// (WithMaxListOffset).
	DefaultMaxListOffset = 10_000
	// DefaultAttributeNameBytes bounds an attribute name (WithAttributeLimits).
	DefaultAttributeNameBytes = 64
	// DefaultAttributeValueBytes bounds an attribute value (WithAttributeLimits).
	DefaultAttributeValueBytes = 1024
	// DefaultAttributeCount bounds the attributes of one user (WithAttributeLimits).
	DefaultAttributeCount = 64
)

// UsersOption configures NewUsers. The options of this file, WithPageSize to
// WithIDGenerator, are UsersOptions; every Option, such as WithEventSink, is
// one too.
type UsersOption interface {
	applyUsers(c *usersConfig) error
}

// ListOption is the option WithPageSize and WithIDGenerator return. NewUsers,
// NewGroups and NewOrganizations all accept it, so one value configures every
// service that lists and creates records. It is a UsersOption, so a
// []UsersOption holds it as before.
type ListOption interface {
	UsersOption
	GroupsOption
	OrganizationsOption
}

// listConfig is what a ListOption sets.
type listConfig struct {
	pageDefault, pageMax int
	ids                  id.Generator
}

func defaultListConfig() listConfig {
	return listConfig{pageDefault: DefaultPageSize, pageMax: DefaultMaxPageSize}
}

// fillDefaults fills in the defaults the options left.
func (c *listConfig) fillDefaults() {
	if c.ids == nil {
		c.ids = id.NewV7Generator()
	}
}

// listOption is a ListOption.
type listOption func(*listConfig) error

func (o listOption) apply(c *listConfig) error {
	if o == nil {
		return nil
	}

	return o(c)
}

func (o listOption) applyUsers(c *usersConfig) error           { return o.apply(&c.listConfig) }
func (o listOption) applyGroups(c *recordsConfig) error        { return o.apply(&c.listConfig) }
func (o listOption) applyOrganizations(c *recordsConfig) error { return o.apply(&c.listConfig) }

// usersOption is a UsersOption only NewUsers accepts.
type usersOption func(*usersConfig) error

func (o usersOption) applyUsers(c *usersConfig) error {
	if o == nil {
		return nil
	}

	return o(c)
}

type usersConfig struct {
	common
	attributeLimits
	listConfig

	// offsetMax bounds UserFilter.Offset.
	offsetMax int
	encoder   password.Encoder
	policy    *password.Policy
	revoker   SessionRevoker
	grants    GrantRevoker
	// reserve is how long a renamed-away username is reserved; zero is off.
	reserve time.Duration
	// emailNotice is called after a committed email change; nil sends none.
	emailNotice EmailChangeNotifier
	// usernamePolicy checks a new username after the fixed checks; NewUsers
	// fills in DefaultUsernamePolicy when no option set one.
	usernamePolicy UsernamePolicy
}

// attributeLimits are the bounds on profile attributes Users and Importer
// enforce.
type attributeLimits struct {
	attrNameBytes, attrValueBytes, attrN int
}

func defaultAttributeLimits() attributeLimits {
	return attributeLimits{
		attrNameBytes: DefaultAttributeNameBytes, attrValueBytes: DefaultAttributeValueBytes, attrN: DefaultAttributeCount,
	}
}

// AttributeLimitsOption is the option WithAttributeLimits returns. Both
// NewUsers and NewImporter accept it, so the two enforce the same bounds.
type AttributeLimitsOption func(*attributeLimits) error

func (o AttributeLimitsOption) applyUsers(c *usersConfig) error {
	return o.apply(&c.attributeLimits)
}

func (o AttributeLimitsOption) applyImporter(c *importerConfig) error {
	return o.apply(&c.attributeLimits)
}

func (o AttributeLimitsOption) apply(l *attributeLimits) error {
	if o == nil {
		return nil
	}

	return o(l)
}

// WithPageSize sets the page size of a list that names none, and the largest
// page it may name. Both must be at least one and def must not exceed maxSize, or
// the constructor fails with an error matching ErrConfig. NewUsers, NewGroups
// and NewOrganizations accept it; each service keeps the bounds it is given.
//
// Default: DefaultPageSize and DefaultMaxPageSize.
func WithPageSize(def, maxSize int) ListOption {
	return listOption(func(c *listConfig) error {
		if def < 1 || maxSize < 1 || def > maxSize {
			return fmt.Errorf("%w: page sizes need 1 <= default <= maximum", ErrConfig)
		}

		c.pageDefault, c.pageMax = def, maxSize

		return nil
	})
}

// WithAttributeLimits sets the bounds on profile attributes: the bytes of a
// name, the bytes of a value, and the attributes of one user. Each must be at
// least one, or the constructor fails with an error matching ErrConfig. The
// bounds belong to the service: a store behind it may hold more. NewUsers and
// NewImporter both accept the option; give it to both so an imported user can
// be edited afterwards.
//
// Default: DefaultAttributeNameBytes, DefaultAttributeValueBytes and
// DefaultAttributeCount.
func WithAttributeLimits(nameBytes, valueBytes, count int) AttributeLimitsOption {
	return func(c *attributeLimits) error {
		if nameBytes < 1 || valueBytes < 1 || count < 1 {
			return fmt.Errorf("%w: attribute limits must be at least one", ErrConfig)
		}

		c.attrNameBytes, c.attrValueBytes, c.attrN = nameBytes, valueBytes, count

		return nil
	}
}

// WithPasswordEncoder sets the encoder SetPassword hashes a new password with,
// by building the default policy with it (password.WithEncoder), whatever the
// order of the options; that policy also refuses a password longer than the
// encoder's stated input limit before any hashing. A nil encoder fails
// NewUsers with an error matching ErrConfig.
//
// The policy is what encodes, so this option cannot be combined with
// WithPasswordPolicy: giving both fails NewUsers with an error matching
// ErrConfig rather than ignore the encoder. With a policy of your own, build
// it with password.WithEncoder instead; when it has a reuse rule
// (password.NoReuse), that is also the encoder its rule matches stored hashes
// with, so a hash of a consumer's own encoding is detected on reuse.
//
// Default: password.NewArgon2idEncoder at its defaults.
func WithPasswordEncoder(encoder password.Encoder) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if nilcheck.IsNil(encoder) {
			return fmt.Errorf("%w: password encoder is nil", ErrConfig)
		}

		c.encoder = encoder

		return nil
	})
}

// WithPasswordPolicy sets the policy SetPassword changes a password through
// (password.Policy.Change): its rules check the new password, its encoder
// hashes it, and its reuse rule, when it has one, retires the replaced hash
// through the consumer's history and prunes it to the rule's depth. The store
// writes only the new hash and the change time, which is WithClock's. A nil
// policy fails NewUsers with an error matching ErrConfig, and so does giving
// WithPasswordEncoder too: build the policy with password.WithEncoder instead,
// which is also the encoder its reuse rule matches stored hashes with.
//
// Default: password.NewPolicy(password.WithEncoder(e), password.WithClock(c)),
// where e is the configured encoder and c the service clock; it has no reuse
// rule, so no history is recorded.
func WithPasswordPolicy(policy *password.Policy) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if policy == nil {
			return fmt.Errorf("%w: password policy is nil", ErrConfig)
		}

		c.policy = policy

		return nil
	})
}

// WithIDGenerator sets the generator of the identifiers a service creates
// records under: users for NewUsers, groups for NewGroups, organizations for
// NewOrganizations. A group or organization created with an identifier the
// caller gives keeps it, and calls no generator. A nil generator fails the
// constructor with an error matching ErrConfig. The identifier is stored in a
// column of the store's type: the default store's is a UUID, which the default
// generator's text form satisfies.
//
// Default: id.NewV7Generator.
func WithIDGenerator(generator id.Generator) ListOption {
	return listOption(func(c *listConfig) error {
		if nilcheck.IsNil(generator) {
			return fmt.Errorf("%w: identifier generator is nil", ErrConfig)
		}

		c.ids = generator

		return nil
	})
}

// WithSessionRevocation makes Users end every session of a user after an
// account change that should sign the user out. After the store commits the
// change and its event is reported, Users calls r.DeleteByUser with the user's
// identifier, on a context detached from the caller's cancellation and
// deadline (its values are kept) and bounded to the library's revocation limit
// (ten seconds, which this text follows when it changes), so a caller that
// hangs up after the commit still ends the sessions. The changes are:
//
//	Update       the stored username changed
//	Deactivate   the user went from active to inactive
//	Delete       the soft deletion committed
//	SetPassword  the password was written and the caller is not the user
//
// Reactivate and any other update revoke nothing. Importer.Import revokes only
// under its own option (WithImportSessionRevocation). A
// deactivation of a user already inactive writes nothing and reports no event,
// but revokes again and returns the outcome, so repeating it retries a failed
// revocation.
//
// A password set is the user's own, and ends no session, when the principal in
// the context has the user's identifier (compared exactly): the revoker would
// end the caller's own sign-in, and this package cannot tell which session is
// current. Ending the user's other sessions after such a change belongs to
// the flow that holds the current session, such as
// session.Sessions.EndOtherSignIns. Her provider grants are still revoked when
// WithGrantRevocation is given. A system actor (WithSystemActor) is never the
// user, so a consumer job that sets a user's password under one, such as a
// recovery flow, signs that user out.
//
// Users deactivated before this option covered deactivation keep the
// sessions they had: the sessions stay stored, are refused on each request
// while the user is inactive, and revive on reactivation. Revoke them once by
// calling the revoker directly. A sign-in that loaded the user as active just
// before a deactivation commits can create a session after the revocation ran;
// it is refused the same way.
//
// A revoker that ignores its context is not bounded by it. An update that
// names no username, re-sends the current one byte for byte, or fails or is
// refused, revokes nothing, even when a store reports renamed for an update
// naming no username, so a profile form that sends every field on each save
// does not sign the user out.
//
// *session.Sessions satisfies SessionRevoker as it is: its DeleteByUser
// removes the user's sessions and the refresh families kept with them. Give
// NewUsers the same *session.Sessions the application signs users in with.
//
// When the revocation fails, the change stays committed and its event and
// audit record are delivered, the failure is logged at error level, and the
// call returns an error matching
// ErrSessionsNotRevoked that wraps the cause (the revoker's error, or the
// deadline's when the bound passed, which the error's text then states). Update,
// Deactivate and SetPassword return the updated user with it; Delete returns
// only the error. Repeating Deactivate retries the revocation (see above);
// for the other changes, calling the same method again revokes nothing, so
// retry by calling the revoker directly.
//
// Provider grants, offline ones included, outlive a session's end; see
// WithGrantRevocation.
//
// The revoker runs when the store returns, not when a transaction the caller
// holds commits. A caller that wraps changes in its own transaction, which
// scrty's stores join, leaves this option out and revokes the sessions itself
// after its own commit; otherwise a later rollback leaves the sessions ended
// for a change that never happened.
//
// A nil revoker, typed nil included, fails NewUsers with an error matching
// ErrConfig.
//
// Default: no revoker; no account change ends a session.
func WithSessionRevocation(revoker SessionRevoker) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if nilcheck.IsNil(revoker) {
			return fmt.Errorf("%w: session revoker is nil; leave admin.WithSessionRevocation out to revoke nothing", ErrConfig)
		}

		c.revoker = revoker

		return nil
	})
}

// EmailChangeNotifier tells the previous address of an account that its email
// changed. See WithEmailChangeNotice.
type EmailChangeNotifier func(ctx context.Context, user identity.UserID, previous string, changedAt time.Time) error

// WithEmailChangeNotice makes Users.Update call notify after a committed
// change of a user's email address, with the address the user held before and
// the time of the change, so the owner of the old mailbox hears of it.
//
// It is called only when the email changes beyond ASCII letter case: a change
// that differs from the stored address only in the case of the letters A-Z,
// one that re-sends the stored address, and one from no address at all call
// nothing. Every other difference is a change, including one that Unicode
// case folding would ignore, such as a dotted capital I (U+0130) or the Kelvin
// sign (U+212A) in place of "i" or "k": such an address reaches another
// domain, so the old mailbox is told. A change to an empty
// address from a stored one calls it with the previous address. The previous
// address is the one Update reads at the caller's version before its
// conditional write, so a concurrent change fails as ErrStaleUpdate rather
// than notice the wrong address. changedAt is the update time of the record
// the store returns, or the Users clock when the record carries none.
//
// The notice compares the previous address with the email on the record the
// store returns from its update, so a store must return what it stored. A
// store that returns an email it did not write makes Update send a false
// notice, or none, and nothing here can tell.
//
// The call runs on a context detached from the caller's cancellation (its
// values are kept) and bounded to thirty seconds, so a caller that hangs up
// after the commit still sends the notice, and a notifier that honours its
// context cannot hold the caller longer; one that ignores its context is not
// bounded by it. The notice is fail-open: a notifier error, timeout or panic is
// recovered and logged at error level, naming the user and never an address
// or the error's text, and Update still succeeds. No error reason is added to
// Update.
//
// Only Users.Update notifies. An email changed through the Importer or
// through the identity port, for example by an OIDC sync, sends no notice.
//
// A nil notifier fails NewUsers with an error matching ErrConfig.
//
// Default: no notice; an email change tells nobody.
func WithEmailChangeNotice(notify EmailChangeNotifier) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if notify == nil {
			return fmt.Errorf(
				"%w: email change notifier is nil; leave admin.WithEmailChangeNotice out to send no notice",
				ErrConfig,
			)
		}

		c.emailNotice = notify

		return nil
	})
}

// WithGrantRevocation makes Users revoke every provider grant of a user,
// offline grants included, after a committed deactivation, deletion or
// password set: it calls revoker.RevokeUserGrants with the user's identifier
// and the change's cause ("admin_deactivation", "admin_deletion" or
// "admin_password_set"), after the session revoker when WithSessionRevocation
// gives one. It runs on a context of its own, detached from the caller's
// cancellation and bounded to the library's revocation limit (ten seconds), so
// a session revoker that uses up its own bound leaves this one a whole bound.
// It works with or without a session revoker.
//
// *oidcprovider.Provider satisfies GrantRevoker as it is.
//
// Rename and Reactivate revoke no grant, and Importer.Import revokes only
// under its own option (WithImportGrantRevocation): grants belong to
// the user's identifier, which a rename does not change. A password set the
// user makes herself revokes her grants too, unlike her sessions (see
// WithSessionRevocation): an offline refresh token taken before the change,
// which no session revocation reaches, stops working, and her own
// applications may ask her to consent again. A consumer that wants otherwise
// leaves this option out and revokes grants in its own flow.
//
// The bound works only through the context. A revoker that ignores its
// context, or that detaches from it and sets a bound of its own, as
// *oidcprovider.Provider does with its own revocation budget, is not shortened
// by this one: a call can then take up to the session revoker's bound plus
// the grant revoker's own.
//
// Ending a sign-in does not end an offline grant unless the client sets
// EndGrantsWithSignIn, so a consumer whose provider issues offline grants
// gives this option as well as WithSessionRevocation. Users deactivated before
// this option existed keep their grants until the consumer revokes them once
// by hand.
//
// When the revocation fails, the change stays committed and its event is
// delivered; the failure is logged at error level and reported as
// event.GrantRevokeFailed, naming the user and the actor, and the call returns
// an error matching ErrSessionsNotRevoked that wraps every cause. Repeating Deactivate retries the revocation, as
// WithSessionRevocation describes; for the other changes, retry by calling
// RevokeUserGrants directly. Like the session revoker, it runs when
// the store returns, not when a transaction the caller holds commits; a
// caller with its own transaction leaves the option out and revokes after its
// own commit.
//
// A nil revoker, typed nil included, fails NewUsers with an error matching
// ErrConfig.
//
// Default: no revoker; no account change revokes a provider grant.
func WithGrantRevocation(revoker GrantRevoker) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if nilcheck.IsNil(revoker) {
			return fmt.Errorf("%w: grant revoker is nil; leave admin.WithGrantRevocation out to revoke nothing", ErrConfig)
		}

		c.grants = revoker

		return nil
	})
}

// WithMaxListOffset sets the largest UserFilter.Offset a list may name,
// inclusive; a larger offset is refused with ErrInvalidInput before the store
// is called. The bound limits the cost of a deep offset page, which a store
// reads and discards row by row. Zero allows only the first page; a negative
// bound fails NewUsers with an error matching ErrConfig.
//
// Default: DefaultMaxListOffset.
func WithMaxListOffset(maxOffset int) UsersOption {
	return usersOption(func(c *usersConfig) error {
		if maxOffset < 0 {
			return fmt.Errorf("%w: the maximum list offset must not be negative", ErrConfig)
		}

		c.offsetMax = maxOffset

		return nil
	})
}
