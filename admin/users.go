package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"time"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ascii"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
)

// The causes endSignIns records with a grant revocation, one per account
// change that ends the user's sign-ins.
const (
	causeDeactivation = "admin_deactivation"
	causeDeletion     = "admin_deletion"
	causePasswordSet  = "admin_password_set"
)

// Bounds the service enforces before the store is called.
const (
	// MaxSearchBytes bounds a search text and a role filter.
	MaxSearchBytes = 256
	// MaxTextBytes bounds a username, a display name, an email and an identifier.
	MaxTextBytes = 256
	// MaxPasswordBytes bounds a plain password before it is converted and
	// checked; a longer one is refused as too long whatever the policy's own
	// maximum.
	MaxPasswordBytes = 1 << 16
)

// Users administers users: it lists, reads, creates, updates, deactivates,
// reactivates and deletes them, and sets their passwords.
//
// Users does not authorize. The application guards the routes that reach it,
// and the rules for who may administer whom are the application's. Every write
// requires an actor (ActorFrom) and is refused with ErrNoActor without one,
// before the store is called. Each committed write is reported to the event
// sink and the audit sink, when given: event.UserCreated, event.UserUpdated,
// event.UserArchived, event.UserReactivated, event.UserDeleted and
// event.AuthnPasswordChange. Deactivating an inactive user, or reactivating an
// active one, writes and reports nothing; the deactivation still runs the
// configured revocations again (Deactivate). A Users is safe for concurrent use
// when its store is.
type Users struct {
	store UserStore
	cfg   usersConfig
	// tx carries a required audit delivery; nil unless WithAuditRequired.
	tx AuditInTx
}

// NewUsers returns a Users over store. With only a store it works: pages of 50
// up to 500, the attribute bounds of the Default constants, the default
// password policy and Argon2id encoder, the system clock, version 7
// identifiers, no event sink, no audit sink, no session revocation and the
// routing logger; each option replaces one of those. A list may name an
// offset up to DefaultMaxListOffset (WithMaxListOffset).
//
// A nil store, or an option that cannot work, fails with an error matching
// ErrConfig. A nil option is ignored.
//
// A store that reports its write guards on (GuardReporter) without
// implementing TargetChecker fails with ErrConfig too.
func NewUsers(store UserStore, opts ...UsersOption) (*Users, error) {
	if nilcheck.IsNil(store) {
		return nil, fmt.Errorf("%w: user store is nil", ErrConfig)
	}

	cfg := usersConfig{
		listConfig: defaultListConfig(), attributeLimits: defaultAttributeLimits(), offsetMax: DefaultMaxListOffset,
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}

		if err := opt.applyUsers(&cfg); err != nil {
			return nil, err
		}
	}

	if err := cfg.finish(); err != nil {
		return nil, err
	}

	if cfg.encoder != nil && cfg.policy != nil {
		return nil, fmt.Errorf("%w: WithPasswordEncoder and WithPasswordPolicy were both given; the policy "+
			"encodes the new password, so build it with password.WithEncoder and give only the policy", ErrConfig)
	}

	if cfg.encoder == nil {
		enc, err := password.NewArgon2idEncoder()
		if err != nil {
			return nil, fmt.Errorf("%w: default password encoder: %w", ErrConfig, err)
		}

		cfg.encoder = enc
	}

	if cfg.policy == nil {
		// The default policy is built with the configured encoder, after every
		// option, so it knows the encoder's input limit and, should a consumer
		// later compare hashes with it, matches the encoder's own hashes.
		p, err := password.NewPolicy(password.WithEncoder(cfg.encoder), password.WithClock(cfg.clock))
		if err != nil {
			return nil, fmt.Errorf("%w: default password policy: %w", ErrConfig, err)
		}

		cfg.policy = p
	}

	if cfg.usernamePolicy == nil {
		cfg.usernamePolicy = DefaultUsernamePolicy()
	}

	cfg.fillDefaults()

	// A store whose guards are on must also implement the target check: without
	// it CheckTarget would answer nil and every route relying on it would skip
	// the rules.
	if err := requireTargetChecker(store); err != nil {
		return nil, err
	}

	tx, err := cfg.auditTx(store)
	if err != nil {
		return nil, err
	}

	return &Users{store: store, cfg: cfg, tx: tx}, nil
}

// Guards reports whether the user store judges writes by the write guards
// (GuardReport). It reports the zero value, guards off, when the store does
// not implement GuardReporter, which is the default. Protected is a copy.
func (u *Users) Guards() GuardReport { return reportGuards(u.store) }

// RevokesSessions reports whether WithSessionRevocation gave a session
// revoker. Default: false, no account change ends a session.
func (u *Users) RevokesSessions() bool { return u.cfg.revoker != nil }

// SendsEmailChangeNotice reports whether Update tells the previous address of
// an email change (WithEmailChangeNotice).
func (u *Users) SendsEmailChangeNotice() bool { return u.cfg.emailNotice != nil }

// RevokesGrants reports whether WithGrantRevocation gave a grant revoker.
// Default: false, no account change revokes a provider grant.
func (u *Users) RevokesGrants() bool { return u.cfg.grants != nil }

// CheckTarget reports whether the actor in ctx may act on the user, without
// writing anything: it is for an action that does not write the identity
// store, such as sending a password-reset link or reading a user's sessions,
// and applies the same rules as a judged write.
//
// A context with neither a principal nor a system actor is ErrNoActor, before
// the store is called. Without the write guards (Guards), which is the
// default, it then returns nil and the store is not called. With them it
// returns what the store's TargetChecker returns, unchanged: an
// EscalationError (RuleSuperActor, RuleSelf), ErrNotFound for an unknown or
// deleted user, or a storage error. The user's identifier is passed to the
// store as given, whatever its spelling; the store compares it as it
// identifies users.
//
// The check and the later action are not atomic: an actor demoted in between
// acts once more.
func (u *Users) CheckTarget(ctx context.Context, userID identity.UserID) error {
	if _, err := ActorFrom(ctx); err != nil {
		return err
	}

	// NewUsers refuses a store reporting its guards on without the port; one
	// whose report changed since is refused rather than treated as allowing.
	return checkTargetFirst(ctx, u.store, userID)
}

// List returns a page of live users matching the filter, ordered by
// (lower(username), id). A page size of zero is the default; one above the
// maximum, or below zero, is ErrInvalidInput, as is a search or filter beyond
// its bound and a cursor that does not decode. Next is set when the page is
// full and continues the list.
//
// A filter may instead name an Offset, to jump to a page. A negative offset,
// one above the maximum (default DefaultMaxListOffset, WithMaxListOffset) and
// one together with a Cursor are ErrInvalidInput, decided before the store is
// called. The offset reaches UserStore.ListUsers as UserQuery.Offset, with no
// cursor fields. Offset zero is the first page: it lists as above and carries
// Next, while a page from a non-zero offset has an empty Next. Offset paging
// can skip or repeat a user when users are created or deleted between two
// requests; walk a whole list by cursor, which is consistent. A count and a page are
// separate reads (Count).
func (u *Users) List(ctx context.Context, filter UserFilter) (UserPage, error) {
	if filter.Attribute != nil {
		m := *filter.Attribute
		filter.Attribute = &m
	}

	q, err := u.query(filter)
	if err != nil {
		return UserPage{}, err
	}

	users, err := u.store.ListUsers(ctx, q)
	if err != nil {
		return UserPage{}, fmt.Errorf("admin: list users: %w", err)
	}

	if len(users) > q.Limit {
		users = users[:q.Limit]
	}

	page := UserPage{Users: users}

	// A page from a non-zero offset has no cursor to continue: the cursor
	// continues a keyed list, not a position.
	if q.Offset == 0 && len(users) == q.Limit {
		next, err := encodeCursor(users[len(users)-1])
		if err != nil {
			return UserPage{}, err
		}

		page.Next = next
	}

	return page, nil
}

// Count returns how many live users match the filter's Search, Active, Role,
// Attribute, Organization and Group, validated as List validates them. PageSize, Offset and Cursor
// describe a page, not a match, so they are ignored and never refuse a count.
// A store answering below zero is an error matching no administration reason.
// The count and a page are separate reads: users created or deleted between
// them make the two disagree, so treat the count as an estimate while a list
// is being walked. A count scans every matching user, so its cost grows with
// the number of matches and it is bounded only by the deadline of ctx.
func (u *Users) Count(ctx context.Context, filter UserFilter) (int64, error) {
	if filter.Attribute != nil {
		m := *filter.Attribute
		filter.Attribute = &m
	}

	filter.PageSize, filter.Offset, filter.Cursor = 0, 0, ""

	q, err := u.query(filter)
	if err != nil {
		return 0, err
	}

	// A count has no page: the store receives the filters alone.
	q.Limit = 0

	n, err := u.store.CountUsers(ctx, q)
	if err != nil {
		return 0, fmt.Errorf("admin: count users: %w", err)
	}

	if n < 0 {
		return 0, errors.New("admin: count users: the user store returned a negative count")
	}

	return n, nil
}

// query validates a filter and turns it into the store's query.
func (u *Users) query(f UserFilter) (UserQuery, error) {
	limit, err := pageLimit(f.PageSize, u.cfg.pageDefault, u.cfg.pageMax)
	if err != nil {
		return UserQuery{}, err
	}

	switch {
	case f.Offset < 0:
		return UserQuery{}, invalid("offset must not be negative")
	case f.Offset > u.cfg.offsetMax:
		return UserQuery{}, invalid("offset must be at most %d", u.cfg.offsetMax)
	case f.Offset != 0 && f.Cursor != "":
		return UserQuery{}, invalid("offset and cursor are alternatives; give one")
	}

	if err := noNUL("search", f.Search, MaxSearchBytes); err != nil {
		return UserQuery{}, err
	}

	if err := text("role filter", f.Role, MaxSearchBytes); err != nil {
		return UserQuery{}, err
	}

	if m := f.Attribute; m != nil {
		if err := u.cfg.attributeName(m.Name); err != nil {
			return UserQuery{}, err
		}

		if err := noNUL("attribute value", m.Value, u.cfg.attrValueBytes); err != nil {
			return UserQuery{}, err
		}
	}

	// Organization and group identifiers are opaque: the service bounds them,
	// and the store decides which it can represent.
	if err := recordRef("organization filter", f.Organization); err != nil {
		return UserQuery{}, err
	}

	if err := recordRef("group filter", f.Group); err != nil {
		return UserQuery{}, err
	}

	q := UserQuery{
		Search: f.Search, Active: f.Active, Role: f.Role, Attribute: f.Attribute,
		Organization: f.Organization, Group: f.Group, Limit: limit, Offset: f.Offset,
	}

	if f.Cursor != "" {
		after, afterID, err := decodeCursor(f.Cursor)
		if err != nil {
			return UserQuery{}, invalid("cursor does not decode")
		}

		q.AfterUsername, q.AfterID = after, afterID
	}

	return q, nil
}

// Get returns the live user with the identifier, with its roles, email,
// attributes and version. An unknown or deleted user is ErrNotFound.
func (u *Users) Get(ctx context.Context, userID identity.UserID) (User, error) {
	if err := userIDValid(userID); err != nil {
		return User{}, err
	}

	got, err := u.store.GetUser(ctx, userID)
	if err != nil {
		return User{}, fmt.Errorf("admin: get user: %w", err)
	}

	return got, nil
}

// Create generates the identifier and creates an active user with no password
// and no roles. A username with leading or trailing white space is
// ErrInvalidInput, and so is one the username policy refuses
// (WithUsernamePolicy; by default a Unicode format character such as U+200B
// anywhere, or text not in NFC), before the store is called. A username any
// user has, deleted or not, ignoring letter case, or an email taken by a live
// user, is an error matching ErrAlreadyExists that names the field, decided
// by the store's write so concurrent creations produce one user. The username
// is stored as typed, and sign-in still matches it exactly. An empty email
// stores none.
func (u *Users) Create(ctx context.Context, nu NewUser) (User, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return User{}, err
	}

	nu.Attributes = maps.Clone(nu.Attributes)

	if err := u.validateNew(nu); err != nil {
		return User{}, err
	}

	if err := u.checkUsername(ctx, nu.Username); err != nil {
		return User{}, err
	}

	uid, err := u.cfg.ids.NewID()
	if err != nil {
		return User{}, fmt.Errorf("admin: generate user identifier: %w", err)
	}

	if uid.IsZero() {
		return User{}, errors.New("admin: the identifier generator returned the zero identifier")
	}

	nu.ID = identity.UserID(uid.String())

	var created User

	if err := u.cfg.commit(ctx, u.tx, func(ctx context.Context) (changeReport, bool, error) {
		got, err := u.store.CreateUser(ctx, nu)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: create user: %w", err)
		}

		created = got

		report := changeReport{actor: actor, name: event.UserCreated, user: nu.ID, target: string(nu.ID)}
		if u.cfg.auditing() {
			report.after = cloneUser(got)
		}

		return report, true, nil
	}); err != nil {
		return User{}, err
	}

	return created, nil
}

func (u *Users) validateNew(nu NewUser) error {
	if err := exactName("username", nu.Username, MaxTextBytes); err != nil {
		return err
	}

	if err := text("display name", nu.Name, MaxTextBytes); err != nil {
		return err
	}

	if err := emailValid(nu.Email, nu.EmailVerifiedAt); err != nil {
		return err
	}

	if err := u.cfg.validateAttributes(nu.Attributes); err != nil {
		return err
	}

	return organizationValid(nu.Organization)
}

// Update changes the fields the change names, conditional on version. A change
// that names the email but no verification time keeps the stored verification
// time when the email equals the stored one ignoring ASCII letter case only,
// so re-sending the current address does not unverify it, and clears it
// otherwise, so a new or cleared address, or one equal to the stored one only
// under Unicode case folding, is unverified until the caller says otherwise.
// The store makes that comparison under its row lock (see
// UserStore.UpdateUser). The event lists the fields the change names, except a
// username that renamed nothing, and email_verified_at also when a named email
// leaves the user with no verification time. A verification time named for a
// user with no email, and an empty change, or a version below one, are
// ErrInvalidInput; a version that differs from the stored one is
// ErrStaleUpdate and changes nothing.
//
// A change naming a username renames the user (see UserChange.Username); the
// store writes it under the rules of creation, so a username another user has,
// ignoring letter case, is ErrAlreadyExists (a change of case to the user's own
// username is allowed), and reports whether the stored username changed. When
// the change names a username, or names an email and WithEmailChangeNotice is
// set (the notice needs the stored address), Update first reads the user, one
// extra read: a version other than the caller's is ErrStaleUpdate before
// anything else, and a username that differs from the stored one byte for byte
// must pass the username policy (WithUsernamePolicy; by default no Unicode
// format character and NFC text), else ErrInvalidInput. A username equal to the
// stored one is not checked again. The event lists username, first, only when
// the store reports that change; re-sending the current username is still a
// write, and its event lists the other fields named, or none.
//
// With WithSessionRevocation, a rename the store reports as a change of the
// stored username then revokes the user's sessions; when that fails, Update
// returns the renamed user together with an error matching
// ErrSessionsNotRevoked. The revocation runs on a context detached from the
// caller's cancellation and deadline (its values are kept) and bounded to the
// library's revocation limit (ten seconds, which this text follows when it
// changes), so a caller that hangs up after the commit still ends the
// sessions, and a revoker that hangs ends in a deadline error instead of
// holding the caller. A revoker that ignores its context is not bounded by it:
// the limit only works through the context. When the limit ended the
// revocation, the error says so and still matches context.DeadlineExceeded.
//
// With WithEmailChangeNotice, a committed change of the email beyond letter
// case then tells the previous address, after the revocation above, so a slow
// notice never delays it, and whatever the revocation returned: the notice is
// still sent when it failed. Addresses are compared lower-cased, as the stores
// compare them. The notice runs on a detached context bounded to thirty
// seconds, and its failure never fails Update; a notifier that ignores its
// context is not cut by the bound, the same accepted limit as for a revoker,
// and holds Update until it returns.
func (u *Users) Update(ctx context.Context, userID identity.UserID, version int64, change UserChange) (User, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return User{}, err
	}

	if err := userWrite(userID, version); err != nil {
		return User{}, err
	}

	change.Attributes = maps.Clone(change.Attributes)

	if err := u.validateChange(change); err != nil {
		return User{}, err
	}

	var (
		updated  User
		renamed  bool
		previous string
	)

	if err := u.cfg.commit(ctx, u.tx, func(ctx context.Context) (changeReport, bool, error) {
		before, prior, err := u.updateBefore(ctx, userID, version, change)
		if err != nil {
			return changeReport{}, false, err
		}

		previous = prior

		got, ren, err := u.store.UpdateUser(ctx, userID, version, change, u.releaseFor(change))
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: update user: %w", err)
		}

		updated, renamed = got, ren

		report := changeReport{
			actor: actor, name: event.UserUpdated, user: userID, target: string(userID),
			changed: changedUserFields(change, ren, got),
		}
		if before != nil {
			report.before, report.after = *before, cloneUser(got)
		}

		return report, true, nil
	}); err != nil {
		return User{}, err
	}

	// The update has committed and been reported; a failed revocation cannot
	// undo it, so the caller gets the renamed user and an error to retry on.
	// A store that reports a rename for a change naming no username is wrong,
	// and ending sessions on its word alone would sign the user out of a
	// profile edit, so the change must name a username too.
	//
	// The revocation runs first: a security action never waits on the notice,
	// which may take up to its bound. Its error is held, not returned, so the
	// notice is still attempted whatever the revocation did.
	var revokeErr error
	if change.Username != nil && renamed {
		revokeErr = u.endSignIns(ctx, signOut{actor: actor, user: userID, sessions: true}) // a rename revokes no grant
	}

	// Tell the previous address. The notice cannot fail the call.
	if change.Email != nil {
		u.noticeEmailChange(ctx, userID, previous, updated)
	}

	return updated, revokeErr
}

// updateBefore reads the user before an update when the change names a
// username, an audit sink will receive the change, or the change names an email
// and a notifier is configured (WithEmailChangeNotice). It returns the before
// record for the audit sink (nil without one), and the stored email for the
// notifier (empty when no notifier is set, the change names no email, or the
// user has no email; it is returned whenever the record was read, whatever
// the reason). A read at a version other than the caller's is ErrStaleUpdate,
// before anything is written.
//
// A named username that differs from the stored one byte for byte is checked
// against the username policy; one equal to it is not checked again. The
// store's write re-checks the version, so a rename between this read and the
// write fails with ErrStaleUpdate rather than store a name never checked.
//
// Under the write guards (Guards) it asks the store's TargetChecker first and
// returns its refusal wrapped, so errors.Is and errors.As still match, and an
// actor the rules refuse learns only that, never whether the user exists or
// what its version is.
func (u *Users) updateBefore(
	ctx context.Context, userID identity.UserID, version int64, change UserChange,
) (before *User, previous string, err error) {
	if change.Username == nil {
		if change.Email == nil || u.cfg.emailNotice == nil {
			b, err := u.auditBefore(ctx, userID, version)
			if err != nil {
				return nil, "", fmt.Errorf("admin: update user: %w", err)
			}

			return b, "", nil
		}

		// The notifier needs the stored email: read the record, as an audit
		// sink's before record is read.
		current, err := u.readAt(ctx, userID, version)
		if err != nil {
			return nil, "", fmt.Errorf("admin: update user: %w", err)
		}

		return u.beforeFor(current), current.Email, nil
	}

	current, err := u.readAt(ctx, userID, version)
	if err != nil {
		return nil, "", fmt.Errorf("admin: update user: %w", err)
	}

	if *change.Username != current.Username {
		if err := u.checkUsername(ctx, *change.Username); err != nil {
			return nil, "", err
		}
	}

	return u.beforeFor(current), current.Email, nil
}

// readAt reads the user and refuses a version other than version with
// ErrStaleUpdate. Under the write guards the store judges first: the read would
// otherwise answer not-found or stale-update before the rules do.
func (u *Users) readAt(ctx context.Context, userID identity.UserID, version int64) (User, error) {
	if err := checkTargetFirst(ctx, u.store, userID); err != nil {
		return User{}, err
	}

	current, err := u.store.GetUser(ctx, userID)
	if err != nil {
		return User{}, err
	}

	if current.Version != version {
		return User{}, ErrStaleUpdate
	}

	return current, nil
}

// beforeFor returns the before record for the audit sink, a copy, or nil when
// no audit sink is configured.
func (u *Users) beforeFor(current User) *User {
	if !u.cfg.auditing() {
		return nil
	}

	before := cloneUser(current)

	return &before
}

// emailNoticeTimeout bounds the email-change notice, which is sent detached
// from the caller's cancellation, as the changed-password notice is.
const emailNoticeTimeout = 30 * time.Second

// Logged when the email-change notice fails after the change committed. The
// record names the failure's type and the user, never an address or the
// error's text.
const msgEmailNoticeFailed = "admin: the email-change notice could not be sent; the change is committed"

// noticeEmailChange tells the previous address of a committed email change
// when a notifier is configured and the address changed beyond ASCII letter
// case. The addresses are compared with ascii.EqualFold, which folds only the
// letters A-Z, the rule the shipped stores apply in SQL to the email-change
// stamp and to the verification kept across an edit, so the stamp and the
// notice agree on what changed. Unicode case folding (strings.ToLower,
// strings.EqualFold) is never used: it calls "alice@\u0130corp.example" (a
// dotted capital I), "alice@\u212Acorp.example" (the Kelvin sign) and
// "u\u017fer@example.com" (a long s) the same as their ASCII look-alikes,
// while IDNA and mail routing treat them as other addresses.
// It runs the notifier on a context detached from ctx's cancellation and
// bounded to emailNoticeTimeout; a failure, timeout or panic is logged and
// changes nothing. updated is the record the store returned: the committed
// email is read from it, and its update time, or else the Users clock, is the
// time of the change.
func (u *Users) noticeEmailChange(ctx context.Context, userID identity.UserID, previous string, updated User) {
	if u.cfg.emailNotice == nil || previous == "" || ascii.EqualFold(previous, updated.Email) {
		return
	}

	at := updated.UpdatedAt
	if at.IsZero() {
		at = u.cfg.clock.Now()
	}

	nctx, cancel := detach.Bounded(ctx, emailNoticeTimeout)
	defer cancel()

	err := u.callEmailNotice(nctx, userID, previous, at)
	if err == nil {
		return
	}

	reason := "email-change-notifier"

	switch {
	case errors.Is(err, errEmailNoticePanicked):
		reason = "email-change-notifier-panicked"
	case detach.BoundReached(nctx):
		// The bound is what ended the call, so a hang reads differently from
		// the notifier's own error.
		reason = "email-change-notifier-timeout"
	}

	attrs := append(diag.Failure(reason, err), slog.String("user", string(userID)))
	u.cfg.logger.LogAttrs(ctx, slog.LevelError, msgEmailNoticeFailed, attrs...)
}

// errEmailNoticePanicked stands for a notifier that panicked; the panic's value
// is never kept, since it may quote an address.
var errEmailNoticePanicked = errors.New("admin: the email-change notifier panicked")

// callEmailNotice calls the notifier and turns a panic into
// errEmailNoticePanicked, so the failure is logged once, as a panic; the
// panic's value, type and frames are dropped, since the value may quote an
// address.
func (u *Users) callEmailNotice(
	ctx context.Context, userID identity.UserID, previous string, at time.Time,
) (err error) {
	defer func() {
		if value := recover(); value != nil {
			err = errEmailNoticePanicked
		}
	}()

	return u.cfg.emailNotice(ctx, userID, previous, at)
}

// revokers are the revokers a service ends a user's sign-ins with; either may
// be nil, which ends nothing of its kind.
type revokers struct {
	sessions SessionRevoker
	grants   GrantRevoker
}

// signOut is what endSignIns ends after a committed change.
type signOut struct {
	// actor is the change's actor, named on a failure's event.
	actor string
	user  identity.UserID
	// sessions ends the user's sessions, when a session revoker is configured.
	sessions bool
	// grants revokes the user's provider grants with cause (causeDeactivation,
	// ...), when a grant revoker is configured.
	grants bool
	cause  string
}

// Logged when a revocation fails after the change committed. The record names
// the failed revoker and the error's type, never its text, the user or the
// actor: the change's own event names those.
const (
	msgSessionsFailed = "admin: the user's sessions could not be ended; the change is committed"
	msgGrantsFailed   = "admin: the user's application grants could not be revoked; the change is committed"
)

// endSignIns ends the user's sign-ins after a committed change: it revokes
// every session of the user when o.sessions is set and a session revoker is
// configured, then, when o.grants is set and a grant revoker is configured,
// every provider grant of the user, recording o.cause. A failed session
// revocation does not stop the grant revocation.
//
// Each revocation runs on a context of its own that the caller's cancellation
// does not reach, bounded to detach.RevocationTimeout, so a caller that hangs
// up after the commit cannot leave the sign-ins alive, a hung revoker cannot
// hold the caller, and a session revoker that uses up its bound does not leave
// the grant revoker none. Each revoker's error is sanitised before it joins
// the result, so the caller can inspect the result whatever the revoker's
// chain does. A failure is logged at error level, and a failed grant
// revocation is also reported as event.GrantRevokeFailed.
//
// It returns nil when nothing is configured or every revocation succeeded, and
// otherwise an error matching ErrSessionsNotRevoked and each failure's cause;
// when a bound ended a revocation, the text says so.
func (u *Users) endSignIns(ctx context.Context, o signOut) error {
	return u.cfg.endSignIns(ctx, revokers{sessions: u.cfg.revoker, grants: u.cfg.grants}, o)
}

// endSignIns is Users.endSignIns over the revokers r, so the Importer ends
// sign-ins the same way.
func (c *common) endSignIns(ctx context.Context, r revokers, o signOut) error {
	var (
		errs    []error
		limited bool
	)

	if o.sessions && r.sessions != nil {
		bound, err := c.revocationStep(ctx, func(bc context.Context) error {
			return r.sessions.DeleteByUser(bc, o.user)
		})
		if err != nil {
			c.logger.LogAttrs(ctx, slog.LevelError, msgSessionsFailed, diag.Failure("session-revoker", err)...)
			errs, limited = append(errs, err), limited || bound
		}
	}

	if o.grants && r.grants != nil {
		bound, err := c.revocationStep(ctx, func(bc context.Context) error {
			return r.grants.RevokeUserGrants(bc, o.user, o.cause)
		})
		if err != nil {
			c.logger.LogAttrs(ctx, slog.LevelError, msgGrantsFailed, diag.Failure("grant-revoker", err)...)
			c.events.Report(ctx, event.Event{
				Name: event.GrantRevokeFailed, At: c.clock.Now(), Outcome: event.OutcomeFailure,
				User: o.user, Actor: o.actor,
			}, c.logger)

			errs, limited = append(errs, err), limited || bound
		}
	}

	if len(errs) == 0 {
		return nil
	}

	err := errors.Join(errs...)

	// The bound's own failure says so, in fixed text; it still matches
	// context.DeadlineExceeded through err.
	if limited {
		return fmt.Errorf("%w before its time limit passed: %w", ErrSessionsNotRevoked, err)
	}

	return fmt.Errorf("%w: %w", ErrSessionsNotRevoked, err)
}

// revocationStep runs step on a context detached from ctx's cancellation and
// bounded to detach.RevocationTimeout, and returns whether the bound is what
// ended it and its sanitised error. ctx only tags the abort record of an
// error that cannot be inspected.
func (c *common) revocationStep(ctx context.Context, step func(context.Context) error) (bool, error) {
	bc, cancel := detach.Bounded(ctx, detach.RevocationTimeout)
	defer cancel()

	err := porterr.SanitizeTo(ctx, c.logger, step(bc), porterr.ErrUnwalkable)
	if err == nil {
		return false, nil
	}

	return detach.BoundReached(bc), err
}

func (u *Users) validateChange(c UserChange) error {
	if c.Username == nil && c.Name == nil && c.Email == nil && c.EmailVerifiedAt == nil && c.Attributes == nil && c.Organization == nil {
		return invalid("the change names no field")
	}

	if c.Username != nil {
		if err := exactName("username", *c.Username, MaxTextBytes); err != nil {
			return err
		}
	}

	if c.Name != nil {
		if err := text("display name", *c.Name, MaxTextBytes); err != nil {
			return err
		}
	}

	if c.Email != nil {
		var verifiedAt time.Time
		if c.EmailVerifiedAt != nil {
			verifiedAt = *c.EmailVerifiedAt
		}

		if err := emailValid(*c.Email, verifiedAt); err != nil {
			return err
		}
	}

	if err := u.cfg.validateAttributes(c.Attributes); err != nil {
		return err
	}

	if c.Organization != nil {
		return organizationValid(*c.Organization)
	}

	return nil
}

// Deactivate clears the active flag, conditional on version.
//
// After the commit and its event, Deactivate ends the user's sign-ins through
// the revokers WithSessionRevocation and WithGrantRevocation configure (cause
// "admin_deactivation"), on a detached, bounded context. When that fails it
// returns the inactive user with an error matching ErrSessionsNotRevoked; the
// deactivation stands.
//
// A user already inactive is not written and no event is reported, but the
// configured revocations run again and their outcome is returned with the
// user as stored, at its current version. Repeating a deactivation whose
// revocation failed therefore retries the revocation. With no revoker
// configured it simply succeeds.
func (u *Users) Deactivate(ctx context.Context, userID identity.UserID, version int64) (User, error) {
	return u.setActive(ctx, userID, version, false)
}

// Reactivate sets the active flag, conditional on version. A user already
// active succeeds without a write.
func (u *Users) Reactivate(ctx context.Context, userID identity.UserID, version int64) (User, error) {
	return u.setActive(ctx, userID, version, true)
}

func (u *Users) setActive(ctx context.Context, userID identity.UserID, version int64, active bool) (User, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return User{}, err
	}

	if err := userWrite(userID, version); err != nil {
		return User{}, err
	}

	var got User

	if err := u.cfg.commit(ctx, u.tx, func(ctx context.Context) (changeReport, bool, error) {
		before, err := u.auditBefore(ctx, userID, version)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: set active: %w", err)
		}

		stored, changed, err := u.store.SetActive(ctx, userID, version, active)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: set active: %w", err)
		}

		got = stored

		// A flag already at the requested value is a success with nothing to
		// report: nothing was written. The store returned the current record,
		// at its current version.
		if !changed {
			return changeReport{}, false, nil
		}

		name := event.UserArchived
		if active {
			name = event.UserReactivated
		}

		report := changeReport{
			actor: actor, name: name, user: userID, target: string(userID), changed: []string{userFieldActive},
		}
		if before != nil {
			report.before, report.after = *before, cloneUser(stored)
		}

		return report, true, nil
	}); err != nil {
		return User{}, err
	}

	// The deactivation has committed and been reported; a failed revocation
	// cannot undo it, so the caller gets the inactive user and an error to
	// retry on. A deactivation of a user already inactive wrote nothing but
	// ends the sign-ins again, so repeating one whose revocation failed
	// retries it. A reactivation ends nothing.
	if !active {
		return got, u.endSignIns(ctx, signOut{actor: actor, user: userID, sessions: true, grants: true, cause: causeDeactivation})
	}

	return got, nil
}

// Delete soft-deletes the user, conditional on version: the record and its
// username stay, the email is released, and the attributes and password
// history are removed. Deleting a deleted user is ErrNotFound.
//
// After the commit and its event, Delete ends the user's sign-ins through the
// revokers WithSessionRevocation and WithGrantRevocation configure (cause
// "admin_deletion"), on a detached, bounded context. An error matching
// ErrSessionsNotRevoked therefore means the user is deleted and the
// revocation is pending: call the revokers directly, since a second Delete is
// ErrNotFound.
func (u *Users) Delete(ctx context.Context, userID identity.UserID, version int64) error {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return err
	}

	if err := userWrite(userID, version); err != nil {
		return err
	}

	if err := u.cfg.commit(ctx, u.tx, func(ctx context.Context) (changeReport, bool, error) {
		before, err := u.auditBefore(ctx, userID, version)
		if err != nil {
			return changeReport{}, false, fmt.Errorf("admin: delete user: %w", err)
		}

		if err := u.store.DeleteUser(ctx, userID, version); err != nil {
			return changeReport{}, false, fmt.Errorf("admin: delete user: %w", err)
		}

		report := changeReport{actor: actor, name: event.UserDeleted, user: userID, target: string(userID)}
		if before != nil {
			report.before = *before
		}

		return report, true, nil
	}); err != nil {
		return err
	}

	// The deletion has committed and been reported; a failed revocation
	// cannot undo it, so only ErrSessionsNotRevoked comes back.
	return u.endSignIns(ctx, signOut{actor: actor, user: userID, sessions: true, grants: true, cause: causeDeletion})
}

// SetPassword sets the user's password, conditional on version, through the
// configured policy's Change: the plain password is checked against the
// policy's rules (length, common passwords, context words, breach and reuse),
// encoded with the policy's encoder, the replaced hash is retired through the
// reuse rule's history when the policy has one, and the store then writes the
// new hash with the service clock's time. A refusal changes nothing and returns
// the policy's error unchanged (errors.Is password.ErrPasswordRejected,
// password.ErrReused, password.ErrHistoryUnavailable, ...). A user whose stored
// version is not version is ErrStaleUpdate before the policy runs or a hash is
// made.
//
// Retiring and writing are two calls. When the store's write fails after the
// retire, the history holds a copy of the still-current hash; a retry does not
// count it twice (password.History.RetirePassword).
//
// After the commit and its event, SetPassword ends the user's sign-ins through
// the revokers WithSessionRevocation and WithGrantRevocation configure (cause
// "admin_password_set"). When the principal in ctx is the user, it skips the
// session revoker, which would end her own sign-in; ending her other sessions
// is the self-service flow's job. It still revokes her provider grants, so an
// offline refresh token taken before the change stops working; her own
// applications may ask her to consent again. A system actor is never the user,
// so it signs the user out of both. When a revocation fails it returns the
// updated user with an error matching ErrSessionsNotRevoked; the password
// stands.
//
// SetPassword does not modify or retain plain: the caller owns it and wipes
// it. The policy and the encoder take a string, so a copy of the password
// exists until the garbage collector frees it; that copy cannot be wiped.
func (u *Users) SetPassword(ctx context.Context, userID identity.UserID, version int64, plain []byte) (User, error) {
	actor, err := ActorFrom(ctx)
	if err != nil {
		return User{}, err
	}

	if err := userWrite(userID, version); err != nil {
		return User{}, err
	}

	if len(plain) > MaxPasswordBytes {
		return User{}, password.RejectedError{Rule: password.RuleTooLong}
	}

	var updated User

	if err := u.cfg.commit(ctx, u.tx, func(ctx context.Context) (changeReport, bool, error) {
		got, before, err := u.setPassword(ctx, userID, version, plain)
		if err != nil {
			return changeReport{}, false, err
		}

		updated = got

		report := changeReport{
			actor: actor, name: event.AuthnPasswordChange, user: userID, target: string(userID),
			changed: []string{userFieldPassword},
		}
		if u.cfg.auditing() {
			report.before, report.after = cloneUser(before), cloneUser(got)
		}

		return report, true, nil
	}); err != nil {
		return User{}, err
	}

	// The password set has committed and been reported. Ending the user's
	// sessions would end a self-service caller's own; only that caller knows
	// which session is current, so it ends the others itself. Grants carry no
	// such ambiguity, and an offline grant outlives every session, so they are
	// revoked whoever set the password.
	return updated, u.endSignIns(ctx, signOut{
		actor: actor, user: userID, sessions: !selfService(ctx, userID), grants: true, cause: causePasswordSet,
	})
}

// setPassword judges the target, reads the user and the current hash, and
// changes the password through the policy, every store call with ctx. It
// returns the updated user and the user as read before the change.
func (u *Users) setPassword(ctx context.Context, userID identity.UserID, version int64, plain []byte) (User, User, error) {
	// Under the write guards, judge the target before anything is read, hashed
	// or retired: a refused call writes no history row and spends no hashing.
	// The store judges again inside the write.
	// CheckTarget is a no-op with the guards off.
	if err := u.CheckTarget(ctx, userID); err != nil {
		return User{}, User{}, fmt.Errorf("admin: set password: %w", err)
	}

	current, err := u.store.GetUser(ctx, userID)
	if err != nil {
		return User{}, User{}, fmt.Errorf("admin: set password: %w", err)
	}

	// A user already changed since the caller read it would be refused by the
	// store's conditional write anyway; refuse it before the policy and the
	// encoder spend their work.
	if current.Version != version {
		return User{}, User{}, fmt.Errorf("admin: set password: %w", ErrStaleUpdate)
	}

	// The current hash feeds the reuse rule only, as Details.Password, where the
	// policy compares the candidate against it and the retired hashes. It never
	// reaches a User, an error or a log. The store retires it when it writes
	// the new hash.
	currentHash, err := u.store.CurrentPasswordHash(ctx, userID)
	if err != nil {
		return User{}, User{}, fmt.Errorf("admin: set password: %w", err)
	}

	details := &identity.Details{
		ID: current.ID, Name: current.Name, Username: current.Username,
		Email: current.Email, Active: current.Active, Password: currentHash,
	}

	// The policy checks, encodes, retires the replaced hash through its reuse
	// rule's history, and only then calls write, which stores the new hash and
	// the service clock's time. The policy returns write's error unchanged, so
	// the store's failure is told apart by identity.
	var (
		updated  User
		writeErr error
	)

	write := func(ctx context.Context, _ *identity.Details, hash []byte, _ time.Time) error {
		updated, writeErr = u.store.SetPassword(ctx, userID, version, hash, u.cfg.clock.Now())

		return writeErr
	}

	if err := u.cfg.policy.Change(ctx, details, string(plain), write); err != nil {
		switch {
		case writeErr != nil && errors.Is(err, writeErr):
			return User{}, User{}, fmt.Errorf("admin: set password: %w", err)
		case errors.Is(err, password.ErrTooLong):
			// The policy already answers an encoder's ErrTooLong as a
			// rejection; this keeps the outcome if a policy ever does not.
			return User{}, User{}, password.RejectedError{Rule: password.RuleTooLong}
		default:
			return User{}, User{}, err
		}
	}

	return updated, current, nil
}

// selfService reports whether the caller's principal is the user, compared
// exactly: identifiers are opaque. A system actor is never the user, whatever
// the user's identifier, because it carries no principal.
func selfService(ctx context.Context, userID identity.UserID) bool {
	p, ok := identity.PrincipalFromContext(ctx)

	return ok && p.ID != "" && p.ID == userID
}

func (l *attributeLimits) validateAttributes(attrs map[string]string) error {
	if len(attrs) > l.attrN {
		return invalid("more than %d attributes", l.attrN)
	}

	for name, value := range attrs {
		if err := l.attributeName(name); err != nil {
			return err
		}

		if err := noNUL("attribute value", value, l.attrValueBytes); err != nil {
			return err
		}
	}

	return nil
}

func (l *attributeLimits) attributeName(name string) error {
	if name == "" {
		return invalid("attribute name is empty")
	}

	return text("attribute name", name, l.attrNameBytes)
}

// The field names a user event's Changed lists.
const (
	userFieldUsername        = "username"
	userFieldName            = "name"
	userFieldEmail           = "email"
	userFieldEmailVerifiedAt = "email_verified_at"
	userFieldAttributes      = "attributes"
	userFieldOrganization    = "organization"
	userFieldActive          = "active"
	userFieldPassword        = "password"
)

// changedUserFields names the fields a change sets, never their values. The
// username is listed only when the store reports a rename and the change names
// one: a re-sent current username changes nothing.
func changedUserFields(c UserChange, renamed bool, updated User) []string {
	var changed []string

	if renamed && c.Username != nil {
		changed = append(changed, userFieldUsername)
	}

	if c.Name != nil {
		changed = append(changed, userFieldName)
	}

	if c.Email != nil {
		changed = append(changed, userFieldEmail)
	}

	// A named email with no verification time leaves the verification to the
	// store, which clears it only for a different address. Without the stored
	// value the service cannot tell a cleared verification from one that was
	// already absent, so it reports the field whenever none is left.
	if c.EmailVerifiedAt != nil || (c.Email != nil && updated.EmailVerifiedAt.IsZero()) {
		changed = append(changed, userFieldEmailVerifiedAt)
	}

	if c.Attributes != nil {
		changed = append(changed, userFieldAttributes)
	}

	if c.Organization != nil {
		changed = append(changed, userFieldOrganization)
	}

	return changed
}

// auditBefore reads the user before a write when an audit sink will receive
// the change, and nothing otherwise. The read is not locked with the write, so
// the version read is compared with the one the caller named: a user already
// at another version is ErrStaleUpdate before anything is written, and a
// before record is only ever delivered for the version the write replaces.
// Under the write guards the store's TargetChecker is asked before the read,
// as updateBefore does.
func (u *Users) auditBefore(ctx context.Context, userID identity.UserID, version int64) (*User, error) {
	if !u.cfg.auditing() {
		return nil, nil //nolint:nilnil // no audit sink: no before record and no error
	}

	// Under the write guards the store judges first: the read below would
	// otherwise answer not-found or stale-update before the rules do.
	if err := checkTargetFirst(ctx, u.store, userID); err != nil {
		return nil, err
	}

	got, err := u.store.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	if got.Version != version {
		return nil, ErrStaleUpdate
	}

	before := cloneUser(got)

	return &before, nil
}

// cloneUser copies a user's map, slice and pointers so an audit sink may keep
// or change it without touching what the caller received.
func cloneUser(u User) User {
	u.Attributes = maps.Clone(u.Attributes)

	if u.Roles != nil {
		roles := make([]*identity.AssignedRole, 0, len(u.Roles))
		for _, r := range u.Roles {
			if r != nil {
				c := *r
				r = &c
			}

			roles = append(roles, r)
		}

		u.Roles = roles
	}

	if u.Organization != nil {
		o := *u.Organization
		if o.Group != nil {
			g := *o.Group
			o.Group = &g
		}

		u.Organization = &o
	}

	return u
}

func organizationValid(o *identity.Organization) error {
	if o == nil {
		return nil
	}

	return nonBlank("organization identifier", o.ID, MaxTextBytes)
}

func userIDValid(userID identity.UserID) error {
	return nonBlank("user identifier", string(userID), MaxTextBytes)
}

// userWrite checks the identifier and version every write names. Versions
// start at one, so a zero is a caller that never read the user.
func userWrite(userID identity.UserID, version int64) error {
	if err := userIDValid(userID); err != nil {
		return err
	}

	if version < 1 {
		return invalid("version must be at least 1")
	}

	return nil
}

// AuditRequired reports whether WithAuditRequired was given: every write then
// delivers its audit record inside its own transaction and fails when the
// delivery fails. Default: false, audit is fail-open.
func (u *Users) AuditRequired() bool { return u.cfg.auditRequired }

// CanOpenAuditedTx reports whether the store behind Users opens a transaction
// of its own for a write under WithAuditRequired when the caller has none
// (AuditTxOpener). A store that finds its transactions only through a
// consumer's transaction manager cannot, and every such write would fail.
// Default: true, for a store that does not implement AuditTxOpener.
func (u *Users) CanOpenAuditedTx() bool { return opensAuditedTx(u.store) }
