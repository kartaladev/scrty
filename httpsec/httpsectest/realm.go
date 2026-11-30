package httpsectest

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/session"
)

// Realm is a set of declared users and roles, built by NewRealm.
//
// It is the identity source a test signs in from, and the
// identity.RoleLoader the consumer's real authorizer loads privileges through.
// Everything a realm declares is read-only after NewRealm returns, so one
// realm may be shared by parallel subtests.
type Realm struct {
	users      map[string]*declaredUser
	userOrder  []string
	roles      map[string]*declaredRole // shared roles and every user's implicit role
	defaultKey string                   // empty when the realm has no default user
	clock      clock.Clock              // the realm's time source; clock.System() unless a realm entry sets it
	header     string                   // the canonical selection header name; DefaultHeader unless WithHeader sets it
	sessions   *session.Sessions        // the manager realm sessions are created through; nil unless WithSessions sets it

	// The selection tokens, issued once by NewRealm and read-only afterwards.
	// They are never logged and never part of an error.
	selections []selection       // every issued token, the anonymous one included, scanned in constant time
	userTokens map[string]string // user key to its token, for As and SelectionHeader
	anonToken  string            // the anonymous token, for Anonymous and AnonymousHeader

	// closed is set when the test that built the realm ends. It is the only
	// field written after NewRealm returns, and it is atomic so a request in
	// flight may read it while the test's cleanup writes it.
	closed atomic.Bool
}

// declaredRole is a role and what it grants. Immutable once the realm is built.
type declaredRole struct {
	name   string
	grants []grant
}

// Entry is one declaration passed to NewRealm: a User, a Role, or a realm-level
// setting such as DefaultUser. It holds no state of its own, so the same value
// may be passed to several realms. Only this package's constructors implement
// it.
type Entry interface {
	applyRealm(*realmConfig) error
}

// entryFunc adapts a function to Entry.
type entryFunc func(*realmConfig) error

func (f entryFunc) applyRealm(c *realmConfig) error { return f(c) }

// realmConfig collects the entries before they are validated and resolved.
type realmConfig struct {
	users       []*userConfig
	roles       []*roleConfig
	defaultKey  string
	defaultSet  bool
	clock       clock.Clock
	clockSet    bool
	header      string
	headerSet   bool
	sessions    *session.Sessions
	sessionsSet bool
}

// NewRealm builds a realm from the declared entries.
//
// It is test-only. It panics, naming that reason, when t is nil or when the
// binary was not built by go test, so a realm that reached a production binary
// signs nobody in. A testing.TB is not the guard: a struct embedding one
// satisfies the interface. testing.Testing is.
//
// A declaration mistake fails the calling test through t.Fatalf, naming every
// cause, and NewRealm then returns nil even if the Fatalf did not stop the
// goroutine, as a fake testing.TB's does not. A nil realm signs nobody in and
// grants nothing. The mistakes are a duplicate user key or role name, a role
// name starting with "httpsectest:", a Roles entry naming an undeclared role,
// an ActiveRole the user does not hold, a DefaultUser that is not declared, an
// empty key, name or grant, a nil entry or option, a single-valued option
// given twice, a nil WithSessions, a session option (SignedInAgo,
// PendingSecondFactor, PendingPasswordChange) on a realm with no session
// manager, both pending states on one user, and a negative SignedInAgo.
//
// A realm of roles only, with no user, is valid: it has no default user, so it
// serves as a role source.
//
// The realm closes when the test that built it ends, through t.Cleanup. From
// then on every request that reaches it is refused with ErrRealmClosed, so a
// chain that outlives its test, or leaks into another, signs nobody in.
func NewRealm(tb testing.TB, entries ...Entry) *Realm {
	if tb == nil || !inTestBinary() {
		panic("httpsectest: NewRealm is test-only: it needs the calling test's testing.TB and a binary built by go test")
	}

	tb.Helper()

	cfg := &realmConfig{clock: clock.System(), header: DefaultHeader}

	var errs []error

	for i, e := range entries {
		if e == nil {
			errs = append(errs, fmt.Errorf("entry %d is nil", i))

			continue
		}

		if err := e.applyRealm(cfg); err != nil {
			errs = append(errs, err)
		}
	}

	realm, buildErrs := cfg.build()
	errs = append(errs, buildErrs...)

	if len(errs) > 0 {
		tb.Fatalf("httpsectest: the realm is not valid:\n%v", errors.Join(errs...))

		return nil
	}

	// The realm closes when its test ends: a chain that outlives the test, or
	// leaks into another, refuses every request rather than sign anyone in.
	tb.Cleanup(func() { realm.closed.Store(true) })

	return realm
}

// DefaultUser names the user a request runs as when it carries no selection.
//
// A realm with exactly one user needs no DefaultUser: that user is the
// default. A realm with several has no default unless this names one, and its
// unmarked requests then run anonymous. The key must name a declared user, and
// DefaultUser may be given once.
func DefaultUser(key string) Entry {
	return entryFunc(func(cfg *realmConfig) error {
		if cfg.defaultSet {
			return errors.New("default user given twice")
		}

		cfg.defaultSet = true
		cfg.defaultKey = key

		return nil
	})
}

// build validates the collected declarations and resolves them. The returned
// realm is meaningless when errors come back.
func (cfg *realmConfig) build() (*Realm, []error) {
	r := &Realm{
		users:    make(map[string]*declaredUser, len(cfg.users)),
		roles:    make(map[string]*declaredRole, len(cfg.roles)+len(cfg.users)),
		clock:    cfg.clock,
		header:   cfg.header,
		sessions: cfg.sessions,
	}

	var errs []error

	shared := make(map[string]bool, len(cfg.roles))

	for _, rc := range cfg.roles {
		switch {
		case strings.TrimSpace(rc.name) == "":
			errs = append(errs, errors.New("role name is empty"))
		case strings.HasPrefix(rc.name, reservedPrefix):
			errs = append(errs, fmt.Errorf("role %q: the %q prefix is reserved for the roles the realm names itself", rc.name, reservedPrefix))
		case shared[rc.name]:
			errs = append(errs, fmt.Errorf("duplicate role %q", rc.name))
		default:
			shared[rc.name] = true
			r.roles[rc.name] = &declaredRole{name: rc.name, grants: cloneGrants(rc.grants)}
		}
	}

	for _, uc := range cfg.users {
		if strings.TrimSpace(uc.key) == "" {
			errs = append(errs, errors.New("user key is empty"))

			continue
		}

		if _, dup := r.users[uc.key]; dup {
			errs = append(errs, fmt.Errorf("duplicate user %q", uc.key))

			continue
		}

		d, userErrs := r.declare(uc, shared)
		errs = append(errs, userErrs...)
		r.users[uc.key] = d
		r.userOrder = append(r.userOrder, uc.key)
	}

	switch {
	case cfg.defaultSet:
		if r.users[cfg.defaultKey] == nil {
			errs = append(errs, fmt.Errorf("default user %q is not declared", cfg.defaultKey))
		} else {
			r.defaultKey = cfg.defaultKey
		}
	case len(r.userOrder) == 1:
		r.defaultKey = r.userOrder[0]
	}

	if err := r.issueSelections(); err != nil {
		errs = append(errs, err)
	}

	return r, errs
}

// declare resolves one user: its role list, its active role and its defaults.
// It registers the user's implicit role on the realm when the user has one.
func (r *Realm) declare(uc *userConfig, shared map[string]bool) (*declaredUser, []error) {
	var errs []error

	d := &declaredUser{
		key:          uc.key,
		id:           identity.UserID(uc.key),
		name:         uc.key,
		username:     uc.key,
		organization: cloneOrganization(uc.org),
		kind:         identity.KindUser,
		scopes:       cloneStrings(uc.scopes),
		superRole:    uc.super,
		session:      uc.session,
	}

	for _, err := range uc.session.check(r.sessions != nil) {
		errs = append(errs, fmt.Errorf("user %q: %w", uc.key, err))
	}

	if uc.id != "" {
		d.id = uc.id
	}

	if uc.displayName != "" {
		d.name = uc.displayName
	}

	if uc.username != "" {
		d.username = uc.username
	}

	if uc.service {
		d.kind = identity.KindService
	}

	// The implicit role comes first: inline grants are the more specific
	// declaration, and a user that names no role still holds a role that
	// grants nothing.
	if len(uc.grants) > 0 || len(uc.roles) == 0 {
		name := implicitRolePrefix + uc.key
		r.roles[name] = &declaredRole{name: name, grants: cloneGrants(uc.grants)}
		d.roles = append(d.roles, name)
	}

	listed := make(map[string]bool, len(uc.roles))

	for _, name := range uc.roles {
		switch {
		case !shared[name]:
			errs = append(errs, fmt.Errorf("user %q: undeclared role %q", uc.key, name))
		case listed[name]:
			errs = append(errs, fmt.Errorf("user %q: role %q is listed twice", uc.key, name))
		default:
			listed[name] = true
			d.roles = append(d.roles, name)
		}
	}

	switch {
	case uc.activeRole == "" && len(d.roles) > 0:
		d.active = d.roles[0]
	case uc.activeRole != "":
		held := false

		for _, name := range d.roles {
			held = held || name == uc.activeRole
		}

		if !held {
			errs = append(errs, fmt.Errorf("user %q: active role %q is not among its roles", uc.key, uc.activeRole))
		}

		d.active = uc.activeRole
	}

	return d, errs
}

// defaultUser returns the user a request with no selection runs as, or nil when
// the realm has none (several users and no DefaultUser, or no user at all).
func (r *Realm) defaultUser() *declaredUser {
	if r == nil || r.defaultKey == "" {
		return nil
	}

	return r.users[r.defaultKey]
}

// lookup returns the declared user for key. An undeclared key fails the
// calling test, naming the key and the declared ones, and returns nil. It
// returns right after the report, so a testing.TB whose Fatalf does not stop
// the goroutine still gets no user.
func (r *Realm) lookup(t testing.TB, key string) *declaredUser {
	t.Helper()

	if r == nil {
		t.Fatalf("httpsectest: the realm is nil, so user %q is not declared: building it failed", key)

		return nil
	}

	d := r.users[key]
	if d == nil {
		t.Fatalf("httpsectest: user %q is not declared in this realm (declared: %q)", key, r.userOrder)

		return nil
	}

	return d
}

func cloneGrants(in []grant) []grant {
	out := make([]grant, len(in))
	for i, g := range in {
		out[i] = grant{group: g.group, resource: g.resource, privileges: cloneStrings(g.privileges)}
	}

	return out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}

	return append([]string(nil), in...)
}
