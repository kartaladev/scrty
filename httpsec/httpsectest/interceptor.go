package httpsectest

//go:generate mockgen -destination=identity_mock_test.go -package=httpsectest -typed github.com/kartaladev/scrty/identity RoleLoader,UserLoader

import (
	"fmt"
	"strings"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/session"
)

// Option returns the chain option that signs the realm's users in. Append it
// to the application's own chain options:
//
//	chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
//
// It registers one interceptor at httpsec.After(httpsec.OrderBearerToken),
// just inside the bearer slot and before the first session gate. The slot is
// fixed and has no override: an earlier one would run before the real first
// factors, and a later one would be past the gates. For each request that
// reaches it, the interceptor, in this order:
//
//   - refuses with ErrRealmClosed (500) once the realm's test has ended;
//   - for a request carrying no selection header (DefaultHeader, or the name
//     WithHeader gives), leaves a caller already present as it is, whether a
//     real first factor on the chain published it or the consumer's own code
//     put it on the request's context before the chain, so a real credential
//     wins over the default user; otherwise signs the default user in, or
//     leaves the request anonymous when the realm has no default user;
//   - for a selected request (Realm.As, Realm.Anonymous, Realm.SelectionHeader,
//     Realm.AnonymousHeader), refuses a header sent more than once or carrying
//     a value this realm did not issue with ErrUnknownSelection, a request that
//     already carries a caller with ErrIdentityConflict, and a request that
//     cannot remove headers with ErrSelectionNotRemovable, all 500; otherwise
//     removes the header, so the route never reads it, and signs the selected
//     user in, or leaves the request anonymous.
//
// A user is signed in through httpsec.Exchange.PublishSession, as the built-in
// first factors publish theirs, so the guards, logout and the audit events see
// the caller. By default it carries no session. A user declared with
// SignedInAgo, PendingSecondFactor or PendingPasswordChange carries a fresh
// session per request, created through the realm's session manager
// (WithSessions), so the chain's gates and the recency guards judge it as a
// stored session; a session store failure is answered as the chain answers any
// failing port.
//
// The published authentication carries the user's principal, a fresh
// identifier and a time: the realm clock's (WithClock), on every request. A
// session keeps its own AuthenticatedAt, which is what recency reads.
//
// Order matters in one place: Option must come before
// httpsec.EnableRecoveryCooldown when the chain has one. The cool-down shares
// the slot and judges only a request that already carries a session when it
// runs, so a realm given after it publishes behind it and the cool-down never
// judges a realm user, even one with a session (SignedInAgo), and a route the
// cool-down marks is served. The realm cannot see the chain's registrations, so it
// cannot detect the mistake. The order of every other option is irrelevant.
//
// The realm judges only the requests that reach its slot. An endpoint the chain
// answers at an earlier slot, such as form sign-in, authenticates by its own
// credentials: a selection sent to it is neither checked nor removed, and a
// closed realm does not refuse it.
//
// A nil realm, the result of a NewRealm that reported a failure, returns an
// option httpsec.New refuses with an error wrapping httpsec.ErrConfig, so a
// realm whose building failed never reaches traffic.
func (r *Realm) Option() httpsec.Option {
	at := httpsec.After(httpsec.OrderBearerToken)

	if r == nil {
		// A nil interceptor is refused when the chain is built.
		return httpsec.RegisterInterceptor(nil, at)
	}

	return httpsec.RegisterInterceptor(interceptor{realm: r}, at)
}

// interceptor is the chain stage Option registers. It holds no state of its
// own: everything it reads from the realm is read-only after NewRealm, apart
// from the atomic closed flag, so one interceptor serves concurrent requests.
type interceptor struct {
	realm *Realm
}

// headerRemover is the optional method of a request that can remove headers
// from the request its framework hands on to the route.
type headerRemover interface {
	DelHeaders(match func(name string) bool)
}

// Intercept implements httpsec.Interceptor.
func (i interceptor) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	r := i.realm

	if r.closed.Load() {
		return ErrRealmClosed
	}

	vals := ex.Request.HeaderValues(r.header)
	if len(vals) == 0 {
		return r.unmarked(ex, next)
	}

	// Exactly one line, carrying a token this realm issued. A header sent
	// twice is refused rather than resolved to either line.
	if len(vals) != 1 {
		return ErrUnknownSelection
	}

	sel, ok := r.resolve(vals[0])
	if !ok {
		return ErrUnknownSelection
	}

	// Two identities on one request is a test bug: refuse, never choose.
	if callerPresent(ex) {
		return ErrIdentityConflict
	}

	// The route, its middleware and its logs must never read the selection.
	// A request that cannot drop it is refused rather than served with it.
	remover, ok := ex.Request.(headerRemover)
	if !ok {
		return ErrSelectionNotRemovable
	}

	remover.DelHeaders(func(name string) bool { return strings.EqualFold(name, r.header) })

	if sel.user != nil {
		if err := r.publish(ex, sel.user); err != nil {
			return err
		}
	}

	return next(ex)
}

// unmarked applies the rules for a request carrying no selection: a selection
// header under a non-canonical key is removed, a caller already present is
// left as it is, and otherwise the default user, if any, is signed in.
func (r *Realm) unmarked(ex *httpsec.Exchange, next httpsec.Next) error {
	// No mark was found, but a hand-built request can carry the header under a
	// non-canonical key the lookup misses. Drop it either way, so the route can
	// never read a selection header. The request still runs as default or
	// anonymous: an unreadable mark selects nothing. An adapter that cannot
	// remove headers is served as it is, as before.
	if remover, ok := ex.Request.(headerRemover); ok {
		remover.DelHeaders(func(name string) bool { return strings.EqualFold(name, r.header) })
	}

	// A caller is already present: never replace it. The exchange's result is
	// checked beside the context, so a consumer interceptor that set only the
	// result is not overwritten either.
	if callerPresent(ex) {
		return next(ex)
	}

	if u := r.defaultUser(); u != nil {
		if err := r.publish(ex, u); err != nil {
			return err
		}
	}

	return next(ex)
}

// publish signs u in on the exchange, as a built-in first factor publishes a
// caller it authenticated: the result is set on the exchange and, with the
// principal, on its context.
//
// A user with no session option is published with no session. A user with one
// gets a fresh session per request, created and loaded back through the
// realm's session manager. The published authentication time is the realm
// clock's now on every request, as the chain publishes it for a stored session;
// recency reads the session's own AuthenticatedAt. A store failure is returned,
// so the chain answers it as it answers any failing port.
func (r *Realm) publish(ex *httpsec.Exchange, u *declaredUser) error {
	auth, err := r.authentication(u)
	if err != nil {
		return err
	}

	var sess *session.Session

	if u.session.declared {
		sess, err = r.openSession(ex.Context(), u)
		if err != nil {
			return err
		}
	}

	if err := ex.PublishSession(auth, sess); err != nil {
		return fmt.Errorf("httpsectest: publishing the realm user: %w", err)
	}

	return nil
}

// callerPresent reports whether the exchange already carries a caller: a
// principal on its context, or an authentication already set on it. It is the
// one rule for "a real credential wins": the pass-through of an unmarked
// request and the identity-conflict refusal of a marked one both use it, and
// never a test of their own.
func callerPresent(ex *httpsec.Exchange) bool {
	if _, ok := identity.PrincipalFromContext(ex.Context()); ok {
		return true
	}

	return ex.Authentication != nil
}

// authIDs numbers the authentications the realm publishes. It is safe for
// concurrent use.
var authIDs = id.NewV7Generator()

// authentication builds the authentication the realm publishes for u: a fresh
// identifier, the user's principal and the realm clock's time. The interceptor
// and Context both build it here, so the two entry points cannot drift.
func (r *Realm) authentication(u *declaredUser) (*authenticate.Authentication, error) {
	authID, err := authIDs.NewID()
	if err != nil {
		return nil, fmt.Errorf("httpsectest: numbering the authentication: %w", err)
	}

	return &authenticate.Authentication{
		ID:        authID,
		Principal: u.principal(),
		Time:      r.clock.Now(),
	}, nil
}
