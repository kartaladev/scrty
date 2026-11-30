package httpsectest

//go:generate mockgen -destination=identity_mock_test.go -package=httpsectest -typed github.com/kartaladev/scrty/identity RoleLoader,UserLoader

import (
	"fmt"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/id"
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
// reaches it, the interceptor:
//
//   - refuses with ErrRealmClosed (500) once the realm's test has ended;
//   - leaves a request that already carries a caller as it is, whether a real
//     first factor on the chain published it or the consumer's own code put it
//     on the request's context before the chain, so a real credential wins over
//     the default user;
//   - otherwise signs the default user in, publishing it with no session
//     through httpsec.Exchange.PublishSession, as the built-in first factors
//     publish theirs, so the guards, logout and the audit events see the caller;
//   - and leaves the request anonymous when the realm has no default user.
//
// The published authentication carries the user's principal, a fresh
// identifier and the realm clock's time (WithClock).
//
// Order matters in one place: Option must come before
// httpsec.EnableRecoveryCooldown when the chain has one. The cool-down shares
// the slot and judges only a request that already carries a session when it
// runs, so a realm given after it publishes behind it and the cool-down never
// judges a realm user. The realm cannot see the chain's registrations, so it
// cannot detect the mistake. The order of every other option is irrelevant.
//
// The realm judges only the requests that reach its slot. An endpoint the chain
// answers at an earlier slot authenticates by its own credentials, and a closed
// realm does not refuse it.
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

// Intercept implements httpsec.Interceptor.
func (i interceptor) Intercept(ex *httpsec.Exchange, next httpsec.Next) error {
	r := i.realm

	if r.closed.Load() {
		return ErrRealmClosed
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

// publish signs u in on the exchange, with no session, as a built-in first
// factor publishes a caller it authenticated: the result is set on the
// exchange and, with the principal, on its context.
func (r *Realm) publish(ex *httpsec.Exchange, u *declaredUser) error {
	auth, err := r.authentication(u)
	if err != nil {
		return err
	}

	if err := ex.PublishSession(auth, nil); err != nil {
		return fmt.Errorf("httpsectest: publishing the realm user: %w", err)
	}

	return nil
}

// callerPresent reports whether the exchange already carries a caller: a
// principal on its context, or an authentication already set on it. It is the
// one rule for "a real credential wins", so the interceptor's pass-through and
// lane A3a's identity-conflict check must both use it, and never a test of
// their own.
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
		return nil, fmt.Errorf("httpsectest: numbering the authentication for user %q: %w", u.key, err)
	}

	return &authenticate.Authentication{
		ID:        authID,
		Principal: u.principal(),
		Time:      r.clock.Now(),
	}, nil
}
