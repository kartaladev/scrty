package httpsectest

//go:generate mockgen -source=../../session/store.go -package=httpsectest -destination=session_store_mock_test.go -typed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/session"
)

// sessionState is what a user's session options declare. The zero value is
// no session, the default.
type sessionState struct {
	declared              bool          // any session option was given
	ago                   time.Duration // SignedInAgo's distance, zero or more
	pendingSecondFactor   bool
	pendingPasswordChange bool
}

// WithSessions gives the realm the session manager it creates its users'
// sessions through. A user declared with SignedInAgo, PendingSecondFactor or
// PendingPasswordChange needs it; without one the realm's construction fails.
// The default is no session manager, and every user is then signed in with no
// session.
//
// Give the realm the chain's own manager, the one given to
// httpsec.EnablePasswordChangeGate or the session-bound first factors. A
// different manager is not refused: the realm cannot see the chain's, and the
// gates judge the published session in memory, so the request is served or
// challenged as usual and the mistake stays silent until a later store read
// (an MFA verification, a re-authentication, a logout) acts on the wrong store.
//
// A nil manager fails construction, and WithSessions may be given once.
func WithSessions(manager *session.Sessions) Entry {
	return entryFunc(func(cfg *realmConfig) error {
		if cfg.sessionsSet {
			return errors.New("session manager given twice")
		}

		cfg.sessionsSet = true

		if manager == nil {
			return errors.New("nil session manager")
		}

		cfg.sessions = manager

		return nil
	})
}

// SignedInAgo gives the user a complete session, signed in d before each
// request. It is the option for recency tests, and the plain-session option
// with d zero.
//
// Each request carries a fresh session, created through the realm's session
// manager (WithSessions), whose AuthenticatedAt is that manager's now less d.
// The distance is measured on the session manager's clock (session.WithClock),
// not the realm's (WithClock): give the manager, the chain
// (httpsec.WithClock) and the guards (httpsec.WithGuardClock) one fake clock
// when time matters. Every request therefore judges the same age, however
// far the clocks advance between requests.
//
// Every request creates a fresh stored session, and nothing cleans it up
// before the manager's absolute timeout, so a route or store that counts a
// user's sessions sees one per request.
//
// It combines with PendingSecondFactor or PendingPasswordChange, which then
// carry that authentication time. ago must be zero or more, the option may be
// given once, and the realm needs WithSessions; any mistake fails
// construction.
func SignedInAgo(ago time.Duration) UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("SignedInAgo"); err != nil {
			return err
		}

		if ago < 0 {
			return fmt.Errorf("SignedInAgo is negative (%s)", ago)
		}

		c.session.declared = true
		c.session.ago = ago

		return nil
	})
}

// PendingSecondFactor gives the user a session that owes a second factor, so
// the chain's second-factor gate (httpsec.EnableMFA) refuses its requests with
// the second-factor challenge, as it refuses a stored session in that state.
// The challenge lists the methods the user can answer it with, looked up by
// the user's identifier through the chain's own enrolment lookups: a lookup
// that fails is answered 500, not with the challenge.
//
// The session is signed in at the request's time unless SignedInAgo says
// otherwise. Like every session option it creates a fresh stored session per
// request, which stays until the manager's absolute timeout. It contradicts
// PendingPasswordChange, may be given once, and the
// realm needs WithSessions; any mistake fails construction.
func PendingSecondFactor() UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("PendingSecondFactor"); err != nil {
			return err
		}

		c.session.declared = true
		c.session.pendingSecondFactor = true

		return nil
	})
}

// PendingPasswordChange gives the user a session that owes a password change,
// so the chain's password-change gate (httpsec.EnablePasswordChangeGate)
// refuses its requests with the password-change challenge, as it refuses a
// stored session in that state.
//
// The session is signed in at the request's time unless SignedInAgo says
// otherwise. Like every session option it creates a fresh stored session per
// request, which stays until the manager's absolute timeout, so a route or
// store that counts a user's sessions sees one per request. It contradicts
// PendingSecondFactor, may be given once, and the realm needs WithSessions;
// any mistake fails construction.
func PendingPasswordChange() UserOption {
	return userOptionFunc(func(c *userConfig) error {
		if err := c.once("PendingPasswordChange"); err != nil {
			return err
		}

		c.session.declared = true
		c.session.pendingPasswordChange = true

		return nil
	})
}

// check reports the session-option mistakes of one user, given whether the
// realm has a session manager.
func (s sessionState) check(haveManager bool) []error {
	var errs []error

	if s.pendingSecondFactor && s.pendingPasswordChange {
		errs = append(errs, errors.New("PendingSecondFactor and PendingPasswordChange contradict: a realm session owes one or the other"))
	}

	if s.declared && !haveManager {
		errs = append(errs, errors.New("a session option needs the realm's session manager: give the realm WithSessions"))
	}

	return errs
}

// createOption is the one create option that gives a new session the declared
// state. Sessions.Create runs it after setting AuthenticatedAt to its clock's
// now and before its single store write.
func (s sessionState) createOption() session.CreateOption {
	return func(sess *session.Session) {
		sess.AuthenticatedAt = sess.AuthenticatedAt.Add(-s.ago)

		if s.pendingSecondFactor {
			sess.MFA = session.MFAPending
		}

		if s.pendingPasswordChange {
			sess.PasswordChangePending = true
		}
	}
}

// openSession creates u's declared session through the realm's session
// manager and loads it back, so it is published exactly as the store returns
// it. A store failure is returned wrapped; no error names the user's key or
// the session's identifier.
func (r *Realm) openSession(ctx context.Context, u *declaredUser) (*session.Session, error) {
	created, err := r.sessions.Create(ctx, u.id, u.session.createOption())
	if err != nil {
		return nil, fmt.Errorf("httpsectest: creating the realm user's session: %w", err)
	}

	if created == nil {
		return nil, errors.New("httpsectest: creating the realm user's session: the session manager returned no session")
	}

	loaded, err := r.sessions.Load(ctx, created.ID)
	if err != nil {
		return nil, fmt.Errorf("httpsectest: loading the realm user's session: %w", err)
	}

	if loaded == nil {
		return nil, errors.New("httpsectest: loading the realm user's session: the session manager returned no session")
	}

	if loaded.ID != created.ID || loaded.UserID != u.id {
		return nil, errors.New("httpsectest: loading the realm user's session: the session store returned another session")
	}

	return loaded, nil
}
