package httpsec

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/session"
)

// ChangePasswordFunc changes the caller's own password.
//
// There is no default, because the library ships no user store to change a
// password in and no rules about what a new one must look like. With none
// supplied there is no resolve endpoint at all, and a session that owes a
// change is refused until a new login clears it — see
// WithPasswordChangeEndpoint. It is called
// with the exchange, and it owns the response: the library writes nothing on
// this path, so whatever a consumer's clients expect to read is what they
// read. An error it returns is the request's refusal, unchanged.
//
// When it succeeds, the chain ends the user's other sessions immediately
// after, before its events, the lockout clearing and the save (see
// EnablePasswordChangeGate): the session the request arrived
// with and its rotated successor are kept. Default: on. A function that wants
// the user to choose is given WithoutPasswordChangeSessionRevocation and ends
// them itself, with session.Sessions.EndOtherSignIns, once the new password is
// written. When it fails, nothing is ended, so a refusal never signs anyone
// out.
//
// When it succeeds, the chain also clears the caller's lockout failures in the
// attempt stores of its form login and Basic authentication: under the
// principal's account, which is where logins by an authenticator that exposes
// an authenticate.IdentifierResolver are judged whatever the username has
// become, and under the principal's username exactly as stored, where one that
// exposes none is. The key a store's logins judge is cleared reported, so the
// lockout's observer and security events see the hold or window it lifts; the
// other is cleared without a report. Guesses at the old password protect nothing once it has
// changed. Failures recorded under another spelling of the username stay until
// they leave the lockout window. A refused change clears nothing, and a store
// that cannot clear is logged without changing the response. A consumer who
// changes passwords outside the chain clears them with
// lockout.Policy.Reset.
//
// A nil return also means the password is changed: on a chain with
// EnableSessionSignals the chain then raises credential_changed with kind
// "password" to every open stream of the user, and the signal cannot be
// recalled. A function that wrote a refusal to the response itself must
// therefore not return nil, since nil would tell the user's other streams of
// a change that did not happen: return the refusal as an error instead.
type ChangePasswordFunc func(ex *Exchange) error

// passwordChangeCause is the cause a password change revokes grants with and
// reports the sign-ins it ends under.
const passwordChangeCause = "password_change"

// userGrantRevoker revokes every grant an application holds for a user, those
// with offline access included. *oidcprovider.Provider satisfies it, and it is
// what the chain hands the endpoints that revoke them when EnableOIDCProvider is
// on. There is none on a chain without a provider, and nothing to revoke.
type userGrantRevoker interface {
	RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error
}

// grantRevoker is the chain's provider as the port its endpoints revoke through,
// and nil on a chain without one.
func (c *config) grantRevoker() userGrantRevoker {
	if c.oidcProvider == nil {
		return nil
	}

	return c.oidcProvider.provider
}

// passwordChangeGate holds every session that owes a password change, and lets
// the consumer's resolve endpoint through so the debt can be paid.
type passwordChangeGate struct {
	sessions *session.Sessions

	// path and change are the consumer's resolve endpoint, and are zero when
	// they registered none. Without one, only a new login clears the challenge.
	// path also holds where the endpoint answers under the base path, once
	// resolved; an unset path answers nowhere.
	path   endpointPath
	change ChangePasswordFunc

	// logoutPath is the chain's logout endpoint, handed over at assembly and
	// never configured here, so a consumer who moves logout moves the gate's
	// exemption with it. It is empty when the chain has no logout.
	logoutPath string

	// attempts are the stores the chain's password logins record failures
	// into, each once, with the keys those logins judge in it, handed over at
	// assembly. A successful change clears the caller's account and username
	// in each. It is empty on a chain with no password login, which has no
	// password lockout to clear.
	attempts []passwordAttemptStore

	// log is the chain's logger, handed over at assembly, which a store that
	// cannot clear is reported through.
	log *slog.Logger

	// revokeGrants is WithPasswordChangeGrantRevocation, and grants the chain's
	// provider it revokes through, handed over at assembly.
	revokeGrants bool
	grants       userGrantRevoker

	// keepOtherSessions is WithoutPasswordChangeSessionRevocation. Unset, the
	// default, a successful change ends every other session of the user.
	keepOtherSessions bool

	// deliver is the chain's credential delivery and grace the window a
	// rotation keeps the old identifier working for, both handed over at
	// assembly. On a cookie chain a change rotates the session and re-sets
	// the cookie through deliver; on any other chain it rotates nothing.
	deliver credentialDelivery
	grace   time.Duration

	// now is the chain's clock, handed over at assembly, which tells whether
	// the arriving session is still well inside its grace window when the
	// end runs (see keptOnEnd), and judges the session's recency.
	now func() time.Time

	// window is how recently a full session must have authenticated to use
	// the resolve endpoint: DefaultRecentAuthenticationWindow unless
	// WithPasswordChangeRecency, which sets windowGiven, replaces it.
	window      time.Duration
	windowGiven bool

	// currentField is the form field the current password is read from, and
	// empty unless WithPasswordChangeCurrentPassword turned the check on.
	// login is the chain's form login the password is checked through, found
	// at construction when the check is on.
	currentField string
	login        *formLogin
}

// wirePasswordChange hands every password-change gate the chain's logout path,
// the attempt stores of its password logins, and its logger.
//
// It runs at assembly rather than when EnablePasswordChangeGate is applied,
// because EnableLogout, the logins, or the options that move the path or set
// the logger may come after it.
func (c *config) wirePasswordChange() {
	stores := c.passwordAttemptStores()

	_ = eachInterceptor(c, func(g *passwordChangeGate) error {
		g.logoutPath = c.logoutPath
		g.attempts = stores
		g.log = c.logger
		g.grants = c.grantRevoker()
		g.deliver = c.delivery()
		g.grace = privilegeRotationGrace(c.renewal)
		g.now = c.now

		return nil
	})
}

// passwordAttemptStore is an attempt store a password login records failures
// into, with the keys the logins recording into it judge a user under.
type passwordAttemptStore struct {
	store policy.AttemptStore

	// byAccount is set when a login recording into store has an authenticator
	// that exposes an authenticate.IdentifierResolver, which judges a user
	// under their account key; byIdentifier when one exposes none, which
	// judges them under the identifier as typed. A store two such logins
	// share has both.
	byAccount, byIdentifier bool
}

// passwordAttemptStores is every attempt store the chain's password logins
// record failures into, each once: form login's and Basic's, which a consumer
// usually wires to the same store. Each carries the keys the logins recording
// into it judge, decided as those logins decide it (identifierResolverOf).
func (c *config) passwordAttemptStores() []passwordAttemptStore {
	var stores []passwordAttemptStore

	add := func(s policy.AttemptStore, authn authenticate.Authenticator) {
		if nilcheck.IsNil(s) {
			return
		}

		_, resolves := identifierResolverOf(authn)

		for i := range stores {
			if sameStore(stores[i].store, s) {
				stores[i].byAccount = stores[i].byAccount || resolves
				stores[i].byIdentifier = stores[i].byIdentifier || !resolves

				return
			}
		}

		stores = append(stores, passwordAttemptStore{store: s, byAccount: resolves, byIdentifier: !resolves})
	}

	_ = eachInterceptor(c, func(l *formLogin) error {
		add(l.attempts, l.authn)

		return nil
	})
	_ = eachInterceptor(c, func(b *basicAuth) error {
		add(b.attempts, b.authn)

		return nil
	})

	return stores
}

// sameStore reports whether a and b are one store.
//
// Comparing two interfaces panics when their dynamic value cannot be compared,
// and a type can be comparable while its value is not: a struct with an
// interface field is comparable by type, yet == panics when that field holds a
// struct with a slice. So comparability is asked of the values, which looks
// inside interface fields, and a store that cannot be compared is never taken
// for another: it is cleared once for each login that holds it, which is
// harmless, where a panic at assembly would not be.
func sameStore(a, b policy.AttemptStore) bool {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)

	return va.Type() == vb.Type() && va.Comparable() && vb.Comparable() && a == b
}

// isLogoutPost reports whether r is the chain's logout: a POST on exactly
// logoutPath. An empty logoutPath is a chain without logout, which matches
// nothing, so a gate on such a chain lets nothing extra through.
func isLogoutPost(logoutPath string, r Request) bool {
	return logoutPath != "" && r.Method() == http.MethodPost && r.Path() == logoutPath
}

// Intercept refuses any session that owes a password change, and lets the
// consumer's resolve endpoint through so the debt can be paid.
//
// The chain's logout passes too, so a caller stranded mid-challenge can always
// end the session; logging out pays no debt, it only ends what owed it.
//
// A request carrying no session passes: the gate guards sessions, and whether
// an anonymous request may go on is the business of the authentication
// interceptors outside it.
func (g *passwordChangeGate) Intercept(ex *Exchange, next Next) error {
	if g.isResolveRequest(ex.Request) {
		return g.resolve(ex)
	}

	if s := requestSession(ex); s != nil && s.PasswordChangePending {
		if isLogoutPost(g.logoutPath, ex.Request) {
			return next(ex)
		}

		// No token: the caller already holds the credential this session was
		// reached with, and a gate issues nothing.
		return &ChallengeError{Kind: policy.ChallengePasswordChange, Session: s}
	}

	return next(ex)
}

// isResolveRequest reports whether r is the consumer's resolve endpoint.
//
// Only POST, and only on the exact path: a request that merely reads something
// under that path is not a password change, and letting it through would open
// a hole in the gate the size of one URL.
func (g *passwordChangeGate) isResolveRequest(r Request) bool {
	return g.change != nil && r.Method() == http.MethodPost && r.Path() == g.path.at()
}

// resolve runs the consumer's change, and records the debt as paid only when
// it reports that it was.
//
// On a recovery-pending session a successful change also completes the
// recovery: the session's deadlines are restored, its second-factor state
// becomes none, and the security policies decide on the next request what it
// owes, such as an MFA challenge or an enrolment. On a chain without the
// cookie session the session is saved, not rotated: the consumer's function
// owns the response, so there is nowhere to hand a new credential back. On a
// cookie chain the session is rotated and the cookie re-set before the
// consumer's function runs, a recovery-pending one included, and the
// resolution is saved on the successor. A persistent cookie of a
// recovery-pending session is set with the Max-Age of the absolute deadline
// the change restores, not of the lowered recovery deadline, and so is the
// cookie a role switch inside the consumer's function re-sets. A change that
// fails leaves the session recovery-pending. A session already past its
// lowered deadline is refused before the consumer's function runs, so no
// password is changed on a request that is then refused.
//
// The resolution is saved on the latest session of the request's sign-in as
// the chain holds it in memory: the gate's own session, its rotation's
// successor, or the successor of the last role switch the consumer's function
// made. Nothing is loaded to save it, since Save keeps the role the switch
// recorded in the store. The exchange's Session, which the consumer's
// function may overwrite, never names the session saved; a target that is not
// of the sign-in the gate resolved (another user or family) is refused and
// nothing is saved. A session that cannot be saved afterwards is left in
// memory as it was, and the error is returned: the password has changed, the
// session still owes the change, and the caller is answered as for the
// store's failure.
//
// A successful change also clears the caller's lockout failures, at once and
// before the save, since the password has changed whether or not the save then
// succeeds; see clearFailures.
//
// With WithPasswordChangeGrantRevocation the user's grants are revoked just
// before the consumer's function runs. After the function succeeds, and before
// the events, the clearing and the save, the user's other sessions end unless
// WithoutPasswordChangeSessionRevocation was given; see endOtherSessions.
func (g *passwordChangeGate) resolve(ex *Exchange) error {
	// The endpoint changes this caller's own password, so there has to be a
	// caller: without a session it would be an unauthenticated password change
	// on an account named by nothing but the request body.
	if ex.Session == nil {
		return ErrAuthenticationRequired
	}

	s := ex.Session
	gated := s
	recovering := s.MFA == session.MFARecoveryPending

	// The proofs come before anything else: before the rotation, the
	// revocation, the consumer's function and the end of the other sessions,
	// so a stale or hijacked session, or one that cannot show the current
	// password, changes nothing. A recovery-pending session is exempt from
	// both: its authentication is the recovery, it cannot re-prove, and the
	// recovery confines it and bounds its life.
	if !recovering {
		if err := g.prove(ex, s); err != nil {
			return err
		}
	}

	// What the session becomes is worked out before the consumer's function
	// runs, so that a recovery-pending session already past its lowered
	// deadline is refused before any password is changed: it has ended, is
	// not revived, and the caller is answered as for any session that no
	// longer loads.
	resolved := *s
	if recovering {
		if err := g.sessions.RestoreEnrolmentDeadlines(&resolved); err != nil {
			return ErrAuthenticationRequired
		}

		resolved.MFA = session.MFANone
	}

	resolved.PasswordChangePending = false

	// The role source is read before the consumer's function runs, which may
	// replace the exchange's context, and only when it is the one that
	// resolved the session the gate holds. It is where the resolution is saved
	// from: the exchange's Session is the consumer's to overwrite, so it never
	// names the session saved.
	src := requestRoleSource(ex.Context(), s)

	// On a cookie chain a password change is a privilege change, so the
	// session moves to a new identifier and the cookie is re-set to it. It
	// happens before anything else changes and before the consumer's function
	// runs, since that function owns the response and a cookie set once the
	// response has begun would never reach the browser. A rotation that fails
	// has stored nothing and set no cookie: no grant is revoked, no password
	// changed, and the old cookie keeps working.
	//
	// A recovery-pending session gets its origin deadlines back once the change
	// is saved, so a cookie set on this request, by this rotation or a role
	// switch inside the consumer's function, is set for those, not the lowered
	// ones the session is stored with; any other session keeps its own.
	var deadline time.Time
	if g.deliver.cookie != nil && s.MFA == session.MFARecoveryPending {
		deadline = resolved.AbsoluteExpiresAt
	}

	switch {
	case g.deliver.cookie != nil && !g.deliver.cookie.rotatesAt(RotateOnPasswordChange):
		// The consumer turned this rotation off (WithoutSessionRotation): the
		// session keeps its identifier and the cookie is left as it is, but a
		// switch inside the function still sets its cookie for the deadline
		// the change restores.
		if src != nil && !deadline.IsZero() {
			src.moveTo(s, deadline)
		}
	case g.deliver.cookie != nil:
		rotated, err := g.deliver.rotateCookie(ex.Context(), ex, g.sessions, s, g.grace, deadline,
			cookieRotationTexts{failed: textChangeNotRotated, ended: textChangeRotationEnded})
		if err != nil {
			return err
		}

		s = rotated
		ex.Session = rotated
		ex.SetContext(withSession(ex.Context(), rotated))

		// A role switch the consumer's function makes on this request goes on
		// from the successor, not from the session the request arrived on,
		// and sets its cookie for the deadline the change restores.
		if src != nil {
			src.moveTo(rotated, deadline)
		}
	}

	// Who to clear is read before the consumer's function runs: it may replace
	// the exchange's context, and what it leaves there is not this caller's
	// say in whose failures are cleared.
	ctx, who := ex.Context(), g.clearable(ex.Context())

	// Before the change, as the option promises: a revocation that fails leaves
	// the password as it was, and the caller can try again.
	if g.revokeGrants {
		if err := g.grants.RevokeUserGrants(ctx, s.UserID, passwordChangeCause); err != nil {
			return err
		}
	}

	if err := g.change(ex); err != nil {
		// The consumer's error is the refusal, unchanged: they know why they
		// refused, and restating it here would lose that. Only a refusal is
		// reported: a store the function could not reach decided nothing.
		if refused(ctx, ex.answeringChain(), err) {
			emitEvent(ctx, sessionEvent(event.AuthnPasswordChangeFail, event.OutcomeFailure, s))
		}

		return err
	}

	// A function that switched the active role rotated the session again, so
	// the resolution is saved on the latest successor, as the role source holds
	// it in memory. It is worked out before the end, which keeps it whenever
	// the arriving session cannot be kept; a target that is refused is
	// answered only after the end, events and clearing, as the change stands.
	target, targetErr := resolutionTarget(gated, s, src)

	// After the change, never before it: a refused change must end nothing,
	// since ending sign-ins is the consequence of a change, not of a request
	// for one (and a recovery-pending session reaches here with no recent
	// proof); and a sign-in with the old password that completed while the
	// function ran is caught here.
	if !g.keepOtherSessions {
		var made []*session.Session
		if src != nil {
			made = src.successors()
		}

		g.endOtherSessions(ctx, gated, s, target, made)
	}

	// The password is changed by now, whether or not the session then saves.
	emitEvent(ctx, sessionEvent(event.AuthnPasswordChange, event.OutcomeSuccess, s))
	ex.credentialChanged(s.UserID, CredentialPassword)

	g.clearFailures(ctx, who)

	// Save keeps the selection a switch recorded in the store, so nothing is
	// loaded, and the successor's first presentation is left to the browser.
	if targetErr != nil {
		return targetErr
	}

	previous := *target
	adoptResolution(target, &resolved, recovering)

	// Persisted before the response returns, because the marker is what every
	// later request is judged on: a change that cleared the flag in memory
	// alone would be owed again on the next request. A session that cannot be
	// saved keeps, in memory too, the state it was stored in.
	if err := g.sessions.Save(ex.Context(), target); err != nil {
		adoptResolution(target, &previous, recovering)

		return err
	}

	return nil
}

// prove refuses a full session that may not change its password: one whose
// authentication is older than the window (session.AuthenticatedWithin, at
// the chain's clock) with a *ReauthenticationRequiredError, and, when
// WithPasswordChangeCurrentPassword is on, one that cannot show the current
// password (proveCurrentPassword). It reads the body only for the second, and
// only once the first has passed.
func (g *passwordChangeGate) prove(ex *Exchange, s *session.Session) error {
	if !session.AuthenticatedWithin(s.AuthenticatedAt, g.now(), g.window) {
		return &ReauthenticationRequiredError{Window: g.window}
	}

	if g.currentField == "" {
		return nil
	}

	return g.proveCurrentPassword(ex, s)
}

// proveCurrentPassword checks the current password through form login's own
// password order, as a password re-proof does (reprove): the password-login
// source guard, a verification slot, the pre-authentication phase, the
// lockout's charge, the check, and the charge settled by what the check
// decided, so the endpoint is no lockout-free way to test passwords.
//
// The password is read from currentField alone, the form field or else the
// JSON member of that name, under form login's body limit: a missing or empty
// one is ErrCredentialsMissing and an oversized body ErrRequestTooLarge, each
// with nothing checked or counted. The username is the resolved caller's,
// never the request's, so a session cannot check, or lock, another user's
// password: a caller who is not the session's user, or who has no username,
// is refused as authenticate.ErrAuthenticationFailed before any password is
// checked. A wrong password is refused as a login refuses it (401), counted
// against the user and the source, and reported as a failed password change;
// a lock is refused as a lock; a busy slot answers 503 with Retry-After; a
// charge the store cannot take is denied (403).
//
// A proved password clears the user's recorded failures, as a login and a
// re-proof do, whether or not the consumer's function then accepts the new
// password: the user has authenticated.
func (g *passwordChangeGate) proveCurrentPassword(ex *Exchange, s *session.Session) error {
	if ex.Authentication == nil || ex.Authentication.Principal == nil {
		return ErrAuthenticationRequired
	}

	principal := ex.Authentication.Principal
	if principal.ID != s.UserID || principal.Username == "" {
		return authenticate.ErrAuthenticationFailed
	}

	ctx := ex.Context()

	current, err := readPostedPassword(ctx, g.login, ex.Request, g.currentField)
	if err != nil {
		return err
	}

	auth, err := g.login.attemptPassword(ctx, ex.Request.ClientIP(), principal.Username, current, g.now(),
		func(ctx context.Context) {
			emitEvent(ctx, sessionEvent(event.AuthnPasswordChangeFail, event.OutcomeFailure, s))
		}, nil)
	if err != nil {
		return answerBusy(ex, err)
	}

	// The username is the caller's as published, so the account it proved is
	// confirmed to be the session's own.
	if auth == nil || auth.Principal == nil || auth.Principal.ID != s.UserID {
		return authenticate.ErrAuthenticationFailed
	}

	g.clearFailures(ctx, clearable{id: s.UserID, username: principal.Username})

	return nil
}

// msgSessionsNotEnded is the record of a password change after which the
// user's other sessions could not be ended. The change stands.
const msgSessionsNotEnded = "httpsec: the user's other sessions could not be ended after a password change"

// endOtherSessions ends every session of the user but gated, the session the
// request arrived with, once their password has changed. Keeping gated keeps
// its family's head too, the rotation's successor or a role switch's, so both
// the cookie just set and an in-flight request on the arriving identifier,
// inside its grace window, keep working.
//
// It runs on reqCtx detached from the caller's cancellation and bounded by
// detach.RevocationTimeout: the password has changed, so a caller who hangs up
// must not leave the old sessions alive, and a slow store must not hold the
// answer for ever.
//
// gated may be gone by then: the consumer's function may have ended the other
// sessions itself with the exchange's session, or another writer may have
// deleted it. A keep that names no stored session ends every session of the
// user, the one the response is about to save included, so the end keeps
// saved, that very session, whenever gated cannot be shown to be there; see
// keptOnEnd. saved is the session the resolution is saved on: s, or the
// latest successor a role switch inside the function made; nil, when no
// target could be worked out, stands for s.
//
// A failure cannot undo the change, so it does not change the answer: it is
// logged by a fixed reason and the error's type, never its text or a session
// identifier, and reported as a SignInEnded failure naming the user and the
// digest of s, as the success is. Sessions an earlier delete pass removed stay
// removed. One SignInEnded success is reported when another sign-in ended, as
// session management reports it: the superseded sessions of the caller's own
// sign-in that the end removes, the arriving one or a rotation a role switch
// replaced, are not counted.
func (g *passwordChangeGate) endOtherSessions(reqCtx context.Context, gated, s, saved *session.Session, made []*session.Session) {
	bounded, cancel := detach.Bounded(reqCtx, detach.RevocationTimeout)
	defer cancel()

	// Events go out on a context the caller's hang-up does not end, as the
	// end itself does, so a sink that honours cancellation still hears them.
	report := context.WithoutCancel(reqCtx)

	if saved == nil {
		saved = s
	}

	keep, own := g.keptOnEnd(bounded, gated, s, saved, made)

	n, err := g.sessions.EndOtherSignIns(bounded, gated.UserID, keep)
	if err != nil {
		g.log.LogAttrs(report, slog.LevelError, msgSessionsNotEnded, diag.Failure("session-store", err)...)

		e := sessionEvent(event.SignInEnded, event.OutcomeFailure, s)
		e.Cause = passwordChangeCause
		emitEvent(report, e)

		return
	}

	if n > own {
		e := sessionEvent(event.SignInEnded, event.OutcomeSuccess, s)
		e.Cause = passwordChangeCause
		emitEvent(report, e)
	}
}

// keptOnEnd is the session endOtherSessions keeps, and how many sessions of
// the caller's own sign-in the end may remove beside the other sign-ins: the
// store keeps the kept session and its family's head, saved, and removes every
// other member of the family.
//
// Where gated is saved, nothing rotated and gated is kept without a read.
// Otherwise gated, the session the request arrived with, is kept while it
// still loads, so saved and in-flight requests on gated both keep working; and
// saved, the session the response names and saves, is kept when it does not.
// saved is never loaded: it is the family's head, which loading never treats
// as reuse. made is every successor a role switch or the change's rotation
// created on the request, so the intermediate ones of several switches are
// counted as the caller's own too.
//
// gated is loaded only while the chain's clock is in the first half of its
// grace window, counted from the creation of the session that superseded it:
// s, the change's rotation, or saved when the change rotated nothing and a
// role switch did. Loading a superseded session past its window is reuse and
// revokes its whole family, saved included, so a consumer's function that ran
// long, or a manager clock ahead of the chain's by up to half the window, must
// never get there. Past that point, or when the load fails for any reason,
// saved is kept: gated, a member of saved's family, then ends at once, which
// costs only in-flight requests on it, while keeping a gated that is gone
// would end every session of the user, the one they changed the password
// from included.
//
// The count is an upper bound: a member counted may already be gone, removed
// by the consumer's function or another writer, and then an end that also
// removed as many other sign-ins goes unreported. gated is not counted when
// its load answered that it is not stored.
func (g *passwordChangeGate) keptOnEnd(ctx context.Context, gated, s, saved *session.Session, made []*session.Session) (*session.Session, int) {
	if gated.ID == saved.ID {
		return gated, 0
	}

	successor := s
	if s.ID == gated.ID {
		successor = saved
	}

	if g.now != nil && g.now().Before(successor.CreatedAt.Add(g.grace/2)) {
		_, err := g.sessions.Load(ctx, gated.ID)
		if err == nil {
			return gated, ownRemoved(gated, saved, append([]*session.Session{s}, made...)...)
		}

		if errors.Is(err, session.ErrNotFound) {
			return saved, ownRemoved(saved, saved, append([]*session.Session{s}, made...)...)
		}
	}

	return saved, ownRemoved(saved, saved, append([]*session.Session{gated, s}, made...)...)
}

// ownRemoved counts the distinct sessions among members that are neither
// keep nor head, the two an end keeping keep leaves of its family.
func ownRemoved(keep, head *session.Session, members ...*session.Session) int {
	seen := make(map[string]struct{}, len(members))

	for _, m := range members {
		if m == nil || m.ID == keep.ID || m.ID == head.ID {
			continue
		}

		seen[m.ID] = struct{}{}
	}

	return len(seen)
}

// errResolutionNotOwn refuses to save a password change's resolution on a
// session that is not of the sign-in the gate resolved. Nothing the chain does
// leads there; it guards the save against a role source that holds another
// sign-in.
var errResolutionNotOwn = errors.New("httpsec: the password change's session is not the request's own sign-in")

// requestRoleSource is the role source ctx carries, when it resolved s or
// rotated it on this request, and nil otherwise: on a chain without
// switching, or when what the gate holds is not the session the chain
// resolved.
func requestRoleSource(ctx context.Context, s *session.Session) *roleSource {
	src, ok := ctx.Value(roleSourceKey{}).(*roleSource)
	if !ok || src == nil || src.session == nil || !src.isRequestSession(s.ID) {
		return nil
	}

	return src
}

// resolutionTarget is the session a password change's resolution is saved on:
// the latest successor src holds, when a role switch rotated s into one, and
// s itself otherwise, so on a chain that rotates nothing it is the very
// session the gate resolved. A target that is not of gated's sign-in, the
// same user and family, is refused with errResolutionNotOwn, and so is a nil
// gated or s, so that nothing is saved.
func resolutionTarget(gated, s *session.Session, src *roleSource) (*session.Session, error) {
	if gated == nil || s == nil {
		return nil, errResolutionNotOwn
	}

	target := s
	if src != nil {
		if current := src.latest(); current != nil && current.ID != s.ID {
			target = current
		}
	}

	if target.UserID != gated.UserID || target.FamilyID != gated.FamilyID {
		return nil, errResolutionNotOwn
	}

	return target, nil
}

// The fixed texts a cookie chain's rotation at a password change that reached
// no verdict is answered with.
const (
	textChangeNotRotated    = "httpsec: the session could not be rotated for the password change"
	textChangeRotationEnded = "httpsec: the request ended while its session rotated for the password change"
)

// msgFailuresNotCleared is the record for a store that could not clear the
// failures a password change superseded. The change stands; only the
// bookkeeping failed.
const msgFailuresNotCleared = "httpsec: lockout failures could not be cleared after a password change"

// clearFailures clears the caller's lockout failures in every password-login
// store, once their password has changed: the failures were guesses at a
// password that no longer exists, and keeping them only locks out the user
// who has just proved they hold the account.
//
// Two keys are cleared. The account's (policy.AccountKey of the principal's
// user identifier) is where the password logins judge, count and hold a user
// whose authenticator resolves identifiers, so it survives a rename of the
// username. The principal's username, exactly as stored, is where a login
// whose authenticator exposes no resolver judges them, and what the
// automation challenge counted. In each store, the key its logins judge is
// cleared through the store's reporting Reset, so a lifted hold or cleared
// window reaches the lockout's observer and security events; the other is
// cleared unreported, so one clearing is reported once. A store shared by a
// login of each kind judges both, and reports both. Only the username's exact
// string is cleared; failures recorded under another spelling stay until they
// leave the window, as they do after a successful login. A key with nothing to
// name it, an empty user identifier or username, is never cleared: the zero
// key names nothing, and the empty username's key is every empty login's.
//
// The client's cancellation is not passed on: a client that hangs up after
// changing its password must still be cleared, and a store that honours
// cancellation would otherwise keep the old guesses against the new password.
//
// A store that cannot clear is bookkeeping that failed, not a refusal: the
// password has changed and the consumer's response stands. A store failing
// both clearings is reported once, joining the two. The record carries
// a fixed reason and the store's error type, never its text and never the
// username or identifier.
func (g *passwordChangeGate) clearFailures(reqCtx context.Context, who clearable) {
	account := policy.AccountKey(who.id)

	var identifier policy.AttemptKey
	if who.username != "" {
		identifier = policy.IdentifierKey(who.username)
	}

	for _, target := range g.attempts {
		failed := target.clear(reqCtx, account, identifier)

		// One record per store. A single failure is logged as it is, so the
		// record names the store's own error type; two are joined.
		switch len(failed) {
		case 0:
		case 1:
			g.logClearing(reqCtx, failed[0])
		default:
			g.logClearing(reqCtx, errors.Join(failed...))
		}
	}
}

// clear clears account and identifier in the store, skipping a zero key, which
// names nothing. The key the store's logins judge is cleared through the
// reporting Reset and the other unreported, each under its own bounded context
// (resetBounded). It returns the failures, in key order, and is the one place
// the password change and the password re-proof decide which key is reported.
func (p passwordAttemptStore) clear(ctx context.Context, account, identifier policy.AttemptKey) []error {
	var failed []error

	if !account.IsZero() {
		failed = appendErr(failed, resetBounded(ctx, p.store, account, !p.byAccount))
	}

	if !identifier.IsZero() {
		failed = appendErr(failed, resetBounded(ctx, p.store, identifier, !p.byIdentifier))
	}

	return failed
}

// appendErr appends err to errs unless it is nil.
func appendErr(errs []error, err error) []error {
	if err == nil {
		return errs
	}

	return append(errs, err)
}

// logClearing logs err, a clearing a store refused, if any, with the fixed
// record of a failed clearing. Only logged, but sanitized so an error that
// cannot be walked is recorded as an abort too.
func (g *passwordChangeGate) logClearing(ctx context.Context, err error) {
	if err = porterr.SanitizeTo(ctx, g.log, err, porterr.ErrUnwalkable); err != nil {
		g.log.LogAttrs(ctx, slog.LevelError, msgFailuresNotCleared, diag.Failure("attempt-store", err)...)
	}
}

// clearable is whose failures a password change clears: the principal's user
// identifier and username, either of which may be empty.
type clearable struct {
	id       identity.UserID
	username string
}

// clearable is the principal ctx carries, as what a password change clears, and
// the zero value when there is none.
func (g *passwordChangeGate) clearable(ctx context.Context) clearable {
	p, ok := identity.PrincipalFromContext(ctx)
	if !ok || p == nil {
		return clearable{}
	}

	return clearable{id: p.ID, username: p.Username}
}

// adoptResolution copies onto dst the fields resolve changes, from src: the
// second-factor state and the password-change marker always, and the
// deadlines only when deadlines is true, which is when the resolution ended a
// recovery and so restored them. Otherwise dst's deadlines stay as they are,
// so a successor the rotation gave a fresh idle deadline keeps it. Every other
// field is left as dst holds it, including anything the consumer's function
// set. Passing the same deadlines to restore dst from a copy taken before
// puts back exactly the fields adopted.
func adoptResolution(dst, src *session.Session, deadlines bool) {
	dst.MFA = src.MFA
	dst.PasswordChangePending = src.PasswordChangePending

	if !deadlines {
		return
	}

	dst.AbsoluteExpiresAt = src.AbsoluteExpiresAt
	dst.IdleExpiresAt = src.IdleExpiresAt
	dst.EnrolmentOriginDeadline = src.EnrolmentOriginDeadline
	dst.EnrolmentGeneration = src.EnrolmentGeneration
}

// PasswordChangeOption configures the password-change gate. Each replaces one
// of the defaults named on EnablePasswordChangeGate.
type PasswordChangeOption func(*passwordChangeGate) error

// EnablePasswordChangeGate holds every session that owes a password change at
// the password-change slot.
//
// Default: no resolve endpoint, under which a session that owes a change is
// refused until a new login clears it. Register one with
// WithPasswordChangeEndpoint to let a caller pay the debt without logging in
// again. A request carrying no session passes the gate untouched.
//
// A successful resolve also clears the caller's lockout failures (see
// ChangePasswordFunc); there is no option to keep them, since they were
// guesses at a password that no longer exists.
//
// Default: the resolve endpoint needs a recent authentication. A full session
// that last proved its user's identity longer ago than
// DefaultRecentAuthenticationWindow (15 minutes) is refused with a
// *ReauthenticationRequiredError and nothing changes; WithPasswordChangeRecency
// replaces the window, and a recovery-pending session is exempt.
// WithPasswordChangeCurrentPassword adds a check of the current password.
//
// Default: a successful change at the resolve endpoint ends every other session
// of the user, keeping the session the request arrived with and its rotated
// successor. WithoutPasswordChangeSessionRevocation turns that off. The steps
// run in this order: the recency check, the current-password check (only with
// WithPasswordChangeCurrentPassword), rotation (cookie chains), grant
// revocation (only with WithPasswordChangeGrantRevocation), the consumer's
// ChangePasswordFunc, the end of the other sessions, then the
// AuthnPasswordChange event, the credential_changed signal, the clearing of
// lockout failures and the save of the resolved session. A change the
// function refuses ends nothing: sign-ins end because a password changed, not
// because one was asked for. The end runs on a context detached from the caller's
// cancellation and bounded by a fixed timeout. A failure to end them does not
// undo the change: it is logged and reported as a SignInEnded failure event
// with Cause "password_change", and the user can end sessions from session
// management. Provider grants of the ended sign-ins that do not hold
// offline_access end with them, as when the user ends their other sessions;
// offline grants and the caller's own keep working unless
// WithPasswordChangeGrantRevocation is given.
//
// On a chain with EnableSessionCookie, a POST to the resolve endpoint is a
// privilege change: before the grants are revoked and before the consumer's
// function runs, the session is rotated into a successor in the same sign-in
// and the session cookie is re-set to it, so the function, which owns the
// response, sees the successor on the exchange and answers with the cookie
// already set. The old identifier keeps working for the renewal grace window
// (WithRenewalGrace, or session.DefaultRenewalGrace without renewal) and is
// reuse after it, which revokes the sign-in. The rotation happens whether or
// not the change then succeeds. One that cannot be written stores nothing,
// sets no cookie and runs no function: the request fails as a dependency
// failure and the old cookie keeps working. A function that writes its own
// cookies must not write the session cookie. WithoutSessionRotation
// (RotateOnPasswordChange) turns the rotation off: the change is then recorded
// on the session the request arrived on, which keeps its identifier, and no
// cookie is set.
//
// A POST to the chain's logout path always passes, so a caller owing a change
// can end the session; the path is the one EnableLogout configured, read when
// the chain is built, and nothing extra passes on a chain without logout.
// There is no option to refuse it: refusing logout protects nothing.
//
// The session manager is required and is the one the marker is cleared in: a
// gate that could not record the change would refuse the next request just the
// same, and the caller would have changed their password for nothing.
func EnablePasswordChangeGate(sessions *session.Sessions, opts ...PasswordChangeOption) Option {
	const option = "EnablePasswordChangeGate"

	return func(c *config) error {
		g := &passwordChangeGate{sessions: sessions, window: DefaultRecentAuthenticationWindow}

		for _, opt := range opts {
			if opt == nil {
				continue
			}
			if err := opt(g); err != nil {
				return err
			}
		}

		c.enable(option, func() error {
			if err := requireDep(option, "session manager", sessions); err != nil {
				return err
			}

			if err := g.checkGrantRevocation(c); err != nil {
				return err
			}

			if err := g.checkProof(c); err != nil {
				return err
			}

			return g.checkSessionRevocation()
		})

		c.useSessions(sessions)
		c.register(g, OrderPasswordChange)
		c.enableGate(policy.ChallengePasswordChange)

		return nil
	}
}

// WithPasswordChangeGrantRevocation revokes every application grant of the user,
// offline access included, each time the resolve endpoint runs, before the
// consumer's function writes the new password.
//
// Default: off. A password change keeps the user's grants, as no standard
// requires otherwise and surveyed providers do likewise; a consumer who treats a
// change as a sign of compromise opts in here.
//
// A revocation that fails fails the change: the function does not run, so the
// password stays as it was, and the error goes to the chain's handling, a 500 by
// default, so the caller can try again. Since the revocation comes first, one
// that succeeded stands even when the function then refuses the new password.
//
// It revokes through the chain's provider, so a chain without EnableOIDCProvider
// is refused with a configuration error, and so is one without
// WithPasswordChangeEndpoint, which has no change to revoke on.
func WithPasswordChangeGrantRevocation() PasswordChangeOption {
	return func(g *passwordChangeGate) error {
		g.revokeGrants = true

		return nil
	}
}

// WithoutPasswordChangeSessionRevocation keeps the user's other sessions
// alive after a password change through the resolve endpoint.
//
// Default: off. A successful change ends every other session of the user,
// keeping the session the request arrived with and its rotated successor.
//
// What it gives up: every other session outlives the change, including one
// signed in with the old password, perhaps by whoever made the change
// necessary. A consumer that wants to let the user choose turns the default
// off with this option and, in its own ChangePasswordFunc, after reading its
// own field from the request, calls session.Sessions.EndOtherSignIns with the
// exchange's session once the new password is written.
//
// That call is not quite what the default does. On a cookie chain that
// rotates at a password change, the exchange's session inside the function is
// already the rotated successor, so ending the other sign-ins with it also
// ends the session the request arrived with, at once: a request already in
// flight on the old cookie fails although it is inside its grace window. The
// default keeps that session for its window. With bearer or session-reference
// delivery, or with the rotation off (WithoutSessionRotation), the exchange's
// session is the arriving one and nothing is lost. A function that ends the
// other sessions while the default is still on does no harm: the change keeps
// the successor and succeeds.
//
// It applies to the resolve endpoint, so a gate without
// WithPasswordChangeEndpoint is refused with a configuration error.
func WithoutPasswordChangeSessionRevocation() PasswordChangeOption {
	return func(g *passwordChangeGate) error {
		g.keepOtherSessions = true

		return nil
	}
}

// DefaultPasswordChangeCurrentPasswordField is the form field, or JSON
// member, WithPasswordChangeCurrentPassword reads the current password from
// when it is given no name.
const DefaultPasswordChangeCurrentPasswordField = "current_password"

// WithPasswordChangeRecency replaces how recently a full session must have
// proved its user's identity to use the resolve endpoint.
//
// Default: DefaultRecentAuthenticationWindow, 15 minutes, the recency guard's
// own default, judged by its rule (session.AuthenticatedWithin) against the
// chain's clock: the window's end is admitted, a session with no recorded
// authentication time is never recent, and one whose time is ahead of the
// clock counts as just authenticated. A stale session is refused with a
// *ReauthenticationRequiredError (403) carrying the window, before the
// rotation, the grant revocation, the consumer's function and the end of the
// other sessions, so nothing changes; the client re-authenticates
// (EnableReauthentication) and tries again. A recovery-pending session is
// exempt: its authentication is the recovery it came from, which confines it
// and bounds its life. A session owing a password change is not: its user can
// sign in again, and that sign-in is recent.
//
// A window of zero or less is refused with a configuration error, and so is
// the option on a gate without WithPasswordChangeEndpoint, which has no
// endpoint to apply it to. There is no option to turn the check off: a
// consumer who wants a longer window gives a longer one.
func WithPasswordChangeRecency(window time.Duration) PasswordChangeOption {
	return func(g *passwordChangeGate) error {
		if window <= 0 {
			return newConfigError("WithPasswordChangeRecency needs a window above zero, got %s", window)
		}

		g.window = window
		g.windowGiven = true

		return nil
	}
}

// WithPasswordChangeCurrentPassword has the resolve endpoint check the user's
// current password before anything changes, read from the form field (or JSON
// member) named field, DefaultPasswordChangeCurrentPasswordField
// ("current_password") when none is given.
//
// Default: off. The endpoint then asks only for a recent authentication
// (WithPasswordChangeRecency). OWASP ASVS 5.0 requirement 6.2.3 asks for the
// current password at a password change, so a consumer who must conform turns
// this on or checks it in their own ChangePasswordFunc.
//
// The password is checked through the chain's form login, exactly as a login
// checks it: the password-login source guard, a verification slot, the
// pre-authentication phase and the account lockout, whose charge a wrong
// password keeps and every other outcome gives back. So the endpoint is no
// way around the lockout to test guesses at a password. It is checked for the
// session's own user, as the resolved caller names them, never for a username
// the request carries. It runs after the recency check and before the
// rotation, the grant revocation, the consumer's function and the end of the
// other sessions. A wrong password is refused with
// authenticate.ErrAuthenticationFailed (401) and recorded as a failed
// attempt; a locked account is refused as form login refuses it; a missing or
// empty password is ErrCredentialsMissing (400) and counts nothing; a body
// over form login's limit is ErrRequestTooLarge. A recovery-pending session is
// exempt: a user recovering an account does not know the password.
//
// Without EnableFormLogin on the chain there is nothing to check the password
// through, so the option is refused with a configuration error, as it is on a
// gate without WithPasswordChangeEndpoint, and when given an empty name or
// more than one.
func WithPasswordChangeCurrentPassword(field ...string) PasswordChangeOption {
	return func(g *passwordChangeGate) error {
		name := DefaultPasswordChangeCurrentPasswordField

		switch len(field) {
		case 0:
		case 1:
			name = field[0]
		default:
			return newConfigError("WithPasswordChangeCurrentPassword takes at most one field name, got %d", len(field))
		}

		if strings.TrimSpace(name) == "" {
			return newConfigError("WithPasswordChangeCurrentPassword was given an empty field name; omit it " +
				"to read " + DefaultPasswordChangeCurrentPasswordField)
		}

		g.currentField = name

		return nil
	}
}

// checkProof refuses the recency and current-password options on a gate with
// no endpoint to apply them to, and the current-password check on a chain
// without form login, which it checks the password through. It finds that
// form login.
func (g *passwordChangeGate) checkProof(c *config) error {
	if g.windowGiven && g.change == nil {
		return newConfigError("WithPasswordChangeRecency needs WithPasswordChangeEndpoint: " +
			"with no resolve endpoint there is no change to require a recent authentication for")
	}

	if g.currentField == "" {
		return nil
	}

	if g.change == nil {
		return newConfigError("WithPasswordChangeCurrentPassword needs WithPasswordChangeEndpoint: " +
			"with no resolve endpoint there is no change to check the current password for")
	}

	g.login = c.formLogin()
	if g.login == nil {
		return newConfigError("WithPasswordChangeCurrentPassword needs EnableFormLogin: the current " +
			"password is checked through the chain's password login, and this chain has none")
	}

	return nil
}

// checkSessionRevocation refuses WithoutPasswordChangeSessionRevocation on a
// gate with no change to keep the sessions through.
func (g *passwordChangeGate) checkSessionRevocation() error {
	if g.keepOtherSessions && g.change == nil {
		return newConfigError("WithoutPasswordChangeSessionRevocation needs WithPasswordChangeEndpoint: " +
			"with no resolve endpoint there is no change to keep the sessions through")
	}

	return nil
}

// checkGrantRevocation refuses WithPasswordChangeGrantRevocation on a chain where
// it could revoke nothing.
func (g *passwordChangeGate) checkGrantRevocation(c *config) error {
	switch {
	case !g.revokeGrants:
		return nil
	case g.change == nil:
		return newConfigError("WithPasswordChangeGrantRevocation needs WithPasswordChangeEndpoint: " +
			"with no resolve endpoint there is no change to revoke the grants on")
	case c.oidcProvider == nil:
		return newConfigError("WithPasswordChangeGrantRevocation needs EnableOIDCProvider: " +
			"with no provider on the chain there are no grants to revoke")
	}

	return nil
}

// WithPasswordChangeEndpoint answers POST requests on path with fn.
//
// Default: no endpoint at all, under which only a new login clears the
// challenge. The path is within the base path (WithBasePath), and the gate
// lets through the resolved path. Requests to path pass the gate, so the one endpoint a caller who
// owes a password change can reach is the one that resolves it; every other
// method on that path is gated like anything else.
//
// An empty path, or no function, is refused: either would be an endpoint that
// cannot answer, while the consumer believed their callers had a way out of
// the gate.
//
// When fn returns nil the password is taken as changed: the user's other
// sessions end (default; WithoutPasswordChangeSessionRevocation keeps them),
// and a chain with EnableSessionSignals raises credential_changed with kind
// "password"; see ChangePasswordFunc and EnablePasswordChangeGate. A function that refused the request must not return nil.
func WithPasswordChangeEndpoint(path string, fn ChangePasswordFunc) PasswordChangeOption {
	return func(g *passwordChangeGate) error {
		if err := checkEndpointPath("WithPasswordChangeEndpoint", path); err != nil {
			return err
		}

		if fn == nil {
			return newConfigError("WithPasswordChangeEndpoint was given no function to change "+
				"the password with for %q", path)
		}

		g.path.give("WithPasswordChangeEndpoint", path)
		g.change = fn

		return nil
	}
}

// endpoints declares the consumer's password change, which the gate answers
// only when it was given one (WithPasswordChangeEndpoint).
func (g *passwordChangeGate) endpoints() []Endpoint {
	if g.change == nil {
		return nil
	}

	return []Endpoint{
		declare("EnablePasswordChangeGate", "WithPasswordChangeEndpoint", OperationPasswordChange, g.path.at(),
			MatchExact, OtherMethodsPassThrough, RequiresSession, http.MethodPost),
	}
}

// resetBounded clears key in store, without reporting the clearing when
// unreported is true (see resetUnreported), under a context the caller cannot
// cancel and that ends after detach.WriteTimeout, so one store's clearing
// neither holds the request for ever nor spends the next store's budget.
func resetBounded(ctx context.Context, store policy.AttemptStore, key policy.AttemptKey, unreported bool) error {
	bounded, cancel := detach.Bounded(ctx, detach.WriteTimeout)
	defer cancel()

	if unreported {
		return resetUnreported(bounded, store, key)
	}

	return store.Reset(bounded, key.String())
}
