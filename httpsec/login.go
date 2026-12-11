package httpsec

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/hangup"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/logsample"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
)

//go:generate mockgen -destination=authenticator_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/authenticate Authenticator
//go:generate mockgen -destination=attemptstore_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/policy AttemptStore
//go:generate mockgen -destination=lockoutstore_mock_test.go -package=httpsec_test -typed -mock_names=Store=MockLockoutStore github.com/kartaladev/scrty/policy/lockout Store
//go:generate mockgen -destination=encoder_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/authenticate/password Encoder

// The conventions form login follows when the consumer names none. They are
// constants rather than bare literals so a consumer who wants to follow the
// convention elsewhere — a client, a test, a reverse proxy rule — names the
// same thing this package does.
const (
	// DefaultLoginPath is the path form login answers POST requests on.
	DefaultLoginPath = "/sign-in/password"

	// DefaultLoginUsernameParam is the form field, and JSON member, the
	// submitted identifier is read from.
	DefaultLoginUsernameParam = "username"

	// DefaultLoginPasswordParam is the form field, and JSON member, the
	// submitted password is read from.
	DefaultLoginPasswordParam = "password"

	// DefaultLoginBodyLimit is how many request body bytes a login may carry.
	// The endpoint is unauthenticated, so an unbounded read there is a
	// memory-exhaustion path that costs an attacker no credential at all.
	DefaultLoginBodyLimit int64 = 64 << 10
)

// passwordLoginFlow names the source guard form login and Basic share, its
// rate-limit buckets and its sampler keys. One flow for both endpoints means a
// source spraying passwords across the two spends one allowance, not two.
const passwordLoginFlow = "password-login"

// The flows an endpoint given a limiter of its own runs under, so its guard,
// log keys and IPv6 aggregate namespace ("<flow>-ipv6-aggregate") share
// nothing with the other endpoint's, whatever factory the chain builds from.
const (
	passwordLoginFormFlow  = "password-login-form"
	passwordLoginBasicFlow = "password-login-basic"
)

// The allowance a source gets for failed password logins before its attempts
// stop being evaluated. Fifty bounds one source to fifty accounts sprayed per
// window, and still leaves room for an office or carrier-grade NAT, where many
// users share one address and some of them mistype.
const (
	defaultPasswordLoginLimit  = 50
	defaultPasswordLoginWindow = 15 * time.Minute
)

// LoginResult is what a successful login produced, handed to whatever writes
// the response.
type LoginResult struct {
	// Token is the credential issued for the new session: an access token
	// from FormLoginDeps.Tokens, or, with EnableSessionBearer on, the
	// session's own identifier.
	Token string

	// Session is the session the login opened.
	Session *session.Session

	// TokenType is how Token is presented: TokenTypeDPoP when the login
	// carried a DPoP proof and Token is bound to its key, TokenTypeBearer
	// otherwise. A responder writes it as its token response's token_type.
	TokenType TokenType
}

// LoginResponder writes the response to a successful login.
//
// With none supplied, the library writes a JSON document carrying the access
// token, its token_type, an empty refresh token field and the session's idle
// expiry; a
// consumer replaces that whole response with WithLoginResponder.
//
// It is called instead of the downstream handler, because a login is the
// library's own endpoint and the application has no route behind it. An error
// it returns leaves the chain as the request's refusal.
type LoginResponder func(ex *Exchange, result LoginResult) error

// formLogin answers a login on its own path and passes everything else
// through.
type formLogin struct {
	authn    authenticate.Authenticator
	sessions *session.Sessions
	tokens   token.Generator
	attempts policy.AttemptStore

	// issue issues the login's credential as the chain's bearer mode decides,
	// handed over at assembly.
	issue credentialIssuer

	// deliver hands the credential out once the session is stored: as the
	// session cookie on a cookie chain, unchanged for the body otherwise.
	deliver credentialDelivery

	// engine and log are handed over once the chain exists, because an option
	// applied after EnableFormLogin may still replace either.
	engine *policy.Engine
	log    *slog.Logger

	// enrolmentLifetime is how long a session the login tail marks for an
	// enrolment challenge may live, handed over by wire.
	enrolmentLifetime time.Duration

	// enforced holds the challenge kinds something on the chain enforces,
	// handed over by wire; a raised kind outside it refuses the request.
	enforced map[policy.ChallengeKind]bool

	// challengeMethods looks up the methods a raised challenge offers
	// (Chain.challengeMethods), before the login's session is created.
	challengeMethods challengeMethodsFunc

	// cancelHeld cancels the user's held account recoveries at login, set at
	// assembly when the chain's recovery may hold one, and nil otherwise.
	cancelHeld heldRecoveryCanceller

	// csrfToken is whether the sign-ins this first factor makes carry a CSRF
	// token, decided when the chain is built (config.wireCSRF).
	csrfToken bool

	// limiter is the consumer's own (WithLoginLimiter), and nil means the
	// password-login limiter the chain shares with Basic.
	limiter ratelimit.Limiter

	// guard is the password-login source guard, settled at assembly
	// (wirePasswordLogin), and sampler the chain's, handed over by wire.
	guard   sourceGuard
	sampler *refusalSampler

	// flow is the flow guard was built under, so the records the seam writes
	// name the limiter that is answering: the shared passwordLoginFlow, or
	// the endpoint's own.
	flow string

	// discloseLocks is the chain's WithLockDisclosure, settled at assembly.
	discloseLocks bool

	// discloseInactive is the chain's WithInactiveDisclosure, settled at
	// assembly.
	discloseInactive bool

	now func() time.Time

	// path is the endpoint's path: where the options placed it, and where it
	// answers under the base path once resolved.
	path          endpointPath
	usernameParam string
	passwordParam string
	bodyLimit     int64
	respond       LoginResponder

	// respondSet is whether the consumer replaced respond
	// (WithLoginResponder); without it a cookie chain answers a sign-in
	// itself (signInResponder).
	respondSet bool

	// lifetime chooses the session's absolute lifetime, and nil keeps the
	// manager's absolute timeout.
	lifetime func(*Exchange, LoginFields) time.Duration

	// rehash stores an upgraded password hash, and nil upgrades nothing.
	rehash RehashFunc

	// automation is the automation-challenge gate when it was selected for
	// form login, settled at assembly, and nil otherwise.
	automation *challengeGate
}

// wire takes the settings the chain resolved. It runs once, after every option
// has been applied, so a logger or an engine wired after EnableFormLogin is
// still the one this interceptor uses.
func (l *formLogin) wire(c *Chain) {
	l.engine = c.engine
	l.log = c.logger
	l.enrolmentLifetime = c.enrolmentLifetime
	l.enforced = c.enforced
	l.challengeMethods = c.challengeMethods
	l.sampler = c.sampler
}

// flushRefusalLogs reports what the source guard and the authenticator are
// holding back; an authenticator that keeps no refusal logs of its own has
// nothing to report. The authenticator may be a consumer's, whose flush can
// fail, so its error is returned for Chain.FlushRefusalLogs to join.
func (l *formLogin) flushRefusalLogs() error {
	if l.guard != nil {
		l.guard.Flush()
	}

	if f, ok := l.authn.(logsample.Flusher); ok {
		return f.FlushRefusalLogs()
	}

	return nil
}

// wirePasswordLogin settles the password-login source guard of form login and
// Basic against the assembled configuration, once every option has been
// applied.
//
// The default guard is built once, from the chain's factory, and handed to
// every endpoint that was not given a limiter of its own, so form login and
// Basic spend one allowance between them. An endpoint given its own limiter
// gets a guard over that limiter under a flow of its own (passwordLoginFormFlow
// or passwordLoginBasicFlow), so its guard and IPv6 aggregate share nothing
// with the other endpoint's, and a factory that refuses one namespace with two
// policies is never asked for both. No default is built when no endpoint needs
// it, so the factory is not asked for a limiter nothing would use.
func (c *config) wirePasswordLogin() error {
	var shared sourceGuard

	guardFor := func(option, ownFlow string, own ratelimit.Limiter) (sourceGuard, string, error) {
		if own != nil {
			g, err := c.resolveSourceGuard(option, ownFlow, own,
				defaultPasswordLoginLimit, defaultPasswordLoginWindow, c.refusalInterval)

			return g, ownFlow, err
		}

		if shared == nil {
			g, err := c.resolveSourceGuard(option, passwordLoginFlow, nil,
				defaultPasswordLoginLimit, defaultPasswordLoginWindow, c.refusalInterval)
			if err != nil {
				return nil, passwordLoginFlow, err
			}

			shared = g
		}

		return shared, passwordLoginFlow, nil
	}

	if err := eachInterceptor(c, func(l *formLogin) error {
		l.discloseLocks = c.discloseLocks
		l.discloseInactive = c.discloseInactive
		c.warnWithoutDecoy("EnableFormLogin", l.authn)

		g, flow, err := guardFor("EnableFormLogin", passwordLoginFormFlow, l.limiter)
		l.guard, l.flow = g, flow

		return err
	}); err != nil {
		return err
	}

	return eachInterceptor(c, func(b *basicAuth) error {
		b.discloseLocks = c.discloseLocks
		b.discloseInactive = c.discloseInactive
		c.warnWithoutDecoy("EnableBasicAuth", b.authn)

		g, flow, err := guardFor("EnableBasicAuth", passwordLoginBasicFlow, b.limiter)
		b.guard, b.flow = g, flow

		return err
	})
}

// msgNoDecoy is the warning an endpoint whose lock refusals cannot cost the
// same password work as a wrong password is built with.
const msgNoDecoy = "httpsec: lock refusals may be told apart from wrong passwords by their timing, " +
	"because the login authenticator offers no decoy verification"

// warnWithoutDecoy writes msgNoDecoy, once for the endpoint option names,
// when locks are concealed and authn cannot spend a decoy (offersDecoy).
//
// The response to a lock then reads as a wrong password in its status and
// headers, but returns sooner than a password check would, which still tells
// a patient prober the account exists. It is a warning and not a
// configuration error: the authenticator is the consumer's, and one that
// cannot be made to spend the work is still better concealed than disclosed.
func (c *config) warnWithoutDecoy(option string, authn authenticate.Authenticator) {
	if c.discloseLocks {
		return
	}

	if offersDecoy(authn) {
		return
	}

	c.logger.Warn(msgNoDecoy, slog.String("option", option))
}

// offersDecoy reports whether authn may spend a decoy verification: it is an
// authenticate.DecoyVerifier and, if it can also say whether any of its own
// delegates offers one, as authenticate.FirstOf can, it says so. A FirstOf is
// always a DecoyVerifier, so the type alone does not tell.
func offersDecoy(authn authenticate.Authenticator) bool {
	if _, ok := authn.(authenticate.DecoyVerifier); !ok {
		return false
	}

	if o, ok := authn.(interface{ OffersDecoy() bool }); ok {
		return o.OffersDecoy()
	}

	return true
}

// refuseLocked answers a pre-authentication lock.
//
// Unless the consumer chose to disclose locks, it spends the same password
// work a real check would and refuses as a failed authentication, so neither
// the status nor the timing says the account exists and is locked. The lock
// stays reachable through errors.Is for the consumer's own handler. The
// decoy's verdict is never read: it verifies against a reference hash, not
// the account's, and says nothing.
func refuseLocked(
	ctx context.Context,
	authn authenticate.Authenticator,
	disclose bool,
	creds identity.Credentials,
	reason error,
) error {
	if disclose {
		return reason
	}

	if v, ok := authn.(authenticate.DecoyVerifier); ok {
		_ = v.VerifyDecoy(ctx, creds)
	}

	return errors.Join(authenticate.ErrAuthenticationFailed, reason)
}

// Intercept answers a login on the configured path and passes everything else
// through untouched.
func (l *formLogin) Intercept(ex *Exchange, next Next) error {
	if ex.Request.Method() != http.MethodPost || ex.Request.Path() != l.path.at() {
		return next(ex)
	}

	username, password, fields, err := l.bind(ex.Context(), ex.Request)
	if err != nil {
		return err
	}

	ctx := ex.Context()
	now := l.now()

	// The proof is judged before the password, so a bad one is refused as a
	// malformed request is, counted nowhere, and never as a failed password:
	// it cannot lock the account. With DPoP required, a login without one is
	// refused before any account is looked up.
	binding, err := l.deliver.sessionBinding(ex)
	if err != nil {
		return err
	}

	verifyCtx, upgrade := requestRehash(ctx, l.rehash)

	// Ends the handle on every outcome, after any Result, so the presented
	// password does not outlive the request.
	defer upgrade.Discard()

	// at is the attempt as the lockout judged it (see judgePassword): the
	// keys a success clears, and the username the login goes on with.
	auth, at, err := l.attemptPasswordAs(verifyCtx, ex.Request.ClientIP(), username, password, now,
		func(ctx context.Context) {
			emitEvent(ctx, userEvent(event.AuthnLoginFail, event.OutcomeFailure, "", factor.Password))
		},
		func(ctx context.Context, src ratelimit.Source) error {
			return l.automation.ask(ctx, ex.Request, challengeQuery{
				flow:       ChallengeFlowFormLogin,
				source:     l.guard,
				clientIP:   ex.Request.ClientIP(),
				identifier: username,
				attempts:   l.attempts,
				charge:     func() { recordSourceFailure(ctx, l.guard, src) },
			})
		})
	if err != nil {
		return answerBusy(ex, err)
	}

	// Read before the failures are cleared, and only on a request a sink
	// watches: it decides nothing, and names the success's event.
	afterFailures := l.hadRecentFailures(ctx, at.key, now)

	// Only a login that named a principal supersedes the failures: one the
	// tail is about to refuse for want of one proved no one.
	if auth != nil && auth.Principal != nil {
		// The identifier as typed carries failures of its own when it is not
		// the account's key (see verifyPassword), cleared with the account's
		// and, like them, reported once: under the account.
		resetAttempt(ctx, l.log, l.attempts, at)
	}

	// A provider that answers neither an authentication nor an error has
	// named no principal, which the login tail refuses as it does any other.
	if auth == nil {
		auth = &authenticate.Authentication{}
	}

	ex.Authentication = auth

	var create []session.CreateOption

	if l.lifetime != nil {
		if d := l.lifetime(ex, fields); d > 0 {
			create = append(create, session.WithAbsoluteLifetime(d))
		}
	}

	tok, err := completeLogin(ex, loginTailDeps{
		engine:            l.engine,
		sessions:          l.sessions,
		tokens:            l.tokens,
		issue:             l.issue,
		deliver:           l.deliver,
		enrolmentLifetime: l.enrolmentLifetime,
		enforced:          l.enforced,
		log:               l.log,
		sampler:           l.sampler,
		now:               l.now,
		challengeMethods:  l.challengeMethods,
		cancelHeld:        l.cancelHeld,
		csrfToken:         l.csrfToken,
		binding:           binding,
		afterFailures:     afterFailures,
	}, postAuthenticationInput(
		auth.Principal, factor.Password, at.in.Username, auth.PasswordChangedAt, now), create...)

	// The password verified, so a login that is answered, or is challenged for a
	// second factor the user can still present, upgrades an outdated hash. Any
	// other refusal does not: the request was not accepted.
	if err == nil || isChallenge(err) {
		runRehash(ctx, l.log, l.rehash, upgrade)
	}

	if err != nil {
		return err
	}

	// A login is answered here, not by the application's handler: the handler
	// behind the chain serves the application, and there is no application
	// route for the library's own endpoint.
	return l.respond(ex, LoginResult{Token: tok, Session: ex.Session, TokenType: tokenTypeOf(ex.Session)})
}

// attemptPassword is the password order a login and a password re-proof both
// run, so neither can drift from the other: the password-login source guard,
// the pre-authentication phase, then the password check (see
// authenticatePassword), with the source charged for what it spent. It does
// not clear the user's recorded failures: what counts as a success is the
// caller's to decide, and a re-proof first confirms the proved account is the
// session's own.
//
// The source is checked once the caller has read the credentials, so a
// malformed request spends nothing, and before the pre-authentication phase,
// so a throttled source costs neither a policy evaluation nor a password
// check.
//
// A source hammering a locked account spends its own allowance, so a lock is
// charged to it. Any other pre-authentication refusal, a policy deny or an
// unenforced challenge, is not. Every refused password check is charged, an
// unavailable user store and a load the client's own hang-up ended included:
// verifyPassword recorded nothing for the username then, and the source still
// pays for the password work it spent, so an outage or a client timing its
// hang-ups cannot spend work no throttle bounds.
func (l *formLogin) attemptPassword(
	ctx context.Context,
	clientIP, username string,
	password []byte,
	now time.Time,
	refused func(ctx context.Context),
	challenge func(ctx context.Context, src ratelimit.Source) error,
) (*authenticate.Authentication, error) {
	auth, _, err := l.attemptPasswordAs(ctx, clientIP, username, password, now, refused, challenge)

	return auth, err
}

// attemptPasswordAs is attemptPassword, also returning the attempt as it was
// judged (see judgePassword), so a login clears its failures under the same
// keys.
//
// The automation challenge, like the source guard, runs before the identifier
// is resolved, so nothing about the account is read for a request either
// refuses. It reads failures under the identifier as typed, which is why a
// refused password is recorded under that identifier too whenever it differs
// from the account's key (see verifyPassword): otherwise a registered email
// would never raise the challenge while an unknown one would.
func (l *formLogin) attemptPasswordAs(
	ctx context.Context,
	clientIP, username string,
	password []byte,
	now time.Time,
	refused func(ctx context.Context),
	challenge func(ctx context.Context, src ratelimit.Source) error,
) (*authenticate.Authentication, passwordAttempt, error) {
	src, err := sourceThrottled(ctx, l.guard, clientIP, l.flow, l.sampler, l.log, now)
	if err != nil {
		return nil, passwordAttempt{}, err
	}

	if challenge != nil {
		if err := challenge(ctx, src); err != nil {
			return nil, passwordAttempt{}, err
		}
	}

	// After the source check and the challenge, so a request either refuses
	// holds no slot, and before the identifier is resolved, so busy is
	// decided before anything about the account is read. Held until the
	// judgement returns; the session work and the rehash that follow hold
	// none.
	held, release, err := acquireVerification(ctx, l.authn, l.busyDeps(now))
	if err != nil {
		return nil, passwordAttempt{}, err
	}
	defer release()

	return l.judgePassword(held, username, password, now, release, func() {
		recordSourceFailure(ctx, l.guard, src)
	}, refused)
}

// authenticatePassword judges a password the way a login does: the
// pre-authentication phase (preAuthenticate), then the password check
// (verifyPassword). Account recovery's password proof runs them through here,
// and login and re-proof through attemptPassword, which shares the same
// judgement (judgePassword), so none can drift from the others.
//
// The pre-authentication phase runs before the credential is checked, so a
// locked account is refused without its password ever being tested. Testing
// it first would make the refusal an oracle: a locked account would answer
// differently for a right guess than for a wrong one. A lock is refused as
// login refuses it (refuseLocked): concealed behind a decoy by default, the
// lock alone when the consumer discloses locks. A credential the
// authenticator refuses is recorded as a failed attempt; a user store that
// could not answer (authenticate.ErrUnavailable), and a load the request's own
// context ended, are returned as they are and recorded as nothing for the
// username. Clearing the failures a success supersedes is left to the caller,
// because only a login is a success in that sense.
//
// There is no source check or source charge here. The login endpoint and
// re-proof check the password-login guard through attemptPassword, and
// account recovery guards its own endpoint by source.
func (l *formLogin) authenticatePassword(
	ctx context.Context,
	username string,
	password []byte,
	now time.Time,
) (*authenticate.Authentication, error) {
	auth, _, err := l.judgePassword(ctx, username, password, now, func() {}, func() {}, nil)

	return auth, err
}

// judgePassword is the pre-authentication phase, a lock refused as a login
// refuses it, the lockout's charge (chargeAttempt), then the password check,
// calling chargeSource for a lock and for every refused password check, and
// for nothing else.
//
// refused, when not nil, is called for a lock and for a credential the
// authenticator refused, and never for a user store that could not answer or
// a load the request's own hang-up ended: it is where the caller reports the
// refusal it decided (security events), and a dependency failure or a hang-up
// decided nothing.
//
// The identifier is resolved first (resolveIdentifier), and everything the
// lockout sees is keyed on the result, which is returned: the
// pre-authentication phase judges its input, and a refused password is
// recorded under the key derived once from that same input. The
// authenticator is still asked about the identifier as typed, carrying the
// resolution so it does not load the user again. A resolution that fails is
// refused (refuseUnresolved) before the pre-authentication phase and without
// asking the authenticator, charged to the source like an outage, and reported
// to refused never: it decided nothing.
//
// With an attempt store that offers the lockout's charge (lockout.Charger, as
// the lockout policy's view does), the failure is charged once the
// pre-authentication phase lets the attempt through and before the password
// is checked, so that of the attempts racing for one identifier when its wait
// lapses exactly one has its password checked. A charge the lockout refuses is
// refused as a lock is, without a password check. A charge the store could not
// take is denied (policy.ErrDenied) with no password checked and nothing
// charged to the source. The charge is then settled by what the check decided
// (attemptCharge): a password judged wrong fails it, and nothing else does;
// every other outcome refunds it, a success included (a right password is no
// failure, whether or not the caller then clears the identifier's failures), a
// dependency failure, a caller that ended its request before the check, and a
// panic.
// Without a charge, a refused password is recorded after the check
// (recordFailure).
func (l *formLogin) judgePassword(
	ctx context.Context,
	username string,
	password []byte,
	now time.Time,
	release func(),
	chargeSource func(),
	refused func(ctx context.Context),
) (*authenticate.Authentication, passwordAttempt, error) {
	ctx, at, err := resolveIdentifier(ctx, l.authn, username, now)
	if err != nil {
		chargeSource()

		return nil, at, refuseUnresolved(ctx, unresolvedDeps{
			authn: l.authn, log: l.log, sampler: l.sampler, flow: l.flow, now: now,
		}, identity.NewUsernamePassword(username, password), err)
	}

	locked := func(reason error) error {
		chargeSource()
		reportRefused(ctx, refused)

		return refuseLocked(ctx, l.authn, l.discloseLocks, identity.NewUsernamePassword(username, password), reason)
	}

	if err := l.preAuthenticate(ctx, at); err != nil {
		if !errors.Is(err, lockout.ErrAccountLocked) {
			return nil, at, err
		}

		return nil, at, locked(err)
	}

	charge, err := chargeAttempt(ctx, l.log, l.attempts, at)
	if err != nil {
		if !errors.Is(err, lockout.ErrAccountLocked) {
			return nil, at, err
		}

		return nil, at, locked(err)
	}
	defer charge.refundUnsettled(ctx, l.log)

	// A caller that left once its charge was taken has nothing judged: the
	// charge is refunded and no password is compared. The source still pays,
	// as for any load its hang-up ended, so hang-ups timed against the charge
	// are throttled like any other.
	if charge.active() && ctx.Err() != nil {
		chargeSource()

		return nil, at, resolveEndedByCaller(ctx)
	}

	auth, err := l.verifyPassword(ctx, at, password, now, charge)

	// The slot is given back once the authenticator has answered: settling
	// the charge (Fail may take up to a minute against a slow store, and the
	// deferred refund) holds none, as at Basic.
	release()

	if err != nil {
		chargeSource()

		if !credentialRefused(ctx, err) {
			return nil, at, discloseInactive(l.discloseInactive, err)
		}

		reportRefused(ctx, refused)

		if held := charge.fail(ctx, l.log, factor.Password); held != nil {
			return nil, at, refuseHeld(l.discloseLocks, err, held)
		}

		return nil, at, discloseInactive(l.discloseInactive, err)
	}

	return auth, at, nil
}

// passwordAttempt is one password attempt as the lockout sees it: the
// pre-authentication input its identifier resolved to, the attempt key derived
// once from that input, and the identifier as typed.
//
// The key is derived from in, the very input the pre-authentication phase
// evaluates (policy.Input.AttemptKey), and every failure the attempt records
// and every clearing a success makes goes through it, so a failure is recorded
// under the key it was judged under. It is never recomputed from a string.
type passwordAttempt struct {
	// in is the pre-authentication input: Username is the resolved account's
	// username, or the identifier as resolution left it, and Account the
	// resolved user's identifier, empty when it resolved to none.
	in policy.Input
	// key is in.AttemptKey(): the account's key when an account was resolved,
	// else the identifier key of in.Username. It is never the zero key.
	key policy.AttemptKey
	// identifier is the identifier as typed, which the authenticator is asked
	// about.
	identifier string
	// typed is the identifier key of identifier, which the automation
	// challenge reads. It equals key when the identifier resolved to no
	// account and was not rewritten.
	typed policy.AttemptKey
}

// newPasswordAttempt is the attempt for identifier, typed as presented, that
// resolved to username and account (empty when it named none), at now.
func newPasswordAttempt(typed, username string, account identity.UserID, now time.Time) passwordAttempt {
	in := policy.Input{Username: username, Account: account, Now: now}

	return passwordAttempt{in: in, key: in.AttemptKey(), identifier: typed, typed: policy.IdentifierKey(typed)}
}

// resolveIdentifier resolves identifier to the attempt the lockout judges,
// through the identifier resolver authn exposes
// (authenticate.IdentifierResolver), with or without login by email, and
// returns ctx carrying the resolution for authn to authenticate without
// loading the user again.
//
// A resolution naming a user (Details with a non-empty ID) is keyed on that
// user's account key, with the resolved Key as the username; one naming no
// user is keyed on its Key, or on the identifier as typed when Key is empty. A
// Details with an empty ID names no account, so it is keyed as no user: never
// the zero key.
//
// An authn exposing no resolver cannot be resolved before the
// pre-authentication phase: identifier is keyed as typed, and ctx is returned
// as it is. A consumer's own authenticator wrapping scrty's provider keeps
// identifier keying unless it forwards IdentifierResolver.
//
// A resolution that failed returns its error, with the attempt keyed on the
// identifier as typed and ctx as it was given. The caller refuses it
// (refuseUnresolved) and never asks authn, and records nothing: the account
// the identifier names is unknown, so its lock and holds cannot be judged, and
// authenticating anyway would let a failing resolver bypass them.
func resolveIdentifier(
	ctx context.Context,
	authn authenticate.Authenticator,
	identifier string,
	now time.Time,
) (context.Context, passwordAttempt, error) {
	r, ok := identifierResolverOf(authn)
	if !ok {
		return ctx, newPasswordAttempt(identifier, identifier, "", now), nil
	}

	resolved, err := r.ResolveIdentifier(ctx, identifier)
	if err != nil {
		return ctx, newPasswordAttempt(identifier, identifier, "", now), err
	}

	username := resolved.Key
	if username == "" {
		username = identifier
	}

	var account identity.UserID
	if resolved.Details != nil {
		account = resolved.Details.ID
	}

	return authenticate.WithResolved(ctx, resolved), newPasswordAttempt(identifier, username, account, now), nil
}

// identifierResolverOf is the identifier resolver authn exposes
// (authenticate.IdentifierResolver), and false when it exposes none or a nil
// one. It is the one decision of whether a password login keys the lockout on
// the account (a resolver) or on the identifier as typed (none), so whatever
// clears a login's failures judges the same key the login judged.
func identifierResolverOf(authn authenticate.Authenticator) (authenticate.IdentifierResolver, bool) {
	r, ok := authn.(authenticate.IdentifierResolver)
	if !ok || nilcheck.IsNil(r) {
		return nil, false
	}

	return r, true
}

// unresolvedDeps is what refuseUnresolved needs from the endpoint refusing:
// its authenticator, for the decoy, and where and how it records the refusal.
type unresolvedDeps struct {
	authn   authenticate.Authenticator
	log     *slog.Logger
	sampler *refusalSampler
	flow    string
	now     time.Time
}

// refuseUnresolved is the refusal of an identifier whose resolution failed with
// err, for the credentials presented.
//
// The outcome is the one the authenticator would have given for the same load
// failure, after the same password work, so the response says no more than an
// unknown username's outage does:
//
//   - a resolution the request's own context ended is the uniform failure
//     joined with that context's error and, when it differs, its cause, as a
//     user load the caller ended is: no password was compared;
//   - anything else, scrty's ErrUnavailable or a consumer's own error, is a
//     bare authenticate.ErrUnavailable: the resolver's text, which may quote
//     the identifier or a row, stays out of the refusal and of the record.
//
// The password work is one decoy verification, when the authenticator offers
// one (authenticate.DecoyVerifier), which is what scrty's provider spends on a
// lookup it could not finish. Nothing is recorded against any identifier: no
// credential was judged. The refusal is logged, sampled per flow, with a fixed
// reason and the error's type, never the identifier or the error's text.
func refuseUnresolved(ctx context.Context, d unresolvedDeps, creds identity.Credentials, err error) error {
	// The resolver may be the consumer's, and so is its error: one whose chain
	// cannot be walked is recorded once and read as the outage it stands for.
	err = porterr.SanitizeTo(ctx, d.log, err, authenticate.ErrUnavailable)

	if v, ok := d.authn.(authenticate.DecoyVerifier); ok {
		// Deliberately unread: the verification is the point, not its verdict.
		_ = v.VerifyDecoy(ctx, creds)
	}

	if hangup.ByCaller(ctx, err) {
		logSampled(ctx, d.sampler, d.log, slog.LevelDebug, d.now,
			d.flow+sampleKeySeparator+reasonResolveCallerEnded, msgResolveCallerEnded,
			append([]slog.Attr{slog.String("flow", d.flow)},
				diag.Failure(reasonResolveCallerEnded, err)...)...)

		return resolveEndedByCaller(ctx)
	}

	logSampled(ctx, d.sampler, d.log, slog.LevelError, d.now,
		d.flow+sampleKeySeparator+reasonResolveUnavailable, msgResolveUnavailable,
		append([]slog.Attr{slog.String("flow", d.flow)},
			diag.Failure(reasonResolveUnavailable, err)...)...)

	return authenticate.ErrUnavailable
}

// resolveEndedByCaller is the refusal of a resolution the request's own
// context ended: the uniform failure joined with the context's error and, when
// it differs, its cause, the shape loadEndedByCaller recognises.
func resolveEndedByCaller(ctx context.Context) error {
	ctxErr := ctx.Err()
	errs := []error{authenticate.ErrAuthenticationFailed, ctxErr}

	// The cause is read under the bounded walk, and one the walk gives up on
	// is left out, as it may hang or panic whoever reads the error next.
	if matched, abort := detach.CauseWalk(ctx, ctxErr); !matched && abort == nil {
		errs = append(errs, context.Cause(ctx))
	}

	return errors.Join(errs...)
}

// The reasons and records of a resolution refused by refuseUnresolved. The
// messages are constants: the refusal they accompany says nothing about the
// cause, so the record is where an operator learns of it.
const (
	reasonResolveUnavailable = "resolve-unavailable"
	reasonResolveCallerEnded = "resolve-caller-ended"

	msgResolveUnavailable = "httpsec: the login identifier could not be resolved"
	msgResolveCallerEnded = "httpsec: the caller left while the login identifier was resolved"
)

// The reasons and records of a password attempt refused because no
// verification slot freed in time (refuseBusy). The messages are constants:
// the refusal says nothing about the account, and neither does its record.
const (
	reasonVerificationBusy        = "verification_busy"
	reasonVerificationCallerEnded = "verification_caller_ended"
	reasonVerificationBusyLate    = "verification_busy_late"

	msgVerificationBusy        = "httpsec: refusing a password attempt, every verification slot stayed busy"
	msgVerificationCallerEnded = "httpsec: the caller left while waiting for a password verification slot"
	msgVerificationBusyLate    = "httpsec: the authenticator reported busy after the account was judged; answered as an outage"
)

// retryAfterBusy is the Retry-After a busy refusal is answered with, in
// seconds: a slot frees within one derivation, and one second is the least
// the header can say.
const retryAfterBusy = "1"

// busyDeps is where an endpoint records a busy refusal.
type busyDeps struct {
	log     *slog.Logger
	sampler *refusalSampler
	flow    string
	now     time.Time
}

// busyDeps is the form login's busyDeps, at now.
func (l *formLogin) busyDeps(now time.Time) busyDeps {
	return busyDeps{log: l.log, sampler: l.sampler, flow: l.flow, now: now}
}

// acquireVerification takes a verification slot of authn, when authn offers
// them (authenticate.VerificationSlots), and returns ctx marked as holding it
// and its release, which may be called any number of times and releases the
// slot once. An authn offering none is let through with ctx unchanged and a
// release that does nothing: its derivations are unbounded, or bounded
// inside it, and it cannot be answered busy.
//
// A slot that could not be taken is refused (refuseBusy) with an error
// matching authenticate.ErrVerificationBusy. The port may be the consumer's:
// an error that cannot be walked, or one that is not the busy error, is
// refused as the bare busy error, so a failing acquisition never lets the
// attempt through unbounded and its text never reaches the client.
func acquireVerification(
	ctx context.Context,
	authn authenticate.Authenticator,
	d busyDeps,
) (context.Context, func(), error) {
	slots, ok := authn.(authenticate.VerificationSlots)
	if !ok || nilcheck.IsNil(slots) {
		return ctx, func() {}, nil
	}

	held, release, err := slots.AcquireVerification(ctx)
	if err != nil {
		if release != nil {
			release()
		}

		err = porterr.SanitizeTo(ctx, d.log, err, authenticate.ErrVerificationBusy)
		if !errors.Is(err, authenticate.ErrVerificationBusy) {
			err = authenticate.ErrVerificationBusy
		}

		return ctx, func() {}, refuseBusy(ctx, d, err)
	}

	if held == nil {
		held = ctx
	}

	if release == nil {
		return held, func() {}, nil
	}

	// The port may be the consumer's, and its release may not be
	// idempotent: the flows release once the judgement returns and again on
	// their deferred exit, and a second call could return another holder's
	// slot.
	return held, sync.OnceFunc(release), nil
}

// refuseBusy records err, a password attempt refused because no verification
// slot freed in time, and returns it.
//
// It is logged through the endpoint's sampler under the busy reason, at warn:
// an operator who sees it often sizes the slots up. A caller that hung up
// while it waited (hangup.ByCaller) is the caller's own doing, and is logged
// as that at debug instead, so client disconnections do not read as a lack
// of capacity. Neither record names the account.
//
// The refusal carries the busy error's fixed text, with err beneath it, so a
// consumer authenticator's own busy error, whose text may name its pool or
// the account, reaches no client while staying reachable by identity.
func refuseBusy(ctx context.Context, d busyDeps, err error) error {
	err = diag.Wrap(err, authenticate.ErrVerificationBusy.Error(), authenticate.ErrVerificationBusy) //nolint:forbidigo // the library's own sentinel text, not the dependency's

	if hangup.ByCaller(ctx, err) {
		logSampled(ctx, d.sampler, d.log, slog.LevelDebug, d.now,
			d.flow+sampleKeySeparator+reasonVerificationCallerEnded, msgVerificationCallerEnded,
			append([]slog.Attr{slog.String("flow", d.flow)},
				diag.Failure(reasonVerificationCallerEnded, err)...)...)

		return err
	}

	logSampled(ctx, d.sampler, d.log, slog.LevelWarn, d.now,
		d.flow+sampleKeySeparator+reasonVerificationBusy, msgVerificationBusy,
		append([]slog.Attr{slog.String("flow", d.flow)},
			diag.Failure(reasonVerificationBusy, err)...)...)

	return err
}

// answerBusy sets Retry-After on a busy refusal (verificationBusy) before it
// leaves the chain, so whatever renders it, the default handler, a
// consumer's or a problem document, keeps the hint. An error that is also an
// outage gets none: it is answered as the outage. It returns err unchanged.
func answerBusy(ex *Exchange, err error) error {
	if verificationBusy(err) {
		ex.Writer.SetHeader("Retry-After", retryAfterBusy)
	}

	return err
}

// verificationBusy reports whether err is a busy refusal: it matches
// authenticate.ErrVerificationBusy and not authenticate.ErrUnavailable. An
// error that matches both is the outage, as the status table answers it
// (StatusForError), so it is charged, answered and logged as one.
func verificationBusy(err error) bool {
	return errors.Is(err, authenticate.ErrVerificationBusy) && !errors.Is(err, authenticate.ErrUnavailable)
}

// lateBusyAsOutage returns err, the error of an authenticator asked after the
// account was resolved and judged, with a busy refusal (verificationBusy)
// replaced by a bare authenticate.ErrUnavailable, and anything else as it is.
//
// Only the chain's own acquisition, made before anything account-specific
// runs (acquireVerification), may answer busy. A consumer's authenticator that
// reports busy after the lock was judged would otherwise answer an unlocked
// account 503 and a concealed locked one 401, telling them apart; it stands
// for a check that could not judge the password, which is what an outage is,
// so it is answered, charged and recorded as one. Its error is logged, sampled
// per flow, by its type and never its text, at debug when the caller hung up.
func lateBusyAsOutage(ctx context.Context, d busyDeps, err error) error {
	if !verificationBusy(err) {
		return err
	}

	level := slog.LevelWarn
	if hangup.ByCaller(ctx, err) {
		level = slog.LevelDebug
	}

	logSampled(ctx, d.sampler, d.log, level, d.now,
		d.flow+sampleKeySeparator+reasonVerificationBusyLate, msgVerificationBusyLate,
		append([]slog.Attr{slog.String("flow", d.flow)},
			diag.Failure(reasonVerificationBusyLate, err)...)...)

	return authenticate.ErrUnavailable
}

// preAuthenticate is the pre-authentication phase's refusal of the attempt at,
// or nil when the phase lets the password be checked.
func (l *formLogin) preAuthenticate(ctx context.Context, at passwordAttempt) error {
	return refusePreAuthentication(evaluatePreAuthentication(ctx, l.engine, at), l.enforced)
}

// evaluatePreAuthentication evaluates the pre-authentication phase on a copy
// of at's input, so a policy that writes to the input it is given cannot move
// the key at's failures are recorded under.
func evaluatePreAuthentication(ctx context.Context, engine *policy.Engine, at passwordAttempt) policy.Decision {
	in := at.in

	return evaluatePhase(ctx, engine, policy.PreAuthentication, &in)
}

// verifyPassword checks the password presented for the identifier as typed,
// recording a refused one as a failed attempt against the account, under the
// attempt's key (see judgePassword), and also under the identifier as typed
// (recordFailure). Lockout judges key alone; the second record is what
// the automation challenge reads (see attemptPasswordAs), so a registered
// email accrues failures under itself exactly as an unknown one does. With
// scrty's provider an identifier that resolved to a different key is no
// account's username, since a username is always looked up first, so the
// second record locks no one, and it is written unreported
// (recordUnreported), so one account's lock is reported once.
//
// A user store that could not answer (authenticate.ErrUnavailable), and a
// consumer authenticator that reports busy (lateBusyAsOutage), are returned
// as an outage and recorded as nothing against the account: no credential was
// judged, and counting it would let an outage lock or hold accounts whose
// owners typed the right password. Nor is a load the request's own context
// ended (see loadEndedByCaller) recorded against the account: no password was
// compared, and recording it would let client timeouts in front of a slow
// store hold an account. Both are returned as they are, for the caller to
// charge to the source.
//
// With an active charge (chargeAttempt), a refused password records nothing
// here: judgePassword settles the charge, failing it for a refused password
// (attemptCharge.fail) once the verification slot is released.
func (l *formLogin) verifyPassword(
	ctx context.Context,
	at passwordAttempt,
	password []byte,
	now time.Time,
	charge *attemptCharge,
) (*authenticate.Authentication, error) {
	auth, err := l.authn.Authenticate(ctx, identity.NewUsernamePassword(at.identifier, password))
	// The authenticator may be the consumer's, and so is its error. One whose
	// chain cannot be walked becomes a fault matching ErrUnavailable, so it is
	// answered, charged and recorded exactly as a user-store outage is, and so
	// does one that reports busy this late (lateBusyAsOutage).
	err = porterr.SanitizeTo(ctx, l.log, err, authenticate.ErrUnavailable)
	err = lateBusyAsOutage(ctx, l.busyDeps(now), err)
	if err != nil && !credentialRefused(ctx, err) {
		return nil, err
	}
	if err != nil {
		if !charge.active() {
			l.recordFailure(ctx, at, now)
		}

		return nil, err
	}

	return auth, nil
}

// refuseHeld is the refusal of a password judged wrong, err, whose charge
// found its identifier held by another attempt in the meantime (held,
// matching lockout.ErrAccountHeld): the hold alone when the consumer discloses
// locks, and otherwise the credential refusal joined with it, answered as a
// wrong password is. No decoy is spent: the password was already checked.
func refuseHeld(disclose bool, err, held error) error {
	if disclose {
		return held
	}

	return errors.Join(err, held)
}

// recordUnreported records a failure for typed, the identifier as presented
// when it resolved to another account key, through store's unreported record
// when store offers one (policy.UnreportedAttemptRecorder): the account's own
// record, under its key, is the one the lockout judges and reports, and a
// second report under typed would report one account twice. A store that
// offers none records it as any failure; it reports nothing, so it has
// nothing to report twice.
func recordUnreported(ctx context.Context, store policy.AttemptStore, typed policy.AttemptKey, at time.Time) error {
	if r, ok := store.(policy.UnreportedAttemptRecorder); ok {
		return r.RecordFailureUnreported(ctx, typed.String(), at)
	}

	return store.RecordFailure(ctx, typed.String(), at)
}

// resetUnreported is recordUnreported's counterpart for a success: it clears
// typed's failures without reporting the clearing.
func resetUnreported(ctx context.Context, store policy.AttemptStore, typed policy.AttemptKey) error {
	if r, ok := store.(policy.UnreportedAttemptRecorder); ok {
		return r.ResetUnreported(ctx, typed.String())
	}

	return store.Reset(ctx, typed.String())
}

// credentialRefused reports whether err, an authenticator's failure, is a
// credential it judged and refused: neither a user store that could not
// answer (authenticate.ErrUnavailable), nor a verification that found no free
// slot (verificationBusy), nor a load the request's own context ended
// (loadEndedByCaller).
func credentialRefused(ctx context.Context, err error) bool {
	return !errors.Is(err, authenticate.ErrUnavailable) &&
		!verificationBusy(err) &&
		!loadEndedByCaller(ctx, err)
}

// reportRefused calls refused, when there is one.
func reportRefused(ctx context.Context, refused func(ctx context.Context)) {
	if refused != nil {
		refused(ctx)
	}
}

// loadEndedByCaller reports whether err is the authenticator's uniform failure
// for a user load the request's own context ended, so that no password was
// compared: ctx has ended, and err matches authenticate.ErrAuthenticationFailed
// and ctx's error or its cause, as the password provider's joined failure
// does. It decides from the error, never from ctx alone: a password compared
// and refused before the client left is a failed attempt like any other.
func loadEndedByCaller(ctx context.Context, err error) bool {
	return errors.Is(err, authenticate.ErrAuthenticationFailed) && hangup.ByCaller(ctx, err)
}

// checkPassword is account recovery's password proof (recovery.PasswordCheck):
// this login's pre-authentication phase, authenticator and attempt recording,
// in that order. A correct password clears no recorded failures, since a
// recovery that passes its password proof may still be refused.
//
// A lock is refused as login refuses it (see authenticatePassword), and the
// recovery turns the concealed refusal into its own, so a locked account reads
// as an unknown user or a wrong code does.
func (l *formLogin) checkPassword(ctx context.Context, username string, password []byte) error {
	_, err := l.authenticatePassword(ctx, username, password, l.now())

	return err
}

// bind reads the submitted identifier and password out of the request, and
// the other fields it carried, without the password.
//
// The body is read under the bound first, because everything after it parses
// what was read: an unauthenticated endpoint that parses before it bounds has
// already spent the memory the bound exists to cap.
func (l *formLogin) bind(ctx context.Context, r Request) (string, []byte, LoginFields, error) {
	body, err := readBody(ctx, r, l.bodyLimit)
	if err != nil {
		return "", nil, LoginFields{}, err
	}

	fields := l.bindForm(r, body)
	username, password := l.credentials(fields)

	// The JSON body is read only when the form yielded neither field, so a
	// form login is never re-read as JSON and a client that sent both is not
	// silently judged on the one it did not mean.
	if username == "" && password == "" {
		fields, err = l.bindJSON(r, body)
		if err != nil {
			return "", nil, LoginFields{}, err
		}

		username, password = l.credentials(fields)
	}

	if username == "" || password == "" {
		return "", nil, LoginFields{}, ErrCredentialsMissing
	}

	// The password is taken out of what the lifetime function may read, so
	// that function can never see, log or echo it.
	delete(fields, l.passwordParam)

	return username, []byte(password), LoginFields{values: fields}, nil
}

// credentials reads the identifier and the password from the submitted fields;
// a member that is absent or not a string is empty.
func (l *formLogin) credentials(fields map[string]any) (string, string) {
	username, _ := fields[l.usernameParam].(string)
	password, _ := fields[l.passwordParam].(string)

	return username, password
}

// bindForm reads the submitted fields out of the parsed POST body, and only
// out of it. A field sent more than once is read as its first value.
//
// Request.FormValue looks in the posted form first and falls back to the URL
// query, on every adapter. A credential accepted from a query string is a
// credential already written into every access log, proxy log and browser
// history that saw the URL, and into the Referer the next page sends. A login
// is a body, so the query is not consulted here at all — this reader does not
// use FormValue, unlike the consumer interceptors that legitimately read a
// query parameter through it.
//
// A body that does not declare itself a form is left to bindJSON, and one that
// does not parse yields no credential rather than half of one: a pair the
// client did not send is not a pair this endpoint invents.
func (l *formLogin) bindForm(r Request, body []byte) map[string]any {
	if !declaresForm(r.Header("Content-Type")) {
		return nil
	}

	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil
	}

	fields := make(map[string]any, len(values))
	for name := range values {
		fields[name] = values.Get(name)
	}

	return fields
}

// bindJSON reads the submitted members from a body that declares itself JSON.
//
// A body that declares another media type is not read as JSON even when it
// would parse: what a body is, is what the request says it is, and guessing
// would let a client reach this path without saying so.
func (l *formLogin) bindJSON(r Request, body []byte) (map[string]any, error) {
	if len(body) == 0 || !declaresJSON(r.Header("Content-Type")) {
		return nil, nil
	}

	var fields map[string]any
	if err := json.Unmarshal(body, &fields); err != nil {
		// The client's mistake, and reported as one: it says nothing about the
		// account, because no account has been looked at yet.
		return nil, ErrCredentialsMissing
	}

	return fields, nil
}

// hadRecentFailures reports whether key has failed attempts within the
// lockout's failure window (identifierWindow), so its success is reported as
// event.AuthnLoginSuccessAfterFail. It reads the attempt store only on a
// request a sink watches, and a store that cannot answer reads as none: the
// answer names an event and decides nothing.
func (l *formLogin) hadRecentFailures(ctx context.Context, key policy.AttemptKey, now time.Time) bool {
	if !eventsink.Enabled(ctx) || nilcheck.IsNil(l.attempts) {
		return false
	}

	n, err := l.attempts.FailureCount(ctx, key.String(), now.Add(-identifierWindow(l.engine)))

	return err == nil && n > 0
}

// recordFailure counts one failed attempt, logging a store that could not.
//
// Bookkeeping, not the decision: a store that cannot record must not turn a
// wrong password into a server fault, and must not turn it into a success
// either. The refusal the caller returns is the same eitherway.
//
// The record carries a fixed reason and the attempt store's error type, never
// its text: a consumer whose store wraps a database error may quote a column
// of the row the library never saw. A consumer who wants that detail logs it
// inside their own policy.AttemptStore.
//
// It records under at's key and its identifier as typed (recordAttemptFailure).
func (l *formLogin) recordFailure(ctx context.Context, at passwordAttempt, now time.Time) {
	// The client's cancellation is not passed on: a client that hangs up after
	// sending its guess must still be charged for it, and an attempt store that
	// honours cancellation would otherwise drop the failure. The context names
	// the password factor, which the lockout's view reports a lock with.
	bounded, cancel := detach.Bounded(ctx, detach.WriteTimeout)
	defer cancel()

	recordAttemptFailure(eventsink.WithFactor(bounded, factor.Password), ctx, l.log, l.attempts, at, now)
}

// recordAttemptFailure records a refused password for the attempt at into
// store, on recordCtx, logging on logCtx a write the store refused.
//
// The failure is recorded under at's key, which the lockout judges and
// reports, and under its identifier as typed, which the automation challenge
// reads, unreported. When store offers it (policy.AttemptPairRecorder), both
// go in one pair write, which records once when the two keys are equal, so a
// refusal makes the same store calls whether its identifier names an account
// or not. A store that does not offers two writes when the keys differ:
// RecordFailure under the key and recordUnreported under the identifier as
// typed, each attempted and logged on its own, so a store that fails one still
// gets the other.
func recordAttemptFailure(
	recordCtx, logCtx context.Context,
	log *slog.Logger,
	store policy.AttemptStore,
	at passwordAttempt,
	now time.Time,
) {
	if p, ok := store.(policy.AttemptPairRecorder); ok {
		logPairWriteErr(logCtx, log, p.RecordFailures(recordCtx, at.key.String(), at.typed.String(), now))

		return
	}

	logAttemptStoreErr(logCtx, log, msgAttemptNotRecorded, store.RecordFailure(recordCtx, at.key.String(), now))

	if at.typed != at.key {
		logAttemptStoreErr(logCtx, log, msgAttemptNotRecorded, recordUnreported(recordCtx, store, at.typed, now))
	}
}

// resetAttempt clears what a successful attempt at supersedes, logging a
// store that could not: an account whose failures outlive the login that
// cleared them locks a user who has just proved they are not guessing.
//
// It clears at's key and, when they differ, the identifier as typed and, for
// a resolved account, the identifier key of the account's username, which
// failures typed as the username carried before a login by email: all without
// reporting that clearing (resetUnreported), since the account's own clearing
// is reported under its key. As with recordAttemptFailure, the record names the
// fixed reason and the store's error type, never its text.
func resetAttempt(ctx context.Context, log *slog.Logger, store policy.AttemptStore, at passwordAttempt) {
	if at.in.Account == "" {
		resetKeys(ctx, log, store, at.key, at.typed)

		return
	}

	resetKeys(ctx, log, store, at.key, at.typed, policy.IdentifierKey(at.in.Username))
}

// resetKeys clears key and then each of others that differs from key and from
// the ones cleared before it, unreported. A zero key is never passed to the
// store: it names nothing, and a raw store would clear whatever the empty text
// keys.
func resetKeys(ctx context.Context, log *slog.Logger, store policy.AttemptStore, key policy.AttemptKey, others ...policy.AttemptKey) {
	if !key.IsZero() {
		logAttemptStoreErr(ctx, log, msgAttemptsNotReset, store.Reset(ctx, key.String()))
	}

	cleared := []policy.AttemptKey{key}

	for _, other := range others {
		if other.IsZero() || slices.Contains(cleared, other) {
			continue
		}

		cleared = append(cleared, other)
		logAttemptStoreErr(ctx, log, msgAttemptsNotReset, resetUnreported(ctx, store, other))
	}
}

// logPairWriteErr logs err, the error of a pair write, if any.
//
// A drop of the identifier as typed (lockout.ErrTypedRecordNotStored) means
// the failure was counted under the key the lockout judges, so it is logged at
// WARN as that drop (msgTypedRecordNotStored), not as a failure nobody counted.
// A lockout's view joins the drop with a failed streak write, and that other
// failure is a real one: whatever is in err besides the drop is logged at
// ERROR with msgAttemptNotRecorded, so a counter that has stopped moving is
// never hidden behind the warning. Any other error is that ERROR alone.
//
// The drop is the error that wraps lockout.ErrTypedRecordNotStored itself, with
// its reason; the remainder is whatever else err joins to it (splitTypedDrop).
// The error is sanitized first, so a chain that cannot be walked is recorded
// as an abort and judged as the failure it stands for. The records carry the
// error's type, never its text, and so never the identifier.
func logPairWriteErr(ctx context.Context, log *slog.Logger, err error) {
	if err = porterr.SanitizeTo(ctx, log, err, porterr.ErrUnwalkable); err == nil {
		return
	}

	rest, drop := splitTypedDrop(err)
	if drop == nil {
		logAttemptStoreErr(ctx, log, msgAttemptNotRecorded, err)

		return
	}

	log.LogAttrs(ctx, slog.LevelWarn, msgTypedRecordNotStored, diag.Failure("attempt-store", drop)...)

	if len(rest) > 0 {
		logAttemptStoreErr(ctx, log, msgAttemptNotRecorded, errors.Join(rest...))
	}
}

// splitTypedDrop finds the dropped typed record in err, a walkable error, and
// returns the errors that sit beside it, and it. rest is every sibling of the
// drop, up the chain: what a store's pair write joined to it, such as a failed
// streak write. drop is the error that holds lockout.ErrTypedRecordNotStored
// as one of its own causes, and is nil when err holds none. A wrapper around
// the drop adds only context, so it goes with it.
func splitTypedDrop(err error) (rest []error, drop error) {
	switch e := err.(type) { //nolint:errorlint // reads err's own shape, node by node, to walk the tree: errors.As would skip to a nested node
	case interface{ Unwrap() []error }:
		children := e.Unwrap()
		if slices.ContainsFunc(children, isTypedSentinel) {
			return nil, err
		}

		for _, child := range children {
			if r, d := splitTypedDrop(child); d != nil {
				rest, drop = append(rest, r...), d
			} else {
				rest = append(rest, child)
			}
		}

		if drop == nil {
			return nil, nil
		}

		return rest, drop
	case interface{ Unwrap() error }:
		child := e.Unwrap()
		if isTypedSentinel(child) {
			return nil, err
		}

		return splitTypedDrop(child)
	}

	if isTypedSentinel(err) {
		return nil, err
	}

	return nil, nil
}

// isTypedSentinel reports whether err is lockout.ErrTypedRecordNotStored
// itself, not an error wrapping it.
func isTypedSentinel(err error) bool {
	switch err.(type) { //nolint:errorlint // asks whether err is itself a wrapper: unwrapping first would answer for its cause
	case interface{ Unwrap() []error }, interface{ Unwrap() error }:
		return false
	}

	return errors.Is(err, lockout.ErrTypedRecordNotStored)
}

// logAttemptStoreErr logs err, a write the attempt store refused, if any,
// with msg, the fixed record of that write (msgAttemptNotRecorded,
// msgAttemptsNotReset). Only logged, but sanitized so an error that cannot be
// walked is recorded as an abort too.
func logAttemptStoreErr(ctx context.Context, log *slog.Logger, msg string, err error) {
	if err = porterr.SanitizeTo(ctx, log, err, porterr.ErrUnwalkable); err != nil {
		log.LogAttrs(ctx, slog.LevelError, msg, diag.Failure("attempt-store", err)...)
	}
}

// The records a broken attempt store is reported with. They are constants
// because the outcome they accompany is deliberately unchanged, so the record
// is the only place an operator learns the lockout count has stopped moving.
const (
	msgAttemptNotRecorded = "httpsec: a failed login attempt could not be recorded"
	msgAttemptsNotReset   = "httpsec: failed login attempts could not be cleared"

	// msgTypedRecordNotStored is the record of a failed login the lockout
	// counted under the key it judges, whose record under the identifier as
	// typed the store dropped (lockout.ErrTypedRecordNotStored). The login
	// still counts, so it is a warning, not the error of a failure nobody
	// counted.
	msgTypedRecordNotStored = "httpsec: a failed login was counted; its record under the identifier as typed was dropped"
)

// refusePreAuthentication is what the pre-authentication decision refuses
// with, before a credential is checked: its deny, or a challenge of a kind
// nothing on the chain enforces (see refuseUnenforced). A challenge of an
// enforced kind refuses nothing here; the phase has no session to mark it on.
func refusePreAuthentication(pre policy.Decision, enforced map[policy.ChallengeKind]bool) error {
	switch pre.Outcome {
	case policy.Deny:
		return policyDenyReason(pre)
	case policy.Challenge:
		return refuseUnenforced(enforced, pre.Challenge)
	case policy.Allow:
	}

	return nil
}

// evaluatePhase asks the engine for a phase's decision, allowing when no engine
// is wired.
//
// With no engine every phase allows, which is the documented default of
// WithPolicyEngine: a consumer who registers no policies rests on
// authentication alone rather than on a phase that refuses everything.
func evaluatePhase(
	ctx context.Context,
	e *policy.Engine,
	phase policy.Phase,
	in *policy.Input,
) policy.Decision {
	if e == nil {
		return policy.Decision{Outcome: policy.Allow}
	}

	return e.EvaluatePhase(ctx, phase, in)
}

// judgeBehindSecondFactor is the post-authentication decision d of a request
// that has just verified a second factor, with what a challenge for that
// factor hid judged too. A second-factor re-proof and MFA verification both
// take their decision through it.
//
// The engine returns the first challenge in registration order, so a
// challenge registered after the policy asking for a second factor never
// surfaces while that one is held: dropping the second-factor challenge,
// because the factor has just been presented, would drop it too. So when d is
// a policy.ChallengeMFA the phase is judged once more, at the same instant,
// on a copy of in saying the request has satisfied a second factor
// (policy.Input.MFASatisfied), which it has. That decision is returned, a
// deny or a challenge of another kind as the caller refuses any, and a second
// policy.ChallengeMFA reduced to an allow: the factor is the one being
// presented. Any other d is returned unchanged, and in is never modified.
//
// When in already says the second factor is satisfied, d was judged with it,
// and asking again would ask the same question: a policy.ChallengeMFA is then
// reduced to an allow without evaluating the phase again.
//
// It can only add refusals to dropping the second-factor challenge outright.
// A policy that raises policy.ChallengeMFA in this phase without honouring
// MFASatisfied keeps raising it, and whatever it hides stays hidden; the
// library's policy.MFA honours it, and policy.MFARequirement raises no
// post-authentication second-factor challenge for a login off the federated
// channel, and allows an unmet federated one once MFASatisfied and
// Reauthenticating are both set.
func judgeBehindSecondFactor(
	ctx context.Context,
	e *policy.Engine,
	in *policy.Input,
	d policy.Decision,
) policy.Decision {
	if d.Outcome != policy.Challenge || d.Challenge != policy.ChallengeMFA {
		return d
	}

	if in.MFASatisfied {
		return policy.Decision{Outcome: policy.Allow}
	}

	satisfied := *in
	satisfied.MFASatisfied = true

	behind := evaluatePhase(ctx, e, policy.PostAuthentication, &satisfied)
	if behind.Outcome == policy.Challenge && behind.Challenge == policy.ChallengeMFA {
		return policy.Decision{Outcome: policy.Allow}
	}

	return behind
}

// writeLoginResult is the response a login succeeds with when the consumer
// supplies none: a JSON document carrying the access token, its token_type,
// an empty refresh token field and the session's idle expiry.
//
// The refresh token field is present and empty rather than absent, so a client
// written against this document does not have to be changed when a capability
// that issues refresh tokens starts filling it.
func writeLoginResult(ex *Exchange, result LoginResult) error {
	body := loginDocument{AccessToken: result.Token, TokenType: result.TokenType}
	if result.Session != nil {
		body.ValidUntil = result.Session.IdleExpiresAt
	}

	return writeSuccessDocument(ex, body)
}

// writeSuccessDocument is the framing every built-in responder answers a
// success with: the document as JSON, with the content type and 200 that go
// with it. The responders differ in the document they build and in nothing
// else, so they share this and cannot drift apart in how they write it.
//
// The response is marked Cache-Control: no-store, because the documents carry
// credentials or the state of a credential. A consumer's own responder owns its
// headers, so this is the default's and nothing here overrides what a
// replacement sets.
func writeSuccessDocument(ex *Exchange, body any) error {
	//nolint:gosec // G117: the access token is the document's purpose, not a leak of one
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}

	ex.Writer.SetHeader("Content-Type", "application/json")
	ex.Writer.SetHeader("Cache-Control", "no-store")
	ex.Writer.WriteHeader(http.StatusOK)
	_, err = ex.Writer.Write(encoded)

	return err
}

// loginDocument is the default success body. Its member names are the
// documented contract of that default: a consumer who wants other names
// replaces the whole responder rather than having this one reshaped.
type loginDocument struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ValidUntil   time.Time `json:"valid_until"`

	// TokenType is the access token's type, DPoP or Bearer (RFC 9449
	// section 5), left out when the writer did not know it.
	TokenType TokenType `json:"token_type,omitempty"`
}

// LoginFields are the fields a login request carried, as WithLoginLifetime's
// function reads them: the form values (each as its string) or the members of
// the JSON object (each as decoded), by name.
//
// The configured password parameter (WithLoginParams, default
// DefaultLoginPasswordParam) is dropped before the fields are built, so
// Value never reports it, whatever the request sent. The library does not
// interpret the rest: a consumer-defined field such as "remember" is returned
// as submitted, a string from a form and a decoded value from JSON, and its
// meaning belongs to the consumer. The zero value carries no fields.
type LoginFields struct{ values map[string]any }

// Value returns the field called name and whether the request carried it. The
// password parameter is never carried. The result must be treated as
// read-only.
func (f LoginFields) Value(name string) (any, bool) { v, ok := f.values[name]; return v, ok }

// isChallenge reports whether err asks the caller for a second factor rather
// than refusing the request.
func isChallenge(err error) bool {
	var ch *ChallengeError

	return errors.As(err, &ch)
}

// endpoints declares password sign-in.
func (l *formLogin) endpoints() []Endpoint {
	return []Endpoint{
		declare("EnableFormLogin", "WithLoginRequestPath", OperationSignInPassword, l.path.at(),
			MatchExact, OtherMethodsPassThrough, RequiresNothing, http.MethodPost),
	}
}

// WithInactiveDisclosure answers a correct password for an inactive account
// with that refusal alone, instead of as a wrong password.
//
// Default: concealed. The password provider joins
// authenticate.ErrAccountInactive beneath authenticate.ErrAuthenticationFailed,
// and only once the password has verified, so form login and Basic answer it
// 401, Basic with its challenge, and the problem-details integration gives it
// the type a wrong password gets: neither the status, the headers, the problem
// type nor the time taken tells a client the account exists and is inactive.
// errors.Is(err, authenticate.ErrAccountInactive) still holds, so a consumer's
// own error handler can render it however it chooses.
//
// With this option the refusal is authenticate.ErrAccountInactive alone, which
// StatusForError answers 403 Forbidden: the caller is identified and refused,
// and a 401 would invite a retry with the same credentials. A 403 is not a 401,
// so a disclosed Basic refusal carries no WWW-Authenticate header. A wrong
// password for an inactive account is never disclosed: the provider does not
// judge the account's state until the password verifies.
//
// What it gives up: the response tells anyone who holds an account's password
// that the account is inactive, which is no more than that the password is
// right. It governs only form login and Basic, exactly where WithLockDisclosure
// applies, and changes nothing a refusal counts against.
func WithInactiveDisclosure() Option {
	return func(c *config) error {
		c.discloseInactive = true

		return nil
	}
}

// discloseInactive returns the inactive-account refusal alone when disclose is
// on and err carries it, and err unchanged otherwise. The provider joins the
// refusal only after the password verified, so a wrong password never reaches
// the first branch.
func discloseInactive(disclose bool, err error) error {
	if disclose && errors.Is(err, authenticate.ErrAccountInactive) {
		return authenticate.ErrAccountInactive
	}

	return err
}
