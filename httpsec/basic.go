package httpsec

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/pkg/logsample"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/ratelimit"
)

// DefaultBasicAuthRealm is the realm named in the WWW-Authenticate header when
// the consumer names none. It is deliberately uninformative: a realm is shown
// to whoever is being refused, and naming the system behind it tells a prober
// what they have found.
const DefaultBasicAuthRealm = "Restricted"

// basicScheme is the scheme Basic claims, matched as RFC 9110 §11.1 and
// §11.4 define it (presentedCredential): without regard to case, and
// followed by one or more spaces and a credential. A header naming any other
// scheme, or this one with nothing after it, is not claimed and passes
// through.
const basicScheme = "Basic"

// basicAuth authenticates a Basic credential and establishes no session.
type basicAuth struct {
	authn    authenticate.Authenticator
	attempts policy.AttemptStore

	engine *policy.Engine
	log    *slog.Logger

	// enforced holds the challenge kinds something on the chain enforces,
	// handed over by wire; a raised kind outside it refuses the request.
	enforced map[policy.ChallengeKind]bool

	// limiter is the consumer's own (WithBasicAuthLimiter), and nil means the
	// password-login limiter the chain shares with form login.
	limiter ratelimit.Limiter

	// guard is the password-login source guard, settled at assembly
	// (wirePasswordLogin), and sampler the chain's, handed over by wire.
	guard   sourceGuard
	sampler *refusalSampler

	// flow is the flow guard was built under, so the records the seam writes
	// name the limiter that is answering.
	flow string

	// discloseLocks is the chain's WithLockDisclosure, settled at assembly.
	discloseLocks bool

	// discloseInactive is the chain's WithInactiveDisclosure, settled at
	// assembly.
	discloseInactive bool

	now func() time.Time

	realm string

	// rehash stores an upgraded password hash, and nil upgrades nothing.
	rehash RehashFunc

	// automation is the automation-challenge gate when it was selected for
	// Basic, settled at assembly, and nil otherwise.
	automation *challengeGate
}

// wire takes the settings the chain resolved, once every option has been
// applied.
func (b *basicAuth) wire(c *Chain) {
	b.engine = c.engine
	b.log = c.logger
	b.enforced = c.enforced
	b.sampler = c.sampler
}

// flushRefusalLogs reports what the source guard and the authenticator are
// holding back; an authenticator that keeps no refusal logs of its own has
// nothing to report. The authenticator may be a consumer's, whose flush can
// fail, so its error is returned for Chain.FlushRefusalLogs to join.
func (b *basicAuth) flushRefusalLogs() error {
	if b.guard != nil {
		b.guard.Flush()
	}

	if f, ok := b.authn.(logsample.Flusher); ok {
		return f.FlushRefusalLogs()
	}

	return nil
}

// Intercept authenticates a Basic credential and establishes no session.
//
// Every refusal the status table answers 401 carries the challenge, set here,
// on the one way out, so no refusal path can miss it (RFC 9110 §15.5.2): a
// malformed header, a throttled source, a concealed lock, a wrong password, an
// unavailable user store, a pre-authentication deny or a stateless challenge
// alike. A refusal answered otherwise, such as a disclosed lock (429) or a deny
// answered 403, carries none. What the protected handler
// returns is its own, and is never challenged here.
func (b *basicAuth) Intercept(ex *Exchange, next Next) error {
	credential, ok := presentedCredential(ex.Request.Header("Authorization"), basicScheme, false)
	if !ok {
		return next(ex)
	}

	auth, err := b.authenticate(ex, credential)
	if err != nil {
		err = answerBusy(ex, err)

		if ex.answeringChain().statusQuietly(ex.Context(), err) == http.StatusUnauthorized {
			b.challenge(ex)
		}

		return err
	}

	ex.Authentication = auth
	ex.SetContext(WithCaller(ex.Context(), auth))

	return next(ex)
}

// authenticate judges the credential after the Basic prefix: the source guard,
// the pre-authentication phase, the authenticator and the stateless phase, in
// that order. It sets no header; Intercept challenges what it refuses.
func (b *basicAuth) authenticate(ex *Exchange, credential string) (*authenticate.Authentication, error) {
	ctx := ex.Context()
	now := b.now()

	username, password, ok := decodeBasic(credential)
	if !ok {
		// A malformed header is reported as a failed authentication, not as a
		// malformed request: telling the two apart tells a prober which of its
		// guesses was even parsed.
		return nil, authenticate.ErrAuthenticationFailed
	}

	// The source is checked only once the header has decoded, so a malformed
	// header spends nothing, and before the pre-authentication phase, as at
	// the login form. A throttled refusal is still a 401, and challenged like
	// one; a throttled response without the challenge would be singled out.
	src, err := sourceThrottled(ctx, b.guard, ex.Request.ClientIP(), b.flow,
		b.sampler, b.log, now)
	if err != nil {
		return nil, err
	}

	// After the source limit and before anything about the account is read.
	if err := b.automation.ask(ctx, ex.Request, challengeQuery{
		flow:       ChallengeFlowBasicAuth,
		source:     b.guard,
		clientIP:   ex.Request.ClientIP(),
		identifier: username,
		attempts:   b.attempts,
		charge:     func() { recordSourceFailure(ctx, b.guard, src) },
	}); err != nil {
		return nil, err
	}

	// A verification slot, after the source limit and the automation
	// challenge, so a request either refuses holds none, and before the
	// identifier is resolved, so busy is decided before anything about the
	// account is read: answered alike for every account, and charged,
	// recorded and reported nowhere. Released once the authenticator has
	// answered; the stateless phase and the rehash hold none.
	busy := busyDeps{log: b.log, sampler: b.sampler, flow: b.flow, now: now}

	held, release, err := acquireVerification(ctx, b.authn, busy)
	if err != nil {
		return nil, err
	}
	defer release()

	ctx = held

	// Resolved after the source limit and the automation challenge, so a
	// request either refuses reads nothing about the account, and before the
	// pre-authentication phase, so the lockout judges, counts and clears the
	// account the identifier names, whichever of its identifiers was typed.
	// The authenticator is still asked about the identifier as typed, with the
	// resolution on the context so it does not load the user again. See the
	// login form's resolveIdentifier.
	//
	// A resolution that fails is refused before the pre-authentication phase,
	// without asking the authenticator, as at the login form: the lock of an
	// account nobody could name cannot be judged. It is charged to the source
	// as an outage is, and answered 401 like one, so Intercept challenges it.
	ctx, at, err := resolveIdentifier(ctx, b.authn, username, now)
	if err != nil {
		recordSourceFailure(ctx, b.guard, src)

		return nil, refuseUnresolved(ctx, unresolvedDeps{
			authn: b.authn, log: b.log, sampler: b.sampler, flow: b.flow, now: now,
		}, identity.NewUsernamePassword(username, password), err)
	}

	// Before the credential is checked, for the same reason as at the login
	// form: a locked account must not answer differently for a right guess.
	pre := evaluatePreAuthentication(ctx, b.engine, at)
	if err := refusePreAuthentication(pre, b.enforced); err != nil {
		if !errors.Is(err, lockout.ErrAccountLocked) {
			return nil, err
		}

		// Concealed, the lock is a 401 and challenged; disclosed, a 429,
		// which is not.
		return nil, b.refuseLocked(ctx, src, username, password, err)
	}

	// The lockout's charge, once the pre-authentication phase let the attempt
	// through and before the password is checked, as at the login form (see
	// judgePassword): of the attempts racing for one identifier when its wait
	// lapses, exactly one has its password checked. A charge refused is a lock;
	// one the store could not take is denied, a 403 with no challenge, with
	// nothing checked and nothing charged to the source.
	charge, err := chargeAttempt(ctx, b.log, b.attempts, at)
	if err != nil {
		if !errors.Is(err, lockout.ErrAccountLocked) {
			return nil, err
		}

		return nil, b.refuseLocked(ctx, src, username, password, err)
	}
	defer charge.refundUnsettled(ctx, b.log)

	// A caller that left once its charge was taken has nothing judged: the
	// charge is refunded and no password is compared. The source still pays,
	// as for any load its hang-up ended.
	if charge.active() && ctx.Err() != nil {
		recordSourceFailure(ctx, b.guard, src)

		return nil, resolveEndedByCaller(ctx)
	}

	verifyCtx, upgrade := requestRehash(ctx, b.rehash)

	// Ends the handle on every outcome, after any Result, so the presented
	// password does not outlive the request.
	defer upgrade.Discard()

	auth, err := b.authn.Authenticate(verifyCtx, identity.NewUsernamePassword(username, password))
	release()
	// The authenticator may be the consumer's, and so is its error. One whose
	// chain cannot be walked becomes a fault matching ErrUnavailable, so it is
	// answered, charged and recorded exactly as a user-store outage is.
	err = porterr.SanitizeTo(ctx, b.log, err, authenticate.ErrUnavailable)
	// A consumer's authenticator that reports busy after the lock was judged
	// is answered as the outage it stands for, so it cannot tell a concealed
	// locked account from a free one (lateBusyAsOutage).
	err = lateBusyAsOutage(ctx, busy, err)

	if err != nil {
		// A user store that could not answer judged no credential, and a load
		// the request's own context ended compared no password, so neither is
		// recorded for the username, and nothing is cleared: an outage must
		// not lock or hold accounts whose owners typed the right password,
		// and client timeouts in front of a slow store must not hold one
		// either. Both are still charged to the source below, so an outage
		// or a client timing its hang-ups pays for the password work it
		// spent. An outage answers 401, so Intercept challenges it as it
		// challenges a wrong password.
		//
		// The record carries a fixed reason and the attempt store's error
		// type, never its text: a consumer who wants that detail logs it
		// inside their own policy.AttemptStore.
		//
		// The client's cancellation is not passed on: a client that hangs up
		// after its password was compared must still be charged for it, and
		// an attempt store that honours cancellation would otherwise drop the
		// failure. Reset is different, and stays on the request's context:
		// nobody is owed a clearing the client did not wait for.
		var held error

		if credentialRefused(ctx, err) {
			emitEvent(ctx, userEvent(event.AuthnLoginFail, event.OutcomeFailure, "", factor.Basic))

			if charge.active() {
				// The charge taken before the check counts as the failure:
				// nothing further is recorded (attemptCharge.fail).
				held = charge.fail(ctx, b.log, factor.Basic)
			} else {
				// The lockout's view reports a lock this failure decides, with
				// the factor the context names.
				bounded, cancel := detach.Bounded(ctx, detach.WriteTimeout)
				defer cancel()

				// Under the key the pre-authentication phase judged, which
				// lockout reports, and under the identifier as typed, which the
				// automation challenge reads, unreported so one account's lock
				// is reported once, in one pair write: see recordAttemptFailure.
				recordAttemptFailure(eventsink.WithFactor(bounded, factor.Basic), ctx, b.log, b.attempts, at, now)
			}
		}

		recordSourceFailure(ctx, b.guard, src)

		if held != nil {
			return nil, refuseHeld(b.discloseLocks, err, held)
		}

		// The authenticator's own refusal, not a restatement of it: it already
		// carries no detail that would tell one refusal from another, unless
		// the consumer chose to disclose an inactive account.
		return nil, discloseInactive(b.discloseInactive, err)
	}

	// A provider that names no principal has proved no one: the consumer's
	// wiring is at fault, so this is a 500 with no challenge, and nothing is
	// cleared, because no password was shown to belong to this username. The
	// login tail's record and its sampling budget are shared deliberately: a
	// provider answering so is one wiring fault, whichever endpoint meets it.
	if auth == nil || auth.Principal == nil {
		return nil, requireUserIdentifier(ctx,
			loginTailDeps{log: b.log, sampler: b.sampler, now: b.now}, &policy.Input{})
	}

	// A right password is no failure: its charge is given back before the
	// clearing, so the clearing reports only the failures before it.
	charge.refundUnsettled(ctx, b.log)

	// A proven password supersedes the guesses before it, as at the login
	// form: a Basic client's typos must not add up to a lock its owner keeps
	// hitting with the right password.
	// The identifier as typed is cleared too, when it carries failures of its
	// own, unreported: the clearing is reported once, under the account.
	resetAttempt(ctx, b.log, b.attempts, at)

	// Stateless: there is no later request in which this caller could answer a
	// challenge, so the phase decides outright and its challenge carries
	// nothing to come back to.
	d := evaluatePhase(ctx, b.engine, policy.StatelessAuthentication, postAuthenticationInput(
		auth.Principal, factor.Basic, at.in.Username, auth.PasswordChangedAt, now))

	switch d.Outcome {
	case policy.Deny:
		return nil, policyDenyReason(d)
	case policy.Challenge:
		return nil, &ChallengeError{Kind: d.Challenge}
	case policy.Allow:
	}

	runRehash(ctx, b.log, b.rehash, upgrade)

	return auth, nil
}

// refuseLocked refuses a locked account, found by the pre-authentication
// phase or by the lockout's charge: the source spends its own allowance, the
// failure is reported, and the lock is answered as login answers it
// (refuseLocked).
func (b *basicAuth) refuseLocked(
	ctx context.Context, src ratelimit.Source, username string, password []byte, reason error,
) error {
	// A source hammering a locked account spends its own allowance.
	recordSourceFailure(ctx, b.guard, src)
	emitEvent(ctx, userEvent(event.AuthnLoginFail, event.OutcomeFailure, "", factor.Basic))

	return refuseLocked(ctx, b.authn, b.discloseLocks, identity.NewUsernamePassword(username, password), reason)
}

// decodeBasic reads the user-id and password out of the credential.
//
// Standard base64 with padding, and the first colon separates: a password may
// itself hold colons, and cutting at the last one would refuse a password the
// user actually set.
func decodeBasic(credential string) (username string, password []byte, ok bool) {
	decoded, err := base64.StdEncoding.DecodeString(credential)
	if err != nil {
		return "", nil, false
	}

	name, secret, found := bytes.Cut(decoded, []byte(":"))
	if !found {
		return "", nil, false
	}

	return string(name), secret, true
}

// challenge names the realm a client is being asked to answer for.
//
// It is set before the refusal is returned, so the consumer's error handling —
// which writes a status and, by default, no body — still sends it.
func (b *basicAuth) challenge(ex *Exchange) {
	ex.Writer.SetHeader("WWW-Authenticate", fmt.Sprintf("Basic realm=%q", b.realm))
}

// BasicAuthDeps are the collaborators Basic authentication is wired to.
//
// Both are required. There is no session manager and no token generator here:
// Basic authentication establishes neither, and a dependency it never uses
// would suggest otherwise.
type BasicAuthDeps struct {
	// Authenticator judges the decoded credentials.
	//
	// When it implements authenticate.IdentifierResolver, as scrty's password
	// provider and a FirstOf do, lockout is judged, counted, held and cleared
	// under the account the username resolves to, so it follows the account
	// through a rename. One that exposes no resolver, including a consumer's
	// wrapper around a scrty authenticator that does not forward
	// ResolveIdentifier and EmailLogin, keeps the username as typed as its key,
	// and a rename then leaves its lockout state behind: forward both methods
	// from a wrapper.
	//
	// A provider that returns no authentication, or one with no principal, has
	// proved no one: the request fails as a wiring fault, a 500 whose cause
	// matches token.ErrNoSubject and carries no challenge, and nothing is
	// recorded or cleared for the account. To refuse such a credential as an
	// ordinary wrong password instead, return authenticate.ErrAuthenticationFailed
	// from the provider, or wrap it in authenticate.FirstOf for the uniform
	// refusal. scrty's password provider refuses an account record whose user
	// identifier is empty as an unknown identifier: the request is answered as a
	// wrong password is, the failure is counted under the username as typed,
	// never under one account key every such record would share, and the
	// provider logs the loader's broken contract. A consumer's own provider that
	// returns a principal with no user identifier is not refused here: Basic
	// establishes no session and no token, so nothing it writes needs one.
	Authenticator authenticate.Authenticator

	// Attempts is where a refused credential is charged, before its password
	// is checked. Supply the account-lockout policy's own view,
	// [lockout.Policy.Attempts]: it records into the store the policy reads;
	// it charges each request before its password is checked
	// (lockout.Charger); and it is what reports lockout transitions to an
	// observer the policy was given and a lock as the security events
	// authn_login_fail_max and authn_login_lock. A password guessed at over
	// Basic counts towards the same lockout as one guessed at over the login
	// form. A successful authentication clears the account's failures (or the
	// identifier's, for an authenticator that resolves no account) through it,
	// as form login does.
	//
	// While a lockout policy is registered in the engine, this store must offer
	// lockout.Charger: a bare store, or a wrapper around the view that does not
	// forward it, fails New with a configuration error naming this field. When
	// the policy has a consecutive-failure cap (lockout.WithFailureStreakLimit),
	// the view itself is required: only the view advances the consecutive
	// count. Both checks cover only the policies registered in the engine
	// before New runs. On a chain with no lockout policy any store will do, and
	// a refused password is recorded into it after the check.
	Attempts policy.AttemptStore
}

// BasicAuthOption configures Basic authentication.
type BasicAuthOption func(*basicAuth) error

// EnableBasicAuth authenticates Basic credentials at the Basic slot.
//
// A chain has one Basic authentication. A second EnableBasicAuth is refused
// with a configuration error naming the option, whatever realm or limiter it
// carries.
//
// Default: the realm DefaultBasicAuthRealm, named in the WWW-Authenticate
// header a refusal carries. The scheme is matched as RFC 9110 §11.1 and §11.4
// define it: "Basic" in any letter case, followed by one or more spaces and the
// credential. Requests whose Authorization header names another scheme, or
// "Basic" with no credential after it, pass through untouched.
//
// Basic authentication is stateless: it opens no session and issues no token,
// so a caller presents its credential on every request and has nothing to come
// back to. That is why a challenge raised here decides outright.
//
// A claimed header is answered in this order, and each step refuses before the
// next runs:
//
//  1. Decode the credential. A header that is not valid base64, or has no
//     colon, is refused as a failed authentication, and spends nothing.
//  2. Check the source against the password-login guard, shared with
//     EnableFormLogin: 50 failures per source in 15 minutes by default
//     (WithBasicAuthLimiter). A throttled or unattributable source is
//     refused before any policy or password work.
//  3. Run the pre-authentication policy phase. A deny refuses with its
//     reason, except a locked account, which by default is refused as a
//     wrong password after a decoy password verification (WithLockDisclosure)
//     and counts against the source.
//  4. Charge the account lockout, as form login does (see EnableFormLogin,
//     step 4): with the lockout policy's view as BasicAuthDeps.Attempts, the
//     failure is recorded before the password is checked, so of the requests
//     racing for an account when its wait lapses exactly one is checked; the
//     others are refused as a lock. A charge the store cannot take is denied
//     (a 403, unchallenged) before any password work.
//  5. Authenticate. A wrong password counts the charge
//     (lockout.Policy.Fail), or, with a store that offers no charge, is
//     recorded against the account; it is counted against the source too.
//     Every other outcome gives the charge back (lockout.Policy.Refund).
//     A user store that could not answer (authenticate.ErrUnavailable)
//     judged no credential: it is refused with that error, answered as a
//     wrong password is, 401 with the challenge, and counted once against
//     the source, with nothing recorded or cleared for the account. A load
//     the request's own context ended compared no password: it is refused
//     as a failure and counted against the source only, with nothing
//     recorded against the account. A provider that returns no authentication
//     or no principal has proved no one: that is a 500 with no challenge,
//     whose cause matches token.ErrNoSubject, with nothing recorded or cleared
//     (a provider that wants the uniform refusal returns
//     authenticate.ErrAuthenticationFailed, or is wrapped in FirstOf).
//     scrty's password provider refuses an account record with no user
//     identifier as an unknown identifier (see BasicAuthDeps.Authenticator);
//     a principal with no user identifier from a consumer's own provider is
//     allowed. A success clears the account's failures (the identifier's, for an authenticator that resolves
//     no account) through BasicAuthDeps.Attempts, as form login does,
//     including its count towards a cap set with
//     lockout.WithFailureStreakLimit; a store that fails to clear is logged
//     and the request still succeeds. It costs one reset of
//     the attempt store per successful request; for a policy with a cap that
//     reset clears both the failure log and the consecutive count.
//  6. Run the stateless-authentication phase, and continue with the caller
//     published.
//
// Every refusal StatusForError answers 401 carries the WWW-Authenticate
// challenge for the realm, throttled, concealed-lock, pre-authentication and
// stateless-challenge refusals included, an unavailable user store too, and no
// refusal answered otherwise does: a lock disclosed with WithLockDisclosure is
// a 429, and it and a deny answered 403 carry none.
func EnableBasicAuth(deps BasicAuthDeps, opts ...BasicAuthOption) Option {
	const option = "EnableBasicAuth"

	return func(c *config) error {
		b := &basicAuth{
			authn:    deps.Authenticator,
			attempts: deps.Attempts,
			now:      c.now,
			realm:    DefaultBasicAuthRealm,
		}

		for _, opt := range opts {
			if opt == nil {
				continue
			}
			if err := opt(b); err != nil {
				return err
			}
		}

		if err := eachInterceptor(c, func(*basicAuth) error {
			return newConfigError("%s was given twice; one chain has one Basic authentication", option)
		}); err != nil {
			return err
		}

		c.enable(option, func() error {
			if err := requireDep(option, "authenticator", deps.Authenticator); err != nil {
				return err
			}

			return requireDep(option, "attempt store", deps.Attempts)
		})

		c.wire(b.wire)
		c.register(b, OrderBasicAuth)

		return nil
	}
}

// WithBasicAuthRealm names realm in the WWW-Authenticate header.
//
// Default: DefaultBasicAuthRealm. An empty realm is refused, and so is one
// carrying a quote, a backslash or a control character: the realm is written
// into a quoted header value, and a realm that could close that quote would let
// the configuration write header syntax of its own.
func WithBasicAuthRealm(realm string) BasicAuthOption {
	return func(b *basicAuth) error {
		if realm == "" {
			return newConfigError("WithBasicAuthRealm was given no realm; omit it to keep %q",
				DefaultBasicAuthRealm)
		}

		if i := strings.IndexFunc(realm, unquotableInRealm); i >= 0 {
			return newConfigError(
				"WithBasicAuthRealm was given a realm containing %q, which cannot be written "+
					"into a quoted header value", realm[i:i+1])
		}

		b.realm = realm
		return nil
	}
}

// WithBasicAuthLimiter counts Basic authentication's failures against limiter, by
// source, instead of the password-login limiter Basic shares with form login.
//
// Default: one limiter shared by Basic and form login, built from the chain's
// factory (WithRateLimiterFactory, or the in-memory default) under the
// namespace "password-login", allowing 50 failures per source in 15 minutes.
// Sharing it means a source spraying passwords across both endpoints spends
// one allowance. With this option Basic counts against limiter alone, under the flow
// "password-login-basic", and form login keeps the shared default unless it is
// given its own (WithLoginLimiter). The limit and window are limiter's own.
//
// The flow is the endpoint's own so that nothing is shared with form login: its
// IPv6 aggregate (WithIPv6Aggregate) is built under the namespace
// "password-login-basic-ipv6-aggregate", and a factory that refuses one
// namespace with two policies builds the chain all the same. That aggregate is
// sized from limiter's own
// policy, the multiplier times the limit and window limiter reports (its
// Policy). A reported limit below 1 or window of zero or less is a
// configuration error naming EnableBasicAuth when the chain sizes an IPv6
// aggregate from it, under the default or an explicit aggregate; with the
// aggregate off, construction succeeds.
//
// A nil limiter, or a typed nil, is refused: it would read as "no limit"
// while the consumer believed one was set.
func WithBasicAuthLimiter(limiter ratelimit.Limiter) BasicAuthOption {
	return func(b *basicAuth) error {
		if err := requireDep("WithBasicAuthLimiter", "limiter", limiter); err != nil {
			return err
		}

		b.limiter = limiter

		return nil
	}
}

// unquotableInRealm reports a rune that must not reach a quoted header value.
func unquotableInRealm(r rune) bool {
	return r == '"' || r == '\\' || r < ' ' || r == 0x7f
}

// WithBasicAuthRehash upgrades an outdated password hash when Basic
// authentication verifies the password.
//
// Default: none, and without a write nothing is encoded or stored. With fn, a
// request whose password verified and which the chain did not refuse afterwards
// asks the current encoder whether the stored hash needs upgrading
// (password.Upgrader). When it does, the password is encoded again with that
// encoder, at the cost of one more key derivation on that request, and fn
// receives the user, the hash it replaces and the new hash. fn's error is
// logged and never changes the outcome; see [RehashFunc] for writing it safely.
// A nil fn is refused.
func WithBasicAuthRehash(fn RehashFunc) BasicAuthOption {
	return func(b *basicAuth) error {
		if fn == nil {
			return newConfigError("WithBasicAuthRehash was given no write; omit the option to rehash nothing")
		}

		b.rehash = fn

		return nil
	}
}
