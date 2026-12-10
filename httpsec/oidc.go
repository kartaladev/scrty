package httpsec

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/origin"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
)

//go:generate mockgen -destination=handoffredeemer_mock_test.go -package=httpsec_test -typed github.com/kartaladev/scrty/httpsec HandoffRedeemer

// The conventions the federated-login endpoints follow when the consumer names
// none. They are constants rather than bare literals so a client, a test or a
// proxy rule naming the same endpoint names the same thing this package does.
//
// The three prefixes are followed by exactly one path segment, the provider's
// registered name: DefaultOIDCAuthorizePath + "corp" starts a login with the
// provider registered as "corp".
const (
	// DefaultOIDCAuthorizePath is the prefix a login is started under, by a
	// GET on the prefix followed by the provider's name.
	DefaultOIDCAuthorizePath = "/sso/login/"

	// DefaultOIDCCallbackPath is the prefix the provider redirects back to,
	// followed by the provider's name. A provider's registered redirect URL
	// has to point here.
	DefaultOIDCCallbackPath = "/sso/callback/"

	// DefaultOIDCHandoffPath is where a handoff code is redeemed, by POST.
	DefaultOIDCHandoffPath = "/sso/handoff"

	// DefaultOIDCBackchannelPath is the prefix a provider delivers
	// back-channel logout tokens to, by POST, followed by the provider's name.
	DefaultOIDCBackchannelPath = "/sso/backchannel-logout/"

	// DefaultOIDCFlowCookieName is the cookie that binds a callback to the
	// browser that started the login.
	DefaultOIDCFlowCookieName = "oidc_flow"

	// DefaultOIDCHandoffParam is the query parameter the callback appends
	// the handoff code under, and the form field redemption reads it from.
	DefaultOIDCHandoffParam = "handoff"

	// DefaultOIDCNextParam is the query parameter the authorize endpoint
	// reads the requested post-login destination from.
	DefaultOIDCNextParam = "next"

	// DefaultOIDCHandoffChallengeParam is the query parameter of a login
	// start that carries the handoff challenge (WithOIDCHandoffVerifier).
	DefaultOIDCHandoffChallengeParam = "handoff_challenge"

	// DefaultOIDCHandoffVerifierParam is the form field a redemption carries
	// the handoff verifier in (WithOIDCHandoffVerifier).
	DefaultOIDCHandoffVerifierParam = "handoff_verifier"
)

// OIDCHandoffCookie is the cookie the callback binds a handoff code to the
// browser with. Its name is fixed: the __Host- prefix is what stops another
// host of the domain planting a value in it, so there is no option to replace
// it.
const OIDCHandoffCookie = "__Host-scrty-handoff"

// The allowance a source gets before handoff redemptions are refused.
const (
	defaultHandoffFailureLimit  = 10
	defaultHandoffFailureWindow = 5 * time.Minute
)

// How many logins one source may start before its starts are refused (D2):
// the provider's own authorization figure, which leaves room for everyone
// behind one corporate address signing in at once, while one source can no
// longer fill the default flow store.
const (
	oidcLoginStartLimit  = 300
	oidcLoginStartWindow = time.Minute
)

// The flows the federated-login endpoints name their rate-limit buckets and
// refusal-log keys after, so a source that exhausts its redemption allowance
// still has its own allowance at every other endpoint, and the chain's sampled
// refusal log groups each endpoint's refusals under its own prefix.
const (
	oidcLoginStartFlow  = "oidc.login-start"
	oidcCallbackFlow    = "oidc.callback"
	oidcHandoffFlow     = "oidc.handoff"
	oidcBackchannelFlow = "oidc.backchannel"
)

// CallbackSuccess replaces the handoff conveyance at the end of a successful
// callback. It receives the verified, brokered login and the destination the
// redirect allowlist resolved, never the one the client requested, and writes
// the whole response itself. No handoff code is issued.
//
// An error it returns leaves the chain as the request's refusal.
type CallbackSuccess func(ex *Exchange, res oidc.CallbackResult, next string) error

// HandoffRedeemer is the redemption step the handoff endpoint calls,
// replaceable by a consumer.
//
// The default is the *oidc.Handoff given to EnableOIDCLogin, which
// runs every check before it consumes the code. A replacement takes on that
// contract: it must run the checks it is handed, against the user it will
// return and that user's password-change time, return the first check's error
// unchanged, and consume the code only after every check passed.
//
// proof is what the request presented to prove the code's binding (D1): the
// OIDCHandoffCookie cookie, and with WithOIDCHandoffVerifier the handoff
// verifier. A replacement must refuse a code its proof does not prove, before
// anything else and without spending it, as the default does: the endpoint
// cannot tell a replacement that ignored the proof from one that judged it, and
// one that ignores it redeems a code in any browser, which is the login CSRF the
// binding closes.
//
// The login completion step reuses the post-authentication decision the
// endpoint's own check made before the code was spent; it does not evaluate
// the post-authentication policies a second time after the code is spent, so
// a policy lookup failure never spends it. That decision is only reused for
// the login it was made about. After a replacement reports success, the
// endpoint refuses the request with policy.ErrDenied, and establishes
// no session, when that check never ran, or when the replacement returns a
// user with a different reference (identity.Principal.ID) or a
// password-change time that is not the same instant as the one the check was
// handed. The comparison is not deep equality: the same user loaded again, with
// the same instant in another location, is the same login. A check that ran
// and denied refuses with the policy's own reason.
//
// The single check the endpoint hands over also issues: once its refusal
// checks pass, it builds the session and issues the credential for it, so a
// replacement that never runs it is refused with policy.ErrDenied and stores
// no session. Running it again for the same candidate issues once. Running it
// again for another candidate after it has issued is refused with
// policy.ErrDenied by the check itself, and a replacement that ignores that
// refusal and reports the other candidate is refused by the endpoint with no
// session stored. This is a limit of the replaceable port, and the refusal
// comes after the replacement has consumed the code, so it spends the code
// and stores nothing.
//
// What the endpoint cannot do is un-spend a code a replacement consumed before
// it was refused.
type HandoffRedeemer interface {
	Redeem(ctx context.Context, code string, proof oidc.BindingProof, checks ...oidc.RedeemCheck) (oidc.HandoffResult, error)
}

// BackchannelLogoutScope is which of a user's sessions a back-channel logout
// token that names a subject but no session ends.
type BackchannelLogoutScope uint8

const (
	// BackchannelLogoutScopeIssuer ends only the user's sessions that were created by a login
	// through the token's issuer. It is the default: a provider asserts a fact
	// about its own session, and has no authority over a password login or
	// another provider's session.
	BackchannelLogoutScopeIssuer BackchannelLogoutScope = iota

	// BackchannelLogoutScopeAll ends every session of the user, whatever created it. It
	// widens the provider's authority: a subject-only token from that provider
	// then ends sessions it did not establish, including the user's password
	// sessions and sessions opened through other providers. Choose it only
	// when the application trusts that provider to sign the user out
	// everywhere.
	BackchannelLogoutScopeAll
)

// valid reports whether s is one of the defined scopes.
func (s BackchannelLogoutScope) valid() bool { return s <= BackchannelLogoutScopeAll }

// oidcInterceptor answers the federated-login endpoints: the authorize
// redirect, the callback, handoff redemption and back-channel logout.
type oidcInterceptor struct {
	manager  *oidc.RelyingParty
	handoffs *oidc.Handoff

	// redeemer is what redemption calls: WithOIDCHandoffRedeemer's, or the handoff
	// manager when the consumer supplied none. It stays nil only when neither
	// exists, which construction allows only with a CallbackSuccess conveying
	// the login instead, and then the redemption endpoint is not answered.
	redeemer        HandoffRedeemer
	callbackSuccess CallbackSuccess

	// completion is WithOIDCProviderCompletion: a login whose destination is
	// the provider's login page carrying one parked request's handle is
	// completed on the server (completeProviderSignIn). users is
	// OIDCDeps.Users, which completion loads the user through; provider and
	// loginURL are the chain's OpenID Provider and its parsed login page,
	// settled by check.
	completion bool
	users      identity.UserLoader
	provider   *oidcEndpoints
	loginURL   *url.URL
	parked     parkedFailureConfig // where a failed login for a parked request is answered

	sessions *session.Sessions
	tokens   token.Generator

	// issue issues a redeemed handoff's credential as the chain's bearer
	// mode decides, settled once every option has been applied.
	issue credentialIssuer

	// deliver hands the credential out once the session is stored: as the
	// session cookie on a cookie chain, unchanged for the body otherwise.
	deliver credentialDelivery

	engine  *policy.Engine
	log     *slog.Logger
	sampler *refusalSampler
	guard   sourceGuard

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

	// startLimiter is WithOIDCLoginStartLimiter's, nil when the chain's factory
	// builds the login-start limiter; startGuard is the login-start source
	// guard built from it, whatever conveys the login.
	startLimiter ratelimit.Limiter
	startGuard   sourceGuard

	// limiter, limit and window are what the redemption source guard is built
	// from. A nil limiter means a dedicated in-memory one of limit per window.
	limiter       ratelimit.Limiter
	limit         int
	window        time.Duration
	countRefusals bool

	// handoffVerifier is WithOIDCHandoffVerifier: a login start may carry a
	// handoff challenge, and a redemption is read for the handoff verifier.
	handoffVerifier bool

	// The *Set fields record whether the option beside them ran, so check can
	// refuse it precisely when it was given beside WithOIDCCallbackSuccess,
	// which makes it meaningless: no handoff code is ever issued for a
	// redemption-only option to govern. A zero value cannot stand in for
	// "not given" here, because several of these options' zero values (the
	// default limit and window, DefaultOIDCHandoffPath, counting refusals)
	// are also values a consumer could pass back explicitly.
	handoffRedeemerSet      bool
	handoffLimiterSet       bool
	handoffRateLimitSet     bool
	handoffCountRefusalsSet bool
	handoffPathSet          bool

	// redirectCheckWaived records WithoutOIDCRedirectPathCheck.
	redirectCheckWaived bool

	redirects        *origin.Allowlist
	allowedRedirects []string
	allowedOrigins   []string

	now func() time.Time

	// The four paths are where the options placed the endpoints, and where
	// they answer under the base path once resolved.
	authorizePath   endpointPath
	callbackPath    endpointPath
	handoffPath     endpointPath
	backchannelPath endpointPath
	cookieName      string
	bodyLimit       int64

	scope    BackchannelLogoutScope
	rpLogout bool
}

// wire takes the settings the chain resolved, once every option has been
// applied, so a logger or an engine wired after EnableOIDCLogin is still the
// one these endpoints use.
func (i *oidcInterceptor) wire(c *Chain) {
	i.engine = c.engine
	i.log = c.logger
	i.sampler = c.sampler
	i.enrolmentLifetime = c.enrolmentLifetime
	i.enforced = c.enforced
	i.challengeMethods = c.challengeMethods
}

// flushRefusalLogs reports what the login-start and redemption source guards,
// the OIDC manager (and through it a broker that can flush) and the handoff
// manager are holding back. A login conveyed by WithOIDCCallbackSuccess has no
// handoff manager, so each is flushed only when it exists.
//
// The relying party returns what a consumer's broker returns from its own flush,
// so its error is joined with the handoff manager's and returned, and the
// handoff manager is flushed even when the relying party's flush failed.
func (i *oidcInterceptor) flushRefusalLogs() error {
	if i.startGuard != nil {
		i.startGuard.Flush()
	}

	if i.guard != nil {
		i.guard.Flush()
	}

	var errs []error

	if i.manager != nil {
		if err := i.manager.FlushRefusalLogs(); err != nil {
			errs = append(errs, err)
		}
	}

	if i.handoffs != nil {
		if err := i.handoffs.FlushRefusalLogs(); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Intercept answers the federated-login endpoints and passes everything else
// through.
//
// A prefix endpoint answers only its prefix followed by exactly one non-empty
// path segment, which is the provider's name, taken as the request path gives
// it. A path with a further slash, an encoded one included once decoded, a
// trailing slash, or nothing after the prefix names no provider and is passed
// through; a segment that is not a registered name is refused by the manager
// as ErrUnknownProvider. No path is ever matched to a provider other than the
// one its segment names exactly.
//
// Starting a login and the callback are GET-only: both are top-level browser
// navigations. Any other method on those paths is passed through. Handoff
// redemption is POST-only on the handoff path, matched exactly, and only while
// redemption is on: with a CallbackSuccess conveying the login instead, no
// code is ever issued and that path is passed through to the application.
// Back-channel logout is POST-only under its prefix, and needs no credential:
// the signed logout token is the credential.
func (i *oidcInterceptor) Intercept(ex *Exchange, next Next) error {
	path := ex.Request.Path()

	if ex.Request.Method() == http.MethodPost {
		// Redemption spends a credential, so it is POST-only: nothing a link,
		// an image tag or a prefetch triggers may reach it. With redemption
		// off no code is ever issued, and the path is the application's.
		if i.redeemer != nil && path == i.handoffPath.at() {
			return i.redeem(ex)
		}

		if provider := providerSegment(path, i.backchannelPath.at()); provider != "" {
			return i.backchannel(ex, provider)
		}

		return next(ex)
	}

	if ex.Request.Method() != http.MethodGet {
		return next(ex)
	}

	if provider := providerSegment(path, i.authorizePath.at()); provider != "" {
		return i.authorize(ex, provider)
	}

	if provider := providerSegment(path, i.callbackPath.at()); provider != "" {
		return i.callback(ex, provider)
	}

	return next(ex)
}

// endpoints declares federated login: starting it and the callback, each the
// prefix and the provider's name, the handoff while redemption is on, and the
// back-channel logout.
func (i *oidcInterceptor) endpoints() []Endpoint {
	const feature = "EnableOIDCLogin"

	eps := []Endpoint{
		declare(feature, "WithOIDCAuthorizePath", OperationSSOLogin, withSegment(i.authorizePath.at(), "provider"),
			MatchSegment, OtherMethodsPassThrough, RequiresNothing, http.MethodGet),
		declare(feature, "WithOIDCCallbackPath", OperationSSOCallback, withSegment(i.callbackPath.at(), "provider"),
			MatchSegment, OtherMethodsPassThrough, RequiresNothing, http.MethodGet),
	}

	if i.redeemer != nil {
		eps = append(eps, declare(feature, "WithOIDCHandoffPath", OperationSSOHandoff, i.handoffPath.at(),
			MatchExact, OtherMethodsPassThrough, RequiresNothing, http.MethodPost))
	}

	return append(eps, declare(feature, "WithOIDCBackchannelLogoutPath", OperationSSOBackchannelLogout,
		withSegment(i.backchannelPath.at(), "provider"), MatchSegment, OtherMethodsPassThrough, RequiresNothing, http.MethodPost))
}
