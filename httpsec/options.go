package httpsec

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/recovery"
	"github.com/kartaladev/scrty/session"
)

// ErrConfig is the wiring fault every option is refused with.
//
// It never reaches a client: a chain that does not build serves no traffic, so
// a consumer matches it once, at start-up, and does not have to know which
// option produced it to tell a configuration mistake from a refusal.
var ErrConfig = errors.New("httpsec: invalid configuration")

// newConfigError reports a wiring fault, wrapping ErrConfig so that a consumer
// matches every one of them with one errors.Is and the message still names the
// option and the dependency at fault.
func newConfigError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, args...))
}

// checkCookieTTL refuses a ceremony cookie whose lifetime, ttl, is not a whole
// number of seconds. The cookie's Max-Age is whole seconds, so a fractional
// lifetime would be truncated and the cookie would expire before what it
// binds does. It checks nothing when set is false, because no cookie is
// written then. The bound has no override: choose a lifetime in whole seconds.
func checkCookieTTL(option, what string, ttl time.Duration, set bool) error {
	if set && (ttl < time.Second || ttl%time.Second != 0) {
		return newConfigError("%s binds a cookie to %s, %s, which must be a whole number of seconds, at least one",
			option, what, ttl)
	}

	return nil
}

// defaultIPv6SourcePrefix is the prefix length IPv6 clients are counted by. It
// matches the rate-limiting default, so a consumer who configures neither gets
// one consistent answer about what "one source" means.
const defaultIPv6SourcePrefix = 64

// defaultIPv6AggregatePrefix is the prefix length the chain also counts IPv6
// clients by, as an aggregate over the sources inside it. A /56 is the
// allocation a residential customer commonly receives: 256 /64s that one
// client can rotate through.
const defaultIPv6AggregatePrefix = 56

// defaultIPv6AggregateMultiplier is how many times a flow's own limit its IPv6
// aggregate allows, since the aggregate is shared by every source inside it.
const defaultIPv6AggregateMultiplier = 4

// maxIPv6SourcePrefix is the width of an IPv6 address, and so the narrowest a
// source can be counted at: one prefix per address.
const maxIPv6SourcePrefix = 128

// defaultRefusalLogInterval is how often one refusal key is written. A refusal
// is driven by whoever is being refused, so an unsampled one is a log flood an
// attacker chooses the size of.
const defaultRefusalLogInterval = time.Minute

// Option configures a chain.
//
// Every option either takes effect or is refused when the chain is built: none
// is documented away, and none is silently ignored. A nil Option is skipped, so
// a consumer assembling the slice conditionally need not filter it.
type Option func(*config) error

// config is what the options accumulate before the chain is built. New
// validates it and only then builds a Chain, so a chain that exists is one
// whose every option took effect.
type config struct {
	registrations []registration

	// basePath is what WithBasePath was given, settled by settleBasePath once
	// every option has run: judged, with one trailing slash dropped. It is empty
	// for none. basePathGiven tells "not given" from "given empty", which is
	// refused.
	basePath      string
	basePathGiven bool

	// routeCheckWaived records WithoutBasePathRouteCheck.
	routeCheckWaived bool

	// seq counts registrations so two interceptors at one slot stay in the
	// order they were registered in, which sorting alone would not preserve.
	seq int

	// enabled holds one dependency check per built-in the consumer enabled.
	enabled []enabledBuiltIn

	// wiring holds what each enabled built-in still has to be handed once the
	// chain exists. An Enable* option runs before the options that follow it,
	// so an interceptor reading c.engine or c.logger at that moment would
	// capture a setting a later option was about to replace.
	wiring []func(*Chain)

	// afterWiring holds the checks that can judge only what the wiring leaves
	// behind. They run once every wiring step has, so no option's position
	// among the others changes what they see.
	afterWiring []func() error

	// handOver is the one step that hands something outside the chain a value it
	// may refuse: the provider's user-code entry throttle. It runs after every
	// check, so a chain refused for any other reason hands nothing over, and
	// before the commits, which cannot fail. There is one, because a second
	// fallible step after it could fail once it had already changed something.
	handOver func() error

	// commits hold the steps that change something outside the chain, such as a
	// session manager the consumer goes on using. They run after every check, so a
	// refused build leaves that thing as it found it, and none of them can fail.
	commits []func()

	// events is the sink EnableSecurityEvents was given, and nil without one.
	events event.Sink

	engine *policy.Engine
	logger *slog.Logger

	// The single-value options record that they were given, so a second call,
	// even with the same value, is refused rather than silently replacing the
	// first.
	loggerGiven, clockGiven, engineGiven, limiterFactoryGiven, errorHandlerGiven bool

	// limiterFactory is the factory WithRateLimiterFactory gave, and nil when
	// the consumer gave none (see rateLimiterFactory).
	limiterFactory ratelimit.LimiterFactory

	// keyer is what every source guard the chain builds keys a client address
	// by, built at assembly from ipv6Prefix.
	keyer *ratelimit.SourceKeyer

	// enrolmentLifetime is how long a session marked for an enrolment
	// challenge may live: its deadlines are lowered to at most this far from
	// the mark. It starts at defaultEnrolmentLifetime and is replaced by the
	// enrolment interceptor's own configuration.
	enrolmentLifetime time.Duration

	// clock is the time source the chain and the components it builds read. It
	// starts as clock.System() and is replaced by WithClock.
	clock clock.Clock

	// consumerEnforced holds the challenge kinds of the consumer's own that
	// WithChallengeEnforcer declared this chain enforces.
	consumerEnforced map[policy.ChallengeKind]bool

	// builtInGates holds the built-in challenge kinds whose own built-in gate
	// is enabled on this chain, each recorded by the Enable option that
	// registers that gate through enableGate. It is what makes a built-in kind
	// count as enforced: an interceptor that merely occupies the gate's slot
	// does not.
	builtInGates map[policy.ChallengeKind]bool

	// sessions is the manager the chain records activity through: the first one
	// any enabled built-in was wired to. A deployment has one session store, so
	// taking it from the built-ins costs the consumer no second declaration,
	// and a chain that resolves no session has nothing to record.
	sessions *session.Sessions

	// sessionsExplicit records that WithSessions set sessions, which no
	// built-in's manager then replaces.
	sessionsExplicit bool

	// sessionManagers is every session manager the chain was wired with,
	// whichever built-in it was given to. sessions is one of them.
	sessionManagers []*session.Sessions

	// oidcProvider is what EnableOIDCProvider configured, and nil without it.
	oidcProvider *oidcEndpoints

	// sessionBearer records that EnableSessionBearer is on: the chain's bearer
	// mode is the session reference, so every credential-issuing endpoint
	// issues the session's identifier and none may be given a token
	// generator.
	sessionBearer bool

	// sessionCookie records that EnableSessionCookie is on: the chain is a
	// cookie chain, so every credential-issuing endpoint issues no credential
	// of its own and none may be given a token generator; the session's
	// identifier is handed out as the session cookie, by the delivery step
	// (config.delivery), once the session is stored.
	sessionCookie bool

	// bindingVerifiers names the enabled features that verify bound
	// credentials: the option names of the built-ins that check a token's
	// binding to a DPoP key or a client certificate. EnableDPoP's and
	// EnableCertificateBinding's construction checks read it once
	// every option has applied, so the order of options does not matter. It is
	// internal on purpose: every feature that can join it is a built-in option
	// of this package.
	bindingVerifiers []string

	// renewal is the renewal endpoint EnableSessionRenewal registered, and nil
	// while it is off. The bearers' resolution core reads it to let a late
	// renewal through to it alone (sessionResolver.renewal).
	renewal *sessionRenewal

	// authorizer is what the authorization stage publishes for the guards
	// behind it, and what the last EnableAuthorization call named: a chain
	// judges by one authorizer, so a second call replacing the first is the
	// consumer changing their mind rather than two judges disagreeing.
	authorizer authorize.Authorizer

	// authzRules is the centralized rule set, in the order the calls arrived
	// in. It accumulates rather than being replaced, so a consumer assembles
	// one ordered set from as many EnableAuthorization calls as their own
	// wiring is split across.
	authzRules []authorize.Rule[Request]

	// logoutPath is where logout answers, and is empty when the consumer
	// enabled none. It is kept here because the gates have to exempt it, and
	// an exemption configured separately from the endpoint is one a consumer
	// can move half of.
	logoutPath string

	// logout is the registered logout interceptor, nil when the consumer
	// enabled none, kept so a later option can supply the end-session step
	// the consumer left unset.
	logout *logout

	ipv6Prefix int

	// aggregateBits and aggregateMultiplier shape the IPv6 aggregate every
	// source guard also counts by. aggregateExplicit records that
	// WithIPv6Aggregate was given and aggregateOff that WithoutIPv6Aggregate
	// was; both are only recorded by the options and checked at assembly,
	// because the options can come in any order.
	aggregateBits       int
	aggregateMultiplier int
	aggregateExplicit   bool
	aggregateOff        bool

	// recoverer is the account recovery EnableAccountRecovery's endpoints run,
	// built at assembly (wireAccountRecovery), and nil on a chain without
	// recovery. It is kept here so the other built-ins that take part in a
	// recovery — the held-recovery endpoints and login's cancellation of a
	// held recovery — reach the same one.
	recoverer *recovery.Recoverer

	errorHandler func(w http.ResponseWriter, r *http.Request, err error)

	refusalInterval time.Duration
	refusalReporter func(key string, suppressed int)

	// discloseLocks answers a locked account's login with the lock itself
	// (WithLockDisclosure), rather than as a wrong password.
	discloseLocks bool

	// discloseInactive answers a correct password for an inactive account
	// with authenticate.ErrAccountInactive alone (WithInactiveDisclosure),
	// rather than as a wrong password.
	discloseInactive bool

	// proxies is the validated configuration EnableTrustedProxies was given,
	// and nil without it.
	proxies *trustedProxies

	// httpsDeployment is WithHTTPSDeployment's declaration.
	httpsDeployment bool

	// dpop is the proof verifier EnableDPoP built, and nil without it. Both
	// bearer modes and every issuing endpoint read it.
	dpop *dpopVerifier

	// dpopEnabled is set by the option that switches on DPoP-bound tokens. The
	// CORS layer reads it when the chain is built, to allow the DPoP request
	// header and expose DPoP-Nonce and WWW-Authenticate.
	dpopEnabled bool

	// withoutBearerChallenge is WithoutBearerChallenge: a 401 on a chain with a
	// built-in bearer carries no challenge the chain adds.
	withoutBearerChallenge bool

	// certBinding is the certificate binding EnableCertificateBinding built,
	// and nil without it. Both bearer modes and every issuing endpoint read
	// it.
	certBinding *certBinding

	// csrfTokenHeader is the request header CSRF protection reads its token
	// from, and "" when it reads none. The CORS layer reads it when the chain
	// is built, to allow that header.
	csrfTokenHeader string

	// csrfOptOut is set by WithoutCSRFProtection.
	csrfOptOut bool

	// headersOptOut is set by WithoutSecurityHeaders.
	headersOptOut bool

	// cleartextOrigins is set by WithCleartextOrigins.
	cleartextOrigins bool

	// noPrivilegeMemo is set by WithoutPrivilegeMemo.
	noPrivilegeMemo bool

	// roleSwitching is set by WithSwitchableRoles.
	roleSwitching bool

	// challenge is the automation-challenge gate EnableAutomationChallenge
	// configured, and nil without it.
	challenge *challengeGate
}

// enabledBuiltIn is one built-in interceptor the consumer switched on, and the
// check its dependencies must pass before the chain is built.
type enabledBuiltIn struct {
	option string
	check  func() error
}

// enable records that the built-in switched on by option is enabled, and the
// check validate runs for it.
//
// It is the seam every Enable* option is added through: the option captures the
// dependencies it was handed and hands enable a check over them, so validate
// gains no knowledge of any one built-in and every built-in is checked the same
// way, in the order the consumer enabled them.
func (c *config) enable(option string, check func() error) {
	c.enabled = append(c.enabled, enabledBuiltIn{option: option, check: check})
}

// enableGate records that the built-in gate enforcing kind is enabled on this
// chain. Only the Enable option that registers that gate calls it: EnableMFA
// for ChallengeMFA, EnablePasswordChangeGate for ChallengePasswordChange, and
// EnableMFAEnrolment for ChallengeMFAEnrolment.
func (c *config) enableGate(kind policy.ChallengeKind) {
	if c.builtInGates == nil {
		c.builtInGates = make(map[policy.ChallengeKind]bool, len(builtInEnforcers))
	}

	c.builtInGates[kind] = true
}

// wire records what a built-in still has to be handed once the chain exists.
func (c *config) wire(fn func(*Chain)) {
	c.wiring = append(c.wiring, fn)
}

// checkAfterWiring records a check that judges what the wiring leaves behind. A
// failure refuses the chain.
func (c *config) checkAfterWiring(check func() error) {
	c.afterWiring = append(c.afterWiring, check)
}

// handOverLast records the chain's one fallible step that changes something outside
// it. It runs once every check has passed, as the last thing that may refuse the
// chain. A second call is a library bug, and panics rather than silently ordering
// two fallible steps.
func (c *config) handOverLast(step func() error) {
	if c.handOver != nil {
		panic("httpsec: internal: a second fallible hand-over was registered")
	}

	c.handOver = step
}

// commit records a step that must run only once the build can no longer be refused.
func (c *config) commit(step func()) {
	c.commits = append(c.commits, step)
}

// addSessionManager records a manager the chain was wired with. Asking whether
// every one of them meets a requirement must not depend on which came first.
func (c *config) addSessionManager(m *session.Sessions) {
	if m != nil && !slices.Contains(c.sessionManagers, m) {
		c.sessionManagers = append(c.sessionManagers, m)
	}
}

// useSessions records the session manager an enabled built-in was wired to, so
// the chain's own activity write-back has one without the consumer declaring it
// twice.
//
// The first one wins, unless WithSessions set one, and a nil one is ignored: a deployment has one session
// store, and the built-in whose dependency is missing is refused by its own
// check rather than by this one.
func (c *config) useSessions(m *session.Sessions) {
	c.addSessionManager(m)

	if c.sessions == nil && !c.sessionsExplicit && m != nil {
		c.sessions = m
	}
}

// WithoutPrivilegeMemo turns off the per-request privilege memo, so every
// privilege check loads the role's privileges from the consumer's store.
//
// Default: the chain attaches a new memo (authorize.WithRequestMemo) to every
// request it runs, before any interceptor, guard or handler, so a request that
// passes a route guard and then asks for the caller's allowed actions loads the
// active role once. The memo belongs to that request alone and is never carried
// to another. Turn it off for a deployment that must see a privilege change
// made in the middle of one request, at the price of one load per check.
func WithoutPrivilegeMemo() Option {
	return func(c *config) error {
		c.noPrivilegeMemo = true

		return nil
	}
}

// WithSwitchableRoles lets an authenticated caller switch the role they
// act under to another role they hold, through Chain.SwitchActiveRole, which
// records the choice on their session.
//
// With it, every request resolved by a session-bound authenticator
// (EnableBearerToken, EnableSessionBearer) makes the session's selected role
// its active role while the user still holds a grant of that name in force at
// the chain's clock, and the primary grant otherwise, as if nothing were
// selected. A selection never adds a role the user does not hold: a grant
// removed, ended or not yet started since it was selected makes the primary
// grant active again on the next request, never another grant.
//
// The selection is recorded through the session manager's store
// (session.Store.SelectRole). A chain with no session manager at all, which
// could record nothing, is refused by New with a configuration error. The
// check runs once every option has been applied, so the option's position
// among the others does not matter. Giving it twice is the same as giving it
// once.
//
// Default: off. Chain.SwitchActiveRole returns ErrRoleSwitchingDisabled, and a
// selection a session recorded while switching was on is ignored: the primary
// grant is active.
func WithSwitchableRoles() Option {
	const option = "WithSwitchableRoles"

	return func(c *config) error {
		if c.roleSwitching {
			return nil
		}

		c.roleSwitching = true

		c.checkAfterWiring(func() error {
			if len(c.sessionManagers) == 0 {
				return newConfigError("%s needs a session manager to record the selected role in: "+
					"enable a session-bound authenticator such as EnableSessionBearer", option)
			}

			return nil
		})

		return nil
	}
}

// WithSessions sets the session manager the chain itself uses: the one
// that records a session's activity after the handler, and the one a mark from
// Exchange.EvaluatePerRequest is stored through.
//
// It is what a chain needs when its only session-resolving interceptor is the
// consumer's own, published through Exchange.PublishSession, and no built-in
// was wired to a manager. It takes precedence over the manager of any built-in
// whatever the order of the options; the built-ins keep using the manager they
// were given.
//
// With a built-in bearer (EnableBearerToken or EnableSessionBearer), the
// explicit manager must be that bearer's: New refuses any other with a
// configuration error, in either option order, because activity and rotation
// written through a manager the bearer does not read would end sessions in use.
// A chain with no built-in bearer is not checked.
//
// A nil manager is refused with a configuration error, since it would read as
// "activity is recorded" while nothing was.
//
// Default: the manager of the first enabled built-in that was wired to one.
// A chain with none records no activity and refuses to store an enrolment mark.
func WithSessions(sessions *session.Sessions) Option {
	return func(c *config) error {
		if err := requireDep("WithSessions", "session manager", sessions); err != nil {
			return err
		}

		c.sessions = sessions
		c.sessionsExplicit = true
		c.addSessionManager(sessions)
		return nil
	}
}

// register records i at slot at, keeping the sequence that decides which of two
// interceptors sharing a slot runs first.
func (c *config) register(i Interceptor, at Order) {
	c.registrations = append(c.registrations, registration{interceptor: i, order: at, seq: c.seq})
	c.seq++
}

// eachInterceptor runs fn against every registered interceptor of type T, in
// registration order, and stops at the first error.
//
// Each built-in that has to finish assembling itself after every option has
// been applied walks the registrations looking for its own interceptor. The
// walk is the same every time and only the type differs, so they share this
// rather than each keeping a copy that can drift from the others. The
// per-built-in functions stay separate, because the order they are called in
// is what decides which of two misconfigured built-ins reports first.
func eachInterceptor[T any](c *config, fn func(T) error) error {
	for _, r := range c.registrations {
		i, ok := r.interceptor.(T)
		if !ok {
			continue
		}

		if err := fn(i); err != nil {
			return err
		}
	}

	return nil
}

// validate reports the first wiring fault, naming the option and the dependency
// at fault so the consumer fixes it without reading library source.
//
// It runs once every option has been applied, because a built-in's dependencies
// may be set by the Enable* option and refined by the sub-options that follow
// it, and checking half an option's worth of configuration would report a fault
// the next option was about to fix.
func (c *config) validate() error {
	if err := c.validateAggregate(); err != nil {
		return err
	}

	for _, e := range c.enabled {
		if err := e.check(); err != nil {
			return err
		}
	}

	if err := c.refuseCookiesWithoutCSRF(); err != nil {
		return err
	}

	if err := c.refuseCookiesWithoutFramingProtection(); err != nil {
		return err
	}

	return c.checkExplicitSessions()
}

// checkExplicitSessions refuses an explicit session manager other than the one
// a built-in bearer loads sessions from. Activity would otherwise be recorded
// where the bearer never reads, so sessions in use would idle-expire, and a
// second factor would rotate a session the bearer cannot find. With no
// built-in bearer there is nothing to compare, which is what the option is for.
func (c *config) checkExplicitSessions() error {
	if !c.sessionsExplicit {
		return nil
	}

	if bearer := bearerSessions(c); bearer != nil && bearer != c.sessions {
		return newConfigError("WithSessions was given a manager other than the one " +
			"EnableBearerToken or EnableSessionBearer resolves sessions through, so activity " +
			"and second-factor rotation would be written where the bearer never reads; give " +
			"both the same manager, or leave WithSessions out")
	}

	return nil
}

// requireDep refuses a dependency that is absent, or present but holding a
// typed nil.
//
// (*T)(nil) inside an interface is not nil to ==, which is exactly what an
// unchecked constructor error hands over: without this the wiring looks
// complete and the first request panics. option names the option that wanted
// the dependency and dependency names the dependency itself, so the message is
// actionable on its own.
func requireDep(option, dependency string, v any) error {
	if nilcheck.IsNil(v) {
		return newConfigError("%s needs a %s", option, dependency)
	}
	return nil
}

// New builds the chain.
//
// It applies every option in turn, validates what they set, and returns no
// chain at all when anything cannot take effect: there is no partly-configured
// chain to accidentally serve traffic with. A consumer who passes no options
// gets a usable chain with the library's defaults and no built-in interceptors
// enabled.
func New(opts ...Option) (*Chain, error) {
	c := &config{
		logger:     ctxlog.Routing(),
		ipv6Prefix: defaultIPv6SourcePrefix,

		aggregateBits:       defaultIPv6AggregatePrefix,
		aggregateMultiplier: defaultIPv6AggregateMultiplier,
		refusalInterval:     defaultRefusalLogInterval,

		enrolmentLifetime: defaultEnrolmentLifetime,

		clock: clock.System(),
	}

	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(c); err != nil {
			return nil, err
		}
	}

	// Judged once every option has run, so where WithBasePath stands among the
	// others changes nothing. Then every built-in's paths are resolved against
	// it, before validate, so each check and everything wired from a path reads
	// where the endpoint answers.
	if err := c.settleBasePath(); err != nil {
		return nil, err
	}

	c.resolvePaths()

	// A consumer's path that repeats the base path is refused before validate,
	// whose checks read resolved paths and would otherwise refuse a doubled
	// one with advice to register or state the doubled URL. Paths whose
	// serving wiring settles are judged in build's late pass instead.
	if err := c.checkBaseRepeatsEarly(); err != nil {
		return nil, err
	}

	if err := c.validate(); err != nil {
		return nil, err
	}

	return c.build()
}

// checkTouchInterval refuses a chain whose session manager coalesces activity
// writes over an interval that an idle-timeout policy in the engine does not
// exceed. The stored last-access time can be up to one interval stale, so such
// a policy could refuse a session that is in constant use. A manager that
// writes on every touch (interval zero), a chain with no manager, and an engine
// with no idle policy are all accepted. Only policies registered in the engine
// before New runs are checked.
func (c *config) checkTouchInterval() error {
	if c.sessions == nil || c.engine == nil {
		return nil
	}

	interval := c.sessions.TouchInterval()
	if interval <= 0 {
		return nil
	}

	for _, idle := range c.engine.IdleTimeouts() {
		if idle <= interval {
			return newConfigError("the session manager coalesces activity over %s, but a policy enforces an idle timeout of %s: "+
				"the stored last access can be up to one interval stale, so the idle timeout must be longer than the interval",
				interval, idle)
		}
	}

	return nil
}

// build freezes the validated configuration into the chain that serves it.
func (c *config) build() (*Chain, error) {
	// Before anything is built: a challenge nothing enforces is the one wiring
	// mistake on this chain that has no symptom at all.
	if err := c.refuseUnenforcedChallenges(); err != nil {
		return nil, err
	}

	// Before any source guard is built: every guard the chain builds keys its
	// clients by this one keyer, so WithIPv6SourcePrefix reaches all of them.
	keyer, err := ratelimit.NewSourceKeyer(ratelimit.WithIPv6SourcePrefix(c.ipv6Prefix))
	if err != nil {
		return nil, newConfigError("WithIPv6SourcePrefix could not build the source keyer: %s", err)
	}

	c.keyer = keyer

	// The second factor is handed the rest of its wiring here, because both
	// halves of it depend on options that may be applied after EnableMFA: the
	// logout path it exempts, and the logger its throttle writes through.
	if err := c.wireMFA(); err != nil {
		return nil, err
	}

	// The password-change gate exempts the chain's logout, which may be
	// configured after EnablePasswordChangeGate, so it is handed over here.
	c.wirePasswordChange()

	// A capped lockout policy holds only what its own view records, so a
	// password login handed any other store would disarm the cap silently.
	if err := c.checkAttemptViews(); err != nil {
		return nil, err
	}

	// A lockout policy counts racing guesses only when each login charges it
	// before the password check, which needs an attempt store offering the
	// charge.
	if err := c.checkAttemptChargers(); err != nil {
		return nil, err
	}

	// An interval that coalesces activity writes leaves the stored last-access
	// time up to one interval stale, which an idle policy no longer than that
	// would read as an idle session.
	if err := c.checkTouchInterval(); err != nil {
		return nil, err
	}

	// The enrolment path takes the enrollable methods EnableMFA was given and the
	// chain's sessions and logout path, any of which an option applied after
	// EnableMFAEnrolment may still have set.
	if err := c.wireMFAEnrolment(); err != nil {
		return nil, err
	}

	// The passkey endpoints are checked against every other path, and handed
	// the enrolment path when it enrols the passkey method, which
	// wireMFAEnrolment has just settled.
	if err := c.wirePasskeys(); err != nil {
		return nil, err
	}

	if err := c.wireMagicLink(); err != nil {
		return nil, err
	}

	if err := c.wirePasswordReset(); err != nil {
		return nil, err
	}

	if err := c.wireOIDCLogin(); err != nil {
		return nil, err
	}

	if err := c.wireAPIKey(); err != nil {
		return nil, err
	}

	if err := c.wireSessionBearer(); err != nil {
		return nil, err
	}

	if err := c.wireSessionCookie(); err != nil {
		return nil, err
	}

	// Form login and Basic share one password-login guard, so it is settled
	// once both have been registered and every limiter option applied.
	if err := c.wirePasswordLogin(); err != nil {
		return nil, err
	}

	// Account recovery builds its Recoverer here: its password proof is the
	// chain's form login, and its logger is the chain's, either of which may
	// be configured after EnableAccountRecovery.
	if err := c.wireAccountRecovery(); err != nil {
		return nil, err
	}

	// The challenge verifier stands in front of the flows it was selected for,
	// whichever order their options and EnableAutomationChallenge came in.
	if err := c.wireChallenge(); err != nil {
		return nil, err
	}

	// The provider's endpoint groups settle here, so that what one registers with
	// CSRF protection is there when that reads it, below.
	if err := c.wireOIDCProvider(); err != nil {
		return nil, err
	}

	// Once the provider is wired, whose endpoints answer their own challenges,
	// and every bearer and DPoP option has been applied.
	if err := c.wireBearerChallenge(); err != nil {
		return nil, err
	}

	// Every built-in that reads the Authorization header is registered by now,
	// so the one refusal of a repeated header goes in front of them if any is.
	c.wireAuthorizationRepeat()

	// CSRF protection reads the CORS origins, the OIDC back-channel path and
	// the cookie authenticators, any of which an option applied after
	// EnableCSRFProtection may have set, and hands each first factor whether
	// its sign-ins carry a token.
	if err := c.wireCSRF(); err != nil {
		return nil, err
	}

	// Both layers' origins are settled now, whichever order their options and
	// WithCleartextOrigins came in, and CSRF protection holds its inherited
	// origins.
	if err := c.checkCleartextOrigins(); err != nil {
		return nil, err
	}

	// The repeat check's late pass judges the paths whose serving wiring
	// settles (the recovery start, finish, cancel and saved codes, the
	// handoff) once every built-in is wired, so a path set for one that is off
	// is not judged. Before the inventory and its collision check, so a doubled
	// path is refused as one, not as whatever it collides with.
	if err := c.checkBaseRepeats(); err != nil {
		return nil, err
	}

	// The inventory is collected once every built-in is wired, so it lists only
	// the operations the assembled configuration enables (the recovery start,
	// the handoff, the saved codes), at their resolved paths, in the order the
	// chain will run them.
	endpoints, err := collectEndpoints(c.ordered())
	if err != nil {
		return nil, err
	}

	// Judged over the full inventory: operations that wiring turns on
	// (the recovery start and saved codes, the handoff) are listed only now.
	if err := checkCollisions(endpoints); err != nil {
		return nil, err
	}

	// After the shared check, so two declared operations on one path are
	// refused there, naming both settings; a duplicate route that no declaration
	// explains is a broken library invariant, reported as one.
	if c.oidcProvider != nil {
		if err := c.oidcProvider.checkRoutes(); err != nil {
			return nil, err
		}
	}

	if err := checkStaleRoutes(c, endpoints); err != nil {
		return nil, err
	}

	// Activity is recorded for every chain, with no option to enable: a session
	// whose idle deadline stops moving while its owner is using it is logged
	// out mid-work, and that is not a behaviour worth being able to switch off.
	// It is registered last, so a consumer's own interceptor at the same slot
	// wraps it and still sees the request on the way back out.
	touch := &sessionTouch{sessions: c.sessions}
	c.register(touch, OrderSessionTouch)
	c.wire(touch.wire)

	// Authorization is registered for every chain too, with no option to leave
	// it out: the stage is where the guards behind the chain find the authorizer
	// they judge by, and a chain that published none would leave every one of
	// them refusing. With no rules it enforces nothing centrally, which is the
	// consumer saying authorization belongs at the operations.
	stage := &authorization{authorizer: c.authorizer}

	if len(c.authzRules) > 0 {
		rules, err := authorize.NewRules(c.authzRules...)
		if err != nil {
			return nil, newConfigError("EnableAuthorization was given a rule set that "+
				"could not be built: %s", err)
		}

		stage.rules = rules
	}

	c.register(stage, OrderAuthorizer)
	// The stage learns which gates this chain registers, and the second-factor
	// methods, once the chain exists (decision 3's backstop needs both).
	c.wire(stage.wire)

	chain := &Chain{
		registrations:     c.ordered(),
		engine:            c.engine,
		logger:            c.logger,
		loggerGiven:       c.loggerGiven,
		enrolmentLifetime: c.enrolmentLifetime,
		enforced:          c.enforcedChallenges(),
		mfa:               c.mfaOf(),
		errorHandler:      c.errorHandler,
		refusalInterval:   c.refusalInterval,
		refusalReporter:   c.refusalReporter,
		reportRefusals:    c.refusalLogReporter(),
		clients:           newClientResolver(c),
		csrfOptOut:        c.csrfOptOut,
		privilegeMemo:     !c.noPrivilegeMemo,
		events:            newEventEmitter(c),
		endpoints:         endpoints,
	}

	// The sampler is built here rather than by the option, because the default
	// reporter writes through the chain's logger and there is no chain until
	// every option has been applied.
	chain.sampler = newRefusalSampler(c.refusalInterval, chain.reportRefusals)

	chain.perRequest = &perRequestPhase{
		engine:            c.engine,
		sessions:          c.sessions,
		enrolmentLifetime: c.enrolmentLifetime,
		enforced:          chain.enforced,
		now:               c.now,
		dpop:              c.dpop,
		certBinding:       c.certBinding,
		roleSwitching:     c.roleSwitching,
	}

	// The built-ins are wired last, because each of them reads settings — the
	// engine, the logger — that an option applied after its own Enable may
	// still have replaced.
	for _, w := range c.wiring {
		w(chain)
	}

	for _, check := range c.afterWiring {
		if err := check(); err != nil {
			return nil, err
		}
	}

	if c.handOver != nil {
		if err := c.handOver(); err != nil {
			return nil, err
		}
	}

	for _, step := range c.commits {
		step()
	}

	// The registrations are settled, so the fold every request runs is built
	// here, once, rather than on the first request.
	chain.foldOnce.Do(chain.buildFold)

	return chain, nil
}

// WithPolicyEngine evaluates every policy phase through engine.
//
// Default: no engine, under which every phase allows and the chain's decisions
// rest on authentication and authorization alone. Supply one to have lockout,
// second-factor and session policies judge each phase.
//
// A nil engine is refused: it would read as "no policies" while the consumer
// believed their policies were running. Given twice, New refuses the chain.
//
// Register every policy on engine before the chain is built. Assembly checks that
// each challenge a registered policy can raise has something on the chain to
// enforce it, and can only see the policies registered by then. A policy added
// afterwards escapes that check; a challenge it raises that nothing enforces is
// refused at runtime instead, with an error wrapping ErrConfig, on every
// request that raises it.
func WithPolicyEngine(engine *policy.Engine) Option {
	return func(c *config) error {
		if c.engineGiven {
			return newConfigError("WithPolicyEngine was given twice; one chain has one policy engine")
		}

		c.engineGiven = true

		if err := requireDep("WithPolicyEngine", "policy engine", engine); err != nil {
			return err
		}

		c.engine = engine
		return nil
	}
}

// WithChallengeEnforcer declares that this chain enforces kind, a challenge
// kind of the consumer's own, through a gate the consumer registered with
// RegisterInterceptor.
//
// Default: none. Without it, a chain whose policies declare a kind the library
// does not know (through policy.Challenger) refuses to assemble, because a
// challenge nothing enforces marks the session and serves it anyway. This
// option is how a consumer who wrote both halves — the policy and its gate —
// tells the chain the pairing exists. The chain takes the declaration on trust:
// it cannot tell what the consumer's gate does.
//
// At login, a declared kind refuses with a ChallengeError like any other. Per
// request, the bearer cannot mark it on the session, so it records it on the
// exchange and continues: the declared gate, registered after the bearer,
// reads it with Exchange.RaisedChallenge and refuses or resolves the request.
// Declaring the kind is the consumer's statement that such a gate exists.
//
// A declared kind raised at login is refused with a ChallengeError carrying a
// session and a token, but the session records nothing of it: the library has
// no field for a kind it does not know, and the token's later requests reach
// the consumer's gate only through the per-request phase. So the consumer's
// policy must also raise the kind per request, or its gate never sees it and
// the token issued with the refusal reaches everything the gate guards.
//
// It is for consumer kinds only. A built-in kind (ChallengeMFA,
// ChallengePasswordChange, ChallengeMFAEnrolment) is enforced only by its own
// built-in gate (EnableMFA, EnablePasswordChangeGate, EnableMFAEnrolment), and
// declaring one here could only silence the check for it, so it is refused, as
// is ChallengeNone. There is no option to switch the
// check off.
//
// A request raising a declared kind is refused on every passkey registration
// and management endpoint, since the gate enforcing the kind may sit after
// them. A gate that lets passkey registration through to resolve its kind
// names the kind in WithPasskeyRegistrationResolving.
func WithChallengeEnforcer(kind policy.ChallengeKind) Option {
	return func(c *config) error {
		if kind == policy.ChallengeNone {
			return newConfigError("WithChallengeEnforcer was given ChallengeNone, which is not a challenge")
		}

		if err := refuseGateOnly(kind, "WithChallengeEnforcer was given"); err != nil {
			return err
		}

		if b, ok := builtInEnforcers[kind]; ok {
			return newConfigError("WithChallengeEnforcer was given %s, which the library enforces "+
				"through its own gate: add %s instead", kind, b.option)
		}

		if c.consumerEnforced == nil {
			c.consumerEnforced = make(map[policy.ChallengeKind]bool)
		}

		c.consumerEnforced[kind] = true

		return nil
	}
}

// WithLogger writes the chain's own records through logger.
//
// Default: the logger of an enclosing chain handling the request, else
// slog.Default() when the record is written, so a consumer who configures
// logging once for their application sees the chain's records without wiring
// anything here, and a later slog.SetDefault takes effect.
//
// The logger given here is also the one the chain hands to the components it
// runs: a component with no logger option of its own writes its records here
// for a request through this chain. A chain given no logger answers none, so
// with one chain mounted inside another, the innermost chain given a logger
// wins.
//
// A nil logger is refused rather than taken as "log nothing": the records this
// chain writes are refusals and outages, and silently dropping them is not a
// configuration anyone asks for on purpose. Pass a logger over
// slog.DiscardHandler to say so deliberately.
//
// A handler should not block. A record is written on the goroutine that raised it, and
// that includes a call in a caller's transaction: a raising call on a sampled record waits
// for the handler, as every log path of the chain does, so a handler that hangs holds that
// call up.
//
// A record of a failed consumer dependency never carries that dependency's
// error text: it carries a fixed reason and the error's Go type, as the
// package doc's "A dependency's failure never reaches a record or a returned
// error's text" explains, with the deliberate exceptions it names. A consumer
// who wants a dependency's own text logs it inside their own implementation of
// the port that failed.
//
// Given twice, New refuses the chain.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) error {
		if c.loggerGiven {
			return newConfigError("WithLogger was given twice; one chain has one logger")
		}

		c.loggerGiven = true

		if err := requireDep("WithLogger", "logger", logger); err != nil {
			return err
		}

		c.logger = logger
		return nil
	}
}

// WithRateLimiterFactory builds every limiter the chain builds through factory, each
// under its flow's namespace with that flow's own limit and window, so a
// consumer who moves the counts to shared storage keeps every flow's policy.
//
// Default: an in-memory limiter per flow, counting in this process alone and
// writing its one per-replica warning through the chain's logger. Behind N
// replicas every limit is effectively N times higher; supply a factory over
// storage the replicas share when one limit has to hold across a fleet.
//
// Precedence, at every site: a limiter the flow was given (WithAPIKeyLimiter,
// WithMagicLinkLimiter, WithOIDCHandoffLimiter, PasswordlessLimiter,
// WithRecoveryLimiter, WithRecoveryStartLimiter, WithRecoveryUserLimiter,
// WithMFAVerifyLimiter, WithEnrolmentBeginLimiter, WithEnrolmentConfirmLimiter)
// wins, and factory is never asked for that flow; then factory; then the in-memory default.
//
// The namespaces are fixed: "api-key", "magic-link-redeem", "oidc.handoff",
// "passkey-login", "account-recovery" and "account-recovery-start" for the
// source guards, and "mfa-verify", "mfa-enrol-begin", "mfa-enrol-confirm" and
// "recovery-user" for the user-keyed limits of the components the chain builds
// (the package documentation's "Rate limits" lists each with its default). factory
// does not reach a component the consumer built and handed over, such as the
// passkey.Passkeys or the recovery.Codes; those take their own factory option.
//
// For the user-keyed second-factor flows, a shared limiter in
// ratelimit.UnavailableFallbackToLocal mode is the recommended choice: during
// an outage of the shared store each replica still bounds guessing on its own,
// and users are not locked out of sign-in.
//
// The namespaces are fixed, so two chains built from one factory over shared
// storage (PostgreSQL, Redis) share their per-source counters: a source's
// failures on either chain count on both. Give a chain that must count on its
// own, such as an isolated administration chain, a factory of its own. The
// in-memory factory keeps each chain's counters apart.
//
// A nil factory, including an interface holding a nil pointer, is refused. An
// error from factory fails New, naming the option and the namespace. Given
// twice, New refuses the chain.
func WithRateLimiterFactory(factory ratelimit.LimiterFactory) Option {
	return func(c *config) error {
		if c.limiterFactoryGiven {
			return newConfigError("WithRateLimiterFactory was given twice; one chain has one rate-limiter factory")
		}

		c.limiterFactoryGiven = true

		if err := requireDep("WithRateLimiterFactory", "rate-limiter factory", factory); err != nil {
			return err
		}

		c.limiterFactory = factory
		return nil
	}
}

// WithIPv6SourcePrefix counts IPv6 clients by a prefix of bits rather than by
// their full address, in every source guard the chain builds: the
// password-login, API-key, magic-link, OIDC handoff, passwordless begin and
// account-recovery guards.
// Addresses inside one prefix are one source, which shares one allowance and
// one throttled-source record per sampling window.
//
// Default: 64, the narrowest prefix that still costs an attacker something to
// move within. A wider prefix, such as 48, groups a whole allocation into one
// source. A prefix outside 1..128 is refused: 0 would pool every client into
// one bucket, and more than 128 is not an address. IPv4 is always counted per
// address.
//
// The chain also counts IPv6 clients by an aggregate prefix, /56 by default
// (WithIPv6Aggregate, WithoutIPv6Aggregate). A prefix of /56 or wider makes
// that default redundant, so it is skipped; an explicit aggregate must then be
// strictly wider than this prefix, or the chain is refused.
func WithIPv6SourcePrefix(bits int) Option {
	return func(c *config) error {
		if bits < 1 || bits > maxIPv6SourcePrefix {
			return newConfigError(
				"WithIPv6SourcePrefix takes a prefix length in 1..%d, and %d would either pool "+
					"every IPv6 client into one bucket or name no address at all",
				maxIPv6SourcePrefix, bits)
		}

		c.ipv6Prefix = bits
		return nil
	}
}

// aggregateOn reports whether the source guards also count IPv6 clients by an
// aggregate prefix: unless WithoutIPv6Aggregate was given, when the consumer
// asked for one, or when the default /56 is wider than the source prefix.
func (c *config) aggregateOn() bool {
	if c.aggregateOff {
		return false
	}

	return c.aggregateExplicit || c.ipv6Prefix > defaultIPv6AggregatePrefix
}

// validateAggregate refuses an aggregate that cannot take effect. It runs after
// every option has been applied, so the order the options came in does not
// matter.
func (c *config) validateAggregate() error {
	if c.aggregateExplicit && c.aggregateOff {
		return newConfigError("WithIPv6Aggregate and WithoutIPv6Aggregate contradict each other: " +
			"give one or the other")
	}

	if !c.aggregateExplicit {
		return nil
	}

	if c.aggregateMultiplier < 1 {
		return newConfigError("WithIPv6Aggregate takes a multiplier of at least 1, and %d would "+
			"leave the aggregate unable to admit even one source's allowance", c.aggregateMultiplier)
	}

	if c.aggregateBits < 1 || c.aggregateBits >= maxIPv6SourcePrefix {
		return newConfigError("WithIPv6Aggregate takes a prefix length in 1..%d, and %d would either "+
			"pool every IPv6 client into one bucket or name no wider group than an address",
			maxIPv6SourcePrefix-1, c.aggregateBits)
	}

	if c.aggregateBits >= c.ipv6Prefix {
		return newConfigError("WithIPv6Aggregate must be strictly wider than the source prefix "+
			"(WithIPv6SourcePrefix, %d): an aggregate of /%d would count exactly what the source key does",
			c.ipv6Prefix, c.aggregateBits)
	}

	return nil
}

// WithIPv6Aggregate sets the prefix and the allowance of the aggregate every
// source guard the chain builds also counts IPv6 clients by, so that a client
// rotating through the /64s of its own allocation cannot buy a fresh allowance
// with each one. Every source inside the /bits prefix shares one aggregate
// allowance of multiplier times the flow's own limit, over the flow's window:
// the aggregate counts a failure beside the source's own count, and an attempt
// is refused when either is over its limit.
//
// Default: a /56 at 4 times the flow's limit, over the flow's window, when the
// source prefix (WithIPv6SourcePrefix, default 64) is narrower than /56. The
// default is skipped when the source prefix is /56 or wider, since an aggregate
// no wider than the source would count what the source key already does. An
// explicit WithIPv6Aggregate is never skipped: it is checked instead.
//
// A /56 aggregate leaves a /48 holder 256 /56s, each with its own aggregate,
// and so still 256 times 4 times a flow's allowance; WithIPv6Aggregate(48, n)
// closes that, at the price of throttling every /56 inside the /48 together.
//
// When a flow was given a limiter of its own (WithAPIKeyLimiter and the like),
// "the flow's limit" and "the flow's window" are the ones that limiter reports
// (its Policy), so the aggregate never tightens a limit the consumer chose. A
// limiter that reports a limit below 1 or a non-positive window is refused with
// a configuration error naming the flow, under the default or an explicit
// aggregate, before the factory is asked. So
// is a flow whose limit times the multiplier overflows an int; for the default
// aggregate that means an effectively unbounded consumer limiter, and the
// error points to WithoutIPv6Aggregate or an explicit WithIPv6Aggregate.
//
// Each guard's aggregate limiter is built from the chain's limiter factory
// (WithRateLimiterFactory) under the namespace "<flow>-ipv6-aggregate", for
// example "api-key-ipv6-aggregate", even when the flow was given a limiter of
// its own: the aggregate has no option of its own beyond this one. With the
// in-memory default factory the aggregate counts per replica, even when the
// flow's own limiter is a shared one; a consumer who wants a fleet-wide
// aggregate configures a shared factory with WithRateLimiterFactory.
//
// A prefix outside 1..127, a prefix not strictly narrower than the source
// prefix, a multiplier below 1, and combining it with WithoutIPv6Aggregate are
// refused when the chain is built, whatever order the options came in. IPv4
// clients, including IPv4-mapped IPv6 addresses, have no aggregate.
func WithIPv6Aggregate(bits, multiplier int) Option {
	return func(c *config) error {
		c.aggregateBits = bits
		c.aggregateMultiplier = multiplier
		c.aggregateExplicit = true

		return nil
	}
}

// WithoutIPv6Aggregate turns off the IPv6 aggregate every source guard the
// chain builds would otherwise also count clients by, so that each source is
// limited by its own allowance alone.
//
// Default: a /56 aggregate at 4 times the flow's limit, over the flow's window,
// built from the chain's limiter factory under "<flow>-ipv6-aggregate", and
// skipped when the source prefix (WithIPv6SourcePrefix) is /56 or wider. Turning
// it off gives up the cap on a client rotating through the /64s of its own
// allocation: a /48 holder gets 65536 sources, each with a flow's full
// allowance, and a /56 holder 256. Use it when a limit applied upstream already
// covers that, or when the chain's source prefix is wide enough on its own.
//
// Combining it with WithIPv6Aggregate is a configuration error, whatever order
// the two came in.
func WithoutIPv6Aggregate() Option {
	return func(c *config) error {
		c.aggregateOff = true

		return nil
	}
}

// WithRefusalLogInterval writes at most one record per refusal key per interval.
//
// Default: one minute. An interval of zero or less disables sampling and writes
// every record, which is the documented way to ask for the full stream — it is
// accepted rather than refused, and it is a choice about volume, not a fault.
//
// It also sets the window of the throttled-source records written by the
// source guards the chain builds for EnableFormLogin and EnableBasicAuth,
// EnableAPIKey, EnableMagicLink and EnableOIDCLogin's handoff redemption, one
// per flow and canonical source. The account-recovery guards follow
// WithRecoveryLogInterval, and the passwordless begin guard the passkey
// manager's window (passkey.WithLogInterval), as those endpoints' own records
// do.
func WithRefusalLogInterval(interval time.Duration) Option {
	return func(c *config) error {
		c.refusalInterval = interval
		return nil
	}
}

// WithRefusalLogReporter reports the records sampling suppressed to fn.
//
// Default: a summary record at WARN naming the key and how many records it
// stood for. fn receives the key and the count, and runs on the goroutine whose
// refusal or flush triggered it, so it must be fast and must not panic.
//
// A nil reporter is refused: with no reporter at all the counts for a key that
// goes quiet are simply dropped, and the suppressed totals stop adding up.
// Omit the option to keep the default summary reporter.
//
// fn also receives the counts suppressed by every source guard the chain
// builds — the password-login guard of EnableFormLogin and EnableBasicAuth,
// and those of EnableAPIKey, EnableMagicLink, EnableOIDCLogin's handoff
// redemption, the passwordless begin under EnablePasskeys and both account
// recovery guards — so a throttled source is reported here like the chain's
// own refusals. Each guard keeps its own sampler and window; only where its
// held-back counts go is shared.
//
// The key takes one of two forms. The chain's own refusals use
// "<flow>|<reason>", for example "api-key|no-client-address". A guard's use
// "throttled:<flow>:<canonical source>" for a throttled source and
// "limiter:<flow>:" for a limiter that failed, the latter with an empty
// detail. A canonical IPv6 source contains colons itself, so a guard key splits
// safely only on its first two separators; everything after the second is the
// source.
func WithRefusalLogReporter(fn func(key string, suppressed int)) Option {
	return func(c *config) error {
		if fn == nil {
			return newConfigError(
				"WithRefusalLogReporter was given no reporter; omit it to keep the default " +
					"summary reporter")
		}

		c.refusalReporter = fn
		return nil
	}
}

// WithLockDisclosure answers a login for a locked account with the lock
// itself, instead of as a wrong password.
//
// Default: undisclosed. When the pre-authentication phase refuses with
// lockout.ErrAccountLocked, form login, Basic and account recovery's password
// proof first spend a decoy password verification, through the
// authenticator's authenticate.DecoyVerifier when it implements one, and then
// refuse with errors.Join(authenticate.ErrAuthenticationFailed, reason).
// StatusForError answers that 401, and Basic sets its WWW-Authenticate
// challenge, so neither the status, the headers nor the time taken tells a
// client that the account exists and is locked. The lock is not lost:
// errors.Is(err, lockout.ErrAccountLocked) still holds, and errors.As still
// reaches the *lockout.Error and its wait, so a consumer's own error
// handler can render a lock however it chooses — at which point the
// disclosure is the consumer's. Account recovery turns the joined refusal
// into its own recovery.ErrRefused, keeping it beneath, so a locked account's
// recovery reads as an unknown user's or a wrong code's, and is still
// identifiable as a lock.
//
// With this option the refusal is the policy's reason alone, which
// StatusForError answers 429 Too Many Requests, and no decoy runs. A 429 is not
// a 401, so a disclosed Basic lock carries no WWW-Authenticate header. The
// library writes no Retry-After; a consumer who wants one reads the wait from
// the *lockout.Error. A consumer who needs the 423 Locked status instead
// maps lockout.ErrAccountLocked to it in their own error handler
// (WithErrorHandler on net/http, or the framework's own error handling on gin
// and fiber).
//
// What it gives up: the response tells anyone who can guess a username
// whether that account exists and is locked, which the OWASP authentication
// guidance lists among the responses a login must not give. With login by
// email (authenticate.WithEmailLogin) it tells more: a lock is judged on the
// account an identifier resolves to, so anyone who locks an account through
// its username, by failing its password, can then present candidate emails
// and learn from the disclosed lock which one belongs to that account.
// Leaving locks undisclosed closes this along with the rest.
//
// It governs only the response to a lock, at form login, Basic and account
// recovery's password proof, and nothing else. A lock refusal still counts
// against the source's password-login allowance either way.
func WithLockDisclosure() Option {
	return func(c *config) error {
		c.discloseLocks = true

		return nil
	}
}

// WithCleartextOrigins accepts origins served over cleartext http on a host
// that is not loopback where the chain would otherwise refuse them: in the
// CORS allowlist when CORSPolicy.AllowCredentials is set, and among the origins
// CSRF protection trusts, whether listed with WithCSRFTrustedOrigins or
// inherited from EnableCORS. It is for a deployment whose frontend is served
// over plain http inside a network it trusts.
//
// Default: such an origin, exact or a WithOriginPattern pattern, fails
// construction with ErrConfig naming it. An https origin is always accepted,
// and so is an http origin on a loopback host: "localhost", or a loopback IP
// literal (127.0.0.0/8, [::1], and IPv4-mapped forms such as
// [::ffff:127.0.0.1]). The check is on the lower-cased host as written, never
// on DNS, so "dev.localhost", "localhost." and "127.1" are not loopback. An
// http pattern is never loopback. An http origin CORS allows without
// credentials, and that CSRF protection does not trust, is accepted with or
// without this option, since it is given nothing it could not fetch itself.
//
// What it gives up: a page served over http can be read and rewritten by anyone
// on the network path to it. With this option, a script injected into such a
// page sends requests with the user's cookies, reads the credentialed answers,
// and passes the CSRF check, so whoever controls that path acts as the user.
// A loopback origin is exempt by default because a request to it never leaves
// the machine; left in a production allowlist, it still lets any local process
// serving that port act for the user.
//
// It applies to both places at once, because both grants follow from one fact
// about the deployment. It may be given before or after EnableCORS and
// EnableCSRFProtection. Given on a chain that enables neither, it has nothing
// to apply to and fails construction with ErrConfig. Given where no cleartext
// origin is configured, it is accepted, so a base configuration shared across
// environments may carry it.
func WithCleartextOrigins() Option {
	return func(c *config) error {
		c.cleartextOrigins = true

		return nil
	}
}

// checkCleartextOrigins refuses a cleartext origin the CORS or CSRF layer would
// trust as the user, unless WithCleartextOrigins was given, and refuses that
// option on a chain with neither layer. It runs once every option has been
// applied and CSRF protection has settled its trusted set (wireCSRF), so the
// order of the options does not change its verdict, and inherited origins are
// judged with listed ones.
func (c *config) checkCleartextOrigins() error {
	var (
		cors *corsLayer
		csrf *csrfLayer
	)

	_ = eachInterceptor(c, func(l *corsLayer) error {
		cors = l

		return nil
	})

	_ = eachInterceptor(c, func(l *csrfLayer) error {
		csrf = l

		return nil
	})

	if c.cleartextOrigins && cors == nil && csrf == nil {
		return newConfigError("WithCleartextOrigins was given, but neither EnableCORS nor EnableCSRFProtection is, " +
			"so it has nothing to apply to")
	}

	if cors != nil {
		if err := cors.checkCleartext(c.cleartextOrigins); err != nil {
			return err
		}
	}

	if csrf != nil {
		if err := csrf.checkCleartext(c.cleartextOrigins); err != nil {
			return err
		}
	}

	return nil
}

// WithErrorHandler replaces what a refusal answers with on the net/http chain.
//
// Default: the status StatusForError gives and no body, so nothing the library
// knows reaches a client that the consumer did not choose to send. A handler
// set here receives the response writer, the request and the propagated error
// for every refusal, and the default response is not written: the consumer owns
// the whole answer, including its status.
//
// The request it receives carries the run's values (the resolved client, the
// nonce) but not the run's cancellation or deadline: the answer is still
// written when the run's context ended first, so a handler that must stop on
// the client going away watches the response writer's own connection.
//
// It is refused at construction when nil, because a chain with no way at all to
// answer a refusal would serve the refused request as though it had succeeded.
// Pass the same function to WithGuardErrorHandler so a chain refusal and a
// per-endpoint guard's refusal are rendered alike.
//
// A handler that answers authenticate.ErrUnavailable with 503 reopens the
// oracles StatusForError warns of.
//
// For a ready-made handler that renders every refusal as an RFC 9457 problem
// and delivers a challenge's token, use the prblmsec module
// (github.com/kartaladev/scrty/httpsec/prblmsec) with a prblm handler's Write.
//
// It governs the net/http chain and nothing else, by design. A framework that
// already owns how a request is refused keeps that ownership: on gin the
// refusal goes to gin's error channel, so the consumer's own error middleware
// renders it, and on fiber it goes to fiber's error handler. Setting a handler
// here and mounting the chain on gin or fiber would leave the consumer with two
// places that answer a refusal and no way to tell which one did.
//
// Given twice, New refuses the chain.
func WithErrorHandler(fn func(w http.ResponseWriter, r *http.Request, err error)) Option {
	return func(c *config) error {
		if c.errorHandlerGiven {
			return newConfigError("WithErrorHandler was given twice; one chain has one error handler")
		}

		c.errorHandlerGiven = true

		if fn == nil {
			return newConfigError("WithErrorHandler was given no handler, so a refusal " +
				"would be answered by nothing")
		}

		c.errorHandler = fn

		return nil
	}
}

// WithClock sets the time source the chain reads. Default: clock.System().
//
// These follow the chain's clock: the interceptors and the sampling of their
// logs; the MFA challenge managers and their default store; the MFA
// verification throttle; the source guards; the default limiter factory's
// limiters, including the IPv6 aggregate and enrolment limiters; and the
// recovery core, unless it is given its own recovery.WithClock.
//
// These keep their own clock: the session manager, the token issuer and
// verifier, a challenge store given with WithMFAChallengeStore, a factory given
// with WithRateLimiterFactory and the limiters a consumer gives, and the
// managers a consumer builds. Mismatched clocks are allowed and are not
// checked: a consumer who gives one of these a clock other than the chain's
// owns the difference.
//
// The option governs the chain as a whole, so it may be given with or without
// any interceptor and in any position among the options: it applies to every
// interceptor, whether it is enabled before or after it. A nil clock is a
// configuration error, never a fallback to the system clock. Given twice, New
// refuses the chain.
func WithClock(clock clock.Clock) Option {
	return func(cfg *config) error {
		if cfg.clockGiven {
			return newConfigError("WithClock was given twice; one chain has one time source")
		}

		cfg.clockGiven = true

		if nilcheck.IsNil(clock) {
			return newConfigError("WithClock was given no clock; omit the option to use the system clock")
		}

		cfg.clock = clock

		return nil
	}
}

// checkAttemptViews refuses a chain whose password logins record failures
// into a store other than a view a registered policy requires.
//
// A lockout policy with a cap (lockout.WithFailureStreakLimit) advances an identifier's
// consecutive count only when a failure is recorded through its own view,
// [github.com/kartaladev/scrty/policy/lockout.Policy.Attempts]. Form login or
// Basic handed the bare store would still lock by the window, but would never
// bring anyone closer to a hold: the configuration would read as a cap and
// enforce none. Nothing would show it, so it is refused here rather than
// documented, and there is no option to switch it off. A chain with no
// password login, or whose logins share the view, builds as before, and so
// does any store under a policy without a cap.
//
// A login records into one store, so when two registered policies require
// different views and a password login is enabled, construction fails naming
// both. Only policies registered in the engine before New runs are checked.
//
// Stores are compared as the password-change gate compares them (sameStore),
// so a view handed to both logins is one store.
func (c *config) checkAttemptViews() error {
	if c.engine == nil {
		return nil
	}

	required := c.engine.RequiredAttemptViews()
	if len(required) == 0 {
		return nil
	}

	logins := 0

	if err := eachInterceptor(c, func(*formLogin) error { logins++; return nil }); err != nil {
		return err
	}

	if err := eachInterceptor(c, func(*basicAuth) error { logins++; return nil }); err != nil {
		return err
	}

	// A login records into one store, so two policies that need different
	// views cannot both be satisfied. Without a password login nothing records.
	if logins > 0 {
		for _, r := range required[1:] {
			if !sameView(required[0].View, r.View) {
				return newConfigError("the %q and %q policies require different attempt views, "+
					"but a login records failures into only one store: register only one capped policy", required[0].Policy, r.Policy)
			}
		}
	}

	check := func(field string, attempts policy.AttemptStore) error {
		for _, r := range required {
			if !nilcheck.IsNil(attempts) && sameView(attempts, r.View) {
				continue
			}

			return newConfigError("%s records failures into a store other than the view the %q policy requires: "+
				"give it that policy's view (lockout.Policy.Attempts for an account-lockout policy)", field, r.Policy)
		}

		return nil
	}

	if err := eachInterceptor(c, func(l *formLogin) error {
		return check("FormLoginDeps.Attempts", l.attempts)
	}); err != nil {
		return err
	}

	return eachInterceptor(c, func(b *basicAuth) error {
		return check("BasicAuthDeps.Attempts", b.attempts)
	})
}

// checkAttemptChargers refuses a chain whose password logins cannot charge a
// registered policy that needs each failure charged before the credential is
// checked (policy.AttemptChargeRequirer, which the account-lockout policy
// is): a login whose attempt store offers no lockout.Charger, a bare store or
// a consumer's wrapper around the policy's view that does not forward it,
// could only record after the check, and every guess racing for an identifier
// at the moment its wait lapses would have its password checked. Accepting it
// would silently drop that guarantee, so it is a configuration error naming
// the field. So is the view of a lockout policy the chain does not register
// (foreignView): it charges, but to a policy that judges no request, so the
// registered one never sees the charges. A consumer's wrapper that forwards
// lockout.Charger stays valid. A chain with no such policy keeps recording
// after the check.
//
// Only policies registered in the engine before New runs are checked.
func (c *config) checkAttemptChargers() error {
	if c.engine == nil {
		return nil
	}

	required := c.engine.RequiredAttemptChargers()
	if len(required) == 0 {
		return nil
	}

	check := func(field string, attempts policy.AttemptStore) error {
		if _, ok := chargerOf(attempts); !ok {
			return newConfigError("%s offers no lockout.Charger, which the %q policy needs to charge each login "+
				"before its password is checked: give it that policy's view (lockout.Policy.Attempts), "+
				"or forward lockout.Charger from a wrapper around it", field, required[0].Policy)
		}

		if foreign, ok := foreignView(attempts, required); ok {
			return newConfigError("%s is the view of a %q policy that is not registered in the chain's policy engine: "+
				"its charges would be counted by a policy that judges no request; "+
				"give it the registered policy's view (lockout.Policy.Attempts)", field, foreign)
		}

		return nil
	}

	if err := eachInterceptor(c, func(l *formLogin) error {
		return check("FormLoginDeps.Attempts", l.attempts)
	}); err != nil {
		return err
	}

	return eachInterceptor(c, func(b *basicAuth) error {
		return check("BasicAuthDeps.Attempts", b.attempts)
	})
}

// foreignView reports, by the policy it resembles, whether attempts is
// identifiably the view of a policy the chain does not register: a store of
// the very type of a registered policy's view that is none of the registered
// views. A consumer's wrapper has a type of its own, so it is never taken for
// a foreign view, and a wrapper that forwards lockout.Charger stays valid;
// what it wraps is the consumer's responsibility.
func foreignView(attempts policy.AttemptStore, required []policy.RequiredAttemptView) (string, bool) {
	if nilcheck.IsNil(attempts) {
		return "", false
	}

	resembles := ""

	for _, r := range required {
		if nilcheck.IsNil(r.View) {
			continue
		}

		if sameView(attempts, r.View) {
			return "", false
		}

		if resembles == "" && reflect.TypeOf(attempts) == reflect.TypeOf(r.View) {
			resembles = r.Policy
		}
	}

	return resembles, resembles != ""
}

// sameView reports whether a and b are the same store, and false when either
// is nil.
func sameView(a, b policy.AttemptStore) bool {
	return !nilcheck.IsNil(a) && !nilcheck.IsNil(b) && sameStore(a, b)
}
