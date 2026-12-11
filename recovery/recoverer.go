package recovery

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/depfault"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
)

// IssuedCodePurpose is the one-time purpose issued recovery codes are minted
// under. Its subject is the user reference, never the username.
const IssuedCodePurpose = "account-recovery"

const (
	// defaultIssuedCodeTTL matches a magic link's lifetime.
	defaultIssuedCodeTTL = 15 * time.Minute

	// maxIssuedCodeTTL is NIST SP 800-63B-4's cap on a code sent to an email
	// address.
	maxIssuedCodeTTL = 24 * time.Hour

	// defaultIssuedCodeLimit is how many codes a user may be sent within the
	// one-time manager's issuance window.
	defaultIssuedCodeLimit = 5

	// defaultUserLimit and defaultUserWindow bound failed recoveries per user.
	defaultUserLimit  = 5
	defaultUserWindow = 15 * time.Minute

	// namespaceUser names the per-user recovery limit to a limiter factory.
	namespaceUser = "recovery-user"
)

// ProofKind names one kind of proof a recovery may rest on.
type ProofKind string

// The proof kinds. A recovery needs exactly two, of different kinds, and at
// least one of them a recovery code: ProofSaved or ProofIssued.
const (
	// ProofSaved is a saved recovery code, from the set shown to the user once.
	ProofSaved ProofKind = "saved"
	// ProofIssued is a code emailed to the user by Start.
	ProofIssued ProofKind = "issued"
	// ProofPassword is the user's password, checked by the login authenticator.
	ProofPassword ProofKind = "password"
	// ProofMFA is a code for an MFA method the user is enrolled on. Only a
	// method whose response is one form field and which has no begin step can
	// serve: a challenge method's begin needs a session to bind the challenge
	// to, and a recovery has none yet.
	ProofMFA ProofKind = "mfa"
)

// proofOrder is the canonical order proofs are reported in.
var proofOrder = []ProofKind{ProofSaved, ProofIssued, ProofPassword, ProofMFA}

// Deps are the ports a Recoverer is built over.
type Deps struct {
	// Users resolves the username a recovery names. Required.
	Users identity.UserLoader

	// Sessions creates the session a completed recovery produces. Required.
	Sessions *session.Sessions

	// Records keeps recovery records. Nil selects NewMemoryRecordStore, which
	// holds one process's records only.
	Records RecordStore

	// Sender delivers issued codes and notices. Required whichever proof
	// kinds are enabled, since every completed recovery sends a notice. It
	// must not wait for delivery unless WithSynchronousDelivery is given.
	Sender notify.Sender

	// Codes manages saved recovery codes. Required when saved codes are
	// enabled.
	Codes *Codes
}

// Recoverer runs account recovery: it sends issued codes, checks and spends
// the two proofs a recovery rests on, and completes the recovery at once or
// after a hold.
//
// Build one with NewRecoverer. A Recoverer holds no mutable state after
// construction, and is safe for concurrent use as far as its ports are.
type Recoverer struct {
	users    identity.UserLoader
	sessions *session.Sessions
	records  RecordStore
	sender   notify.Sender
	codes    *Codes

	proofs      []ProofKind
	repudiation string

	issued      *onetime.Tokens
	issuedLimit int
	resolver    mfa.ContactResolver
	messages    Messages

	passwordCheck PasswordCheck
	mfaMethods    map[string]mfa.Method
	checks        []Check
	userLimiter   ratelimit.Limiter
	planner       planner
	risk          func(ctx context.Context, in RiskInput) (time.Duration, error)

	revokeSessions  bool
	grants          GrantRevoker
	sessionLifetime time.Duration
	ids             id.Generator
	issue           IssueFunc

	delay        time.Duration
	window       time.Duration
	cancelLink   *url.URL
	holdStore    onetime.Store
	finishTokens *onetime.Tokens
	cancelTokens *onetime.Tokens

	clock  clock.Clock
	logger *slog.Logger

	// events is the recoverer's own security-event sink (WithSecurityEvents).
	events eventsink.Own
}

// Enabled reports whether kind is one WithProofs enabled. A caller
// serving the recovery uses it to offer only what the recoverer accepts: an
// HTTP layer, for example, answers the endpoint that sends issued codes only
// when ProofIssued is enabled.
func (r *Recoverer) Enabled(kind ProofKind) bool {
	return slices.Contains(r.proofs, kind)
}

// config collects the options before NewRecoverer validates them. The *Set
// flags tell an option given nil apart from one never given.
type config struct {
	proofs      []ProofKind
	repudiation string

	issuedTTL      time.Duration
	issuedStore    onetime.Store
	issuedStoreSet bool
	issuedLimit    int
	resolver       mfa.ContactResolver
	messages       Messages
	syncDelivery   bool

	passwordCheck    PasswordCheck
	passwordCheckSet bool
	mfaMethods       []mfa.Method
	checks           []Check
	userLimiter      ratelimit.Limiter
	userLimiterSet   bool
	userFactory      ratelimit.LimiterFactory
	userFactorySet   bool

	kinds          []AuthenticatorKind
	resetReported  bool
	resetPolicy    ResetPolicy
	resetPolicySet bool

	risk    func(ctx context.Context, in RiskInput) (time.Duration, error)
	riskSet bool

	keepSessions    bool
	grants          GrantRevoker
	grantsSet       bool
	keepGrants      bool
	sessionLifetime time.Duration
	ids             id.Generator
	idsSet          bool
	issue           IssueFunc
	issueSet        bool

	delay        time.Duration
	delaySet     bool
	window       time.Duration
	cancelLink   string
	holdStore    onetime.Store
	holdStoreSet bool

	clock  clock.Clock
	logger *slog.Logger
	events eventsink.Own
}

// Option configures a Recoverer. Every option names the default it replaces.
type Option func(*config)

// WithProofs enables the proof kinds a recovery may combine. There is no
// default: it is required.
//
// At least two kinds are required, since a recovery needs two of different
// kinds, and at least one of them must be ProofSaved or ProofIssued. An unknown
// or repeated kind is a configuration error.
func WithProofs(kinds ...ProofKind) Option {
	return func(c *config) { c.proofs = slices.Clone(kinds) }
}

// WithRepudiationContact sets the text every recovery notice ends with, telling
// a user who did not recover their account whom to contact. There is no
// default: it is required, and empty text is a configuration error, since a
// notice with no way to repudiate the recovery leaves its reader with nothing
// to do.
func WithRepudiationContact(text string) Option {
	return func(c *config) { c.repudiation = text }
}

// WithIssuedCodeTTL replaces how long an issued code stays valid. The default
// is 15 minutes.
//
// Zero or less is a configuration error, and so is more than 24 hours: NIST SP
// 800-63B-4 caps a code sent to an email address at 24 hours.
func WithIssuedCodeTTL(ttl time.Duration) Option {
	return func(c *config) { c.issuedTTL = ttl }
}

// WithIssuedCodeStore replaces where issued codes are kept. The default is
// onetime.NewMemoryStore, which holds one process's codes and forgets them on
// restart. A nil store is a configuration error.
func WithIssuedCodeStore(store onetime.Store) Option {
	return func(c *config) { c.issuedStore, c.issuedStoreSet = store, true }
}

// WithIssuedCodeLimit replaces how many codes one user may be sent within the
// one-time manager's issuance window (one hour). The default is 5. Below 1 is a
// configuration error, since it would send nothing ever.
//
// A start past the limit sends nothing, and looks to its caller exactly like
// any other start. The limit holds under concurrent starts: the count and the
// issue are one bounded write (onetime.Tokens.IssueWithin).
func WithIssuedCodeLimit(limit int) Option {
	return func(c *config) { c.issuedLimit = limit }
}

// WithContactResolver replaces how the address an issued code and the notices
// go to is found from the user's details. The default is mfa.UsernameAsAddress.
// A nil resolver is a configuration error.
//
// The library always sets the recipient itself: a message builder cannot
// redirect a code.
func WithContactResolver(resolver mfa.ContactResolver) Option {
	return func(c *config) { c.resolver = resolver }
}

// WithMessages replaces the builder of every message a recovery sends. The
// default writes plain text naming no product or organisation. A nil builder
// is a configuration error.
func WithMessages(messages Messages) Option {
	return func(c *config) { c.messages = messages }
}

// WithSynchronousDelivery accepts a sender that waits for delivery.
//
// The default is to refuse one. A sender that waits puts the mail server's
// response time into Start's, so a start for a username that has an account
// takes measurably longer than one for a username that does not: response time
// then reveals which usernames have accounts. The alternative is to wrap the
// sender in notify.NewQueuedSender, which needs no option here.
func WithSynchronousDelivery() Option {
	return func(c *config) { c.syncDelivery = true }
}

// WithClock replaces the time source. The default is clock.System(). A nil
// clock is a configuration error.
func WithClock(clk clock.Clock) Option {
	return func(c *config) { c.clock = clk }
}

// WithSecurityEvents reports the outcomes the recoverer decides outside a
// chain to sink:
//
//   - every Start, as event.RecoveryStarted, for a username that names an
//     account and one that names none alike, carrying the user only when there
//     is one. It is reported as the start's last step in both cases, so a sink
//     that takes time holds every start alike and its latency does not tell
//     which named an account. A sink should still do no work that depends on
//     whether the event names a user.
//   - a Recover or a Finish refused for its proofs (ErrRefused), as
//     event.RecoveryRefused, naming no user. A dependency failure, and a
//     request whose own context ended before the verdict, are not reported,
//     including a failure answered as ErrRefused (an issued-code or hold
//     token store that could not answer, the user limiter, the risk hook):
//     the caller still sees ErrRefused, and the failure stays beneath it.
//
// Default: no sink, and nothing is reported outside a chain. On a request an
// httpsec chain reports events for (httpsec.EnableSecurityEvents), the chain's
// sink receives these outcomes and this one is not called, so one outcome is
// reported once.
//
// The sink is called synchronously, on the caller's goroutine, with a context
// from which the caller's cancellation has been removed. A panic in it is
// recovered and logged through the recoverer's logger (WithLogger) without the
// event's contents, and the outcome stands; a sink that blocks holds the call
// (see event.Sink). A nil sink, or the option given twice, is a
// configuration error.
//
// The library gives the sink's context no deadline; bound your own work.
func WithSecurityEvents(sink event.Sink) Option {
	return func(c *config) { c.events.Set(sink) }
}

// WithLogger replaces the logger of the Recoverer's own records. The default is
// the logger of the chain handling the request, else slog.Default() when the
// record is written. A nil logger, typed nil included, fails NewRecoverer with
// ErrConfig.
//
// The reset planner, the MFAEnrolments kind and WayBackCheck hold no logger:
// their abort records follow the chain's logger, else slog.Default().
//
// No record carries a username, an address, a code or a token.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger = logger }
}

// WithPasswordCheck supplies the password proof's check. There is no default:
// it is required when ProofPassword is enabled.
//
// The check must run the pre-authentication policy phase first, so a locked
// account is refused before its password is checked, then the login's password
// authenticator, recording a failure as login does. A wrong password is
// reported by an error wrapping authenticate.ErrAuthenticationFailed; any other
// error, such as a lockout, is returned by the recovery unchanged.
//
// It is called only for an active account, and only after the recovery codes
// presented have passed their check: an unknown username and a wrong code are
// both refused without it, so neither pays for a password hash.
func WithPasswordCheck(check PasswordCheck) Option {
	return func(c *config) { c.passwordCheck, c.passwordCheckSet = check, true }
}

// WithMFAMethods supplies the MFA methods whose codes may serve as a proof.
// There is no default: at least one eligible method is required when ProofMFA
// is enabled.
//
// Only a method whose response is a single form field and which is not an
// mfa.ChallengeMethod is eligible; others are not offered as a proof. A
// challenge method cannot serve, because its begin step needs a session and a
// recovery has none yet. The set is validated by mfa.LookupsFor.
//
// A method whose channel is factor.Email pairs only with a saved code. An
// issued code is delivered by email too, so a request pairing the two is
// refused as ErrMalformed before any proof is checked: one mailbox would
// otherwise recover the account alone. This is a stated limit with no
// override.
func WithMFAMethods(methods ...mfa.Method) Option {
	return func(c *config) { c.mfaMethods = slices.Clone(methods) }
}

// WithChecks adds the consumer's refusal checks. The default is none. They run
// after every proof has been checked and before anything is spent, and an
// error from one is returned unchanged, leaving every code redeemable. A nil
// check is skipped. A check's refusal is refunded on the user's recovery
// limit: a check sees no proof value and runs after every proof matched, so it
// cannot stand in for a secret-judging proof.
func WithChecks(checks ...Check) Option {
	return func(c *config) { c.checks = append(c.checks, checks...) }
}

// WithUserLimiter replaces the limiter that counts failed recoveries per user.
// The default is a ratelimit.MemoryLimiter allowing 5 failures per 15 minutes,
// per process, under UserThrottleKey(user). It takes precedence over
// WithUserLimiterFactory. A nil limiter is a configuration error. A limiter that
// cannot answer refuses the recovery.
//
// A recovery charges the limit (ratelimit.Charger) once the user is resolved and
// before any proof is checked. It keeps the charge exactly when a presented
// proof was judged wrong, and refunds it on every other outcome: a success, a
// dependency failure, a caller that ended its request, a busy password check, a
// risk hook's failure and anything that fails once the proofs were judged good
// (see Recoverer.Recover). So however many recoveries for one user run at once, no more
// of them check a proof than the limit allows in its window, provided the
// limiter's Charge is the one indivisible step that port requires. A refund the
// limiter cannot make is logged, and the charge stays counted until its window
// passes.
//
// For this second-factor flow, a shared limiter in
// ratelimit.UnavailableFallbackToLocal mode is the recommended choice: during an
// outage of the shared store each replica still bounds guessing on its own, and
// users are not locked out of sign-in.
func WithUserLimiter(limiter ratelimit.Limiter) Option {
	return func(c *config) { c.userLimiter, c.userLimiterSet = limiter, true }
}

// WithUserLimiterFactory builds the limiter that counts failed recoveries per
// user through factory, under the namespace "recovery-user" with this flow's own
// limit and window: 5 failures per 15 minutes.
//
// Default: ratelimit.MemoryLimiterFactory, logging through the Recoverer's
// logger and clock, so the limit holds in this process alone. Precedence: a
// limiter given with WithUserLimiter wins, and factory is then never asked; then factory;
// then the in-memory default.
//
// For this second-factor flow, a shared limiter in
// ratelimit.UnavailableFallbackToLocal mode is the recommended choice: during an
// outage of the shared store each replica still bounds guessing on its own, and
// users are not locked out of sign-in.
//
// A nil factory, typed nil included, is an error wrapping ErrConfig, as is an
// error from factory, which names the namespace.
func WithUserLimiterFactory(factory ratelimit.LimiterFactory) Option {
	return func(c *config) { c.userFactory, c.userFactorySet = factory, true }
}

// WithAuthenticatorKinds registers the kinds of authenticator a completed
// recovery resets. There is no default: at least one is required, and two
// kinds sharing a Kind is a configuration error.
func WithAuthenticatorKinds(kinds ...AuthenticatorKind) Option {
	return func(c *config) { c.kinds = slices.Clone(kinds) }
}

// WithResetReported makes a recovery remove only the authenticators the user
// reported lost, in place of the default, which removes everything the user
// holds except what they proved in the recovery.
//
// This mode trusts the user's report at the moment they are least sure what
// happened to their authenticators: one they did not report stays valid, even
// if it is in someone else's hands.
//
// Every reported loss must be held, a request must report at least one, and a
// reported loss must not be one proved in the same recovery; anything else is
// ErrMalformed before anything is spent. When a held recovery is finished,
// the reported losses are checked again against what the user holds then,
// and one the user removed during the hold is dropped rather than refused.
// It cannot be combined with WithResetPolicy.
func WithResetReported() Option {
	return func(c *config) { c.resetReported = true }
}

// WithResetPolicy replaces how a recovery decides what to remove with the
// consumer's own policy, in place of the default, which removes everything the
// user holds except what they proved in the recovery. It cannot be combined
// with WithResetReported, and a nil policy is a configuration error.
//
// A policy that removes nothing leaves possibly compromised authenticators
// valid, against NIST's requirement to invalidate an authenticator reported
// lost or compromised. See ResetPolicy.
func WithResetPolicy(policy ResetPolicy) Option {
	return func(c *config) { c.resetPolicy, c.resetPolicySet = policy, true }
}

// WithRisk supplies a risk hook, which returns how long a recovery is held
// before it can complete. The default is none: a recovery completes at once.
//
// It runs after every proof has been checked and before anything is spent. An
// error refuses the recovery behind fixed library text, and nothing is spent.
// The hook is a dependency, so an error from it is answered as a refusal but
// is reported as no event: a failed hook refused no proof. A hook that means to
// refuse a recovery, and wants the refusal reported, belongs in WithChecks,
// whose errors are reported. A negative duration is taken as none. A hold that,
// added to the completion window (WithHoldCompletionWindow), cannot be
// represented as a time.Duration is a hook failure, answered as an error is:
// the hold tokens could not live that long. A nil hook is a configuration
// error.
func WithRisk(fn func(ctx context.Context, in RiskInput) (time.Duration, error)) Option {
	return func(c *config) { c.risk, c.riskSet = fn, true }
}

// NewRecoverer builds the recovery flow.
//
// Every wiring mistake is a configuration error wrapping ErrConfig, seen here
// rather than on the first request:
//   - no user loader or session manager;
//   - fewer than two proof kinds, an unknown or repeated kind, or no recovery
//     code kind among them;
//   - ProofSaved without Deps.Codes, ProofPassword without
//     WithPasswordCheck, or ProofMFA without an eligible method;
//   - no sender, or one that waits for delivery without
//     WithSynchronousDelivery;
//   - no repudiation contact;
//   - an issued-code lifetime outside (0, 24h], or an issuance limit below 1;
//   - no authenticator kind, or two sharing a Kind;
//   - both WithResetReported and WithResetPolicy;
//   - a session lifetime of zero or less, or longer than the session
//     manager's absolute timeout;
//   - a delay or a completion window of zero or less, a hold (a delay or a
//     risk hook) with no cancel link, or a cancel link that is not absolute
//     https or http on a loopback host;
//   - any option given nil where a port or function is expected.
func NewRecoverer(deps Deps, opts ...Option) (*Recoverer, error) {
	c := &config{
		issuedTTL:   defaultIssuedCodeTTL,
		issuedLimit: defaultIssuedCodeLimit,
		resolver:    mfa.UsernameAsAddress,

		sessionLifetime: defaultSessionLifetime,
		window:          defaultCompletionWindow,

		messages: DefaultMessages(),
		clock:    clock.System(),
		logger:   ctxlog.Routing(),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}

	if nilcheck.IsNil(c.logger) {
		return nil, fmt.Errorf("%w: WithLogger was given no logger", ErrConfig)
	}

	r := &Recoverer{
		users:         deps.Users,
		sessions:      deps.Sessions,
		records:       deps.Records,
		codes:         deps.Codes,
		repudiation:   c.repudiation,
		issuedLimit:   c.issuedLimit,
		resolver:      c.resolver,
		messages:      c.messages,
		passwordCheck: c.passwordCheck,
		risk:          c.risk,

		revokeSessions:  !c.keepSessions,
		sessionLifetime: c.sessionLifetime,

		clock:  c.clock,
		logger: c.logger,
		events: c.events,
	}

	if !nilcheck.IsNil(deps.Sender) {
		r.sender = deps.Sender
	}

	steps := []func(*config) error{
		r.validateDeps,
		r.validateProofs,
		r.validateIssued,
		r.validateMFA,
		r.validateFlow,
		r.validateCompletion,
		r.validateGrants,
		r.validateHolds,
	}
	for _, step := range steps {
		if err := step(c); err != nil {
			return nil, err
		}
	}

	return r, nil
}

// validateDeps checks the required ports and defaults the record store.
func (r *Recoverer) validateDeps(c *config) error {
	if nilcheck.IsNil(r.users) {
		return fmt.Errorf("%w: %w", ErrConfig, identity.MissingPort("user loader"))
	}
	if r.sessions == nil {
		return fmt.Errorf("%w: a session manager is required", ErrConfig)
	}

	switch {
	case r.records == nil:
		r.records = NewMemoryRecordStore()
	case nilcheck.IsNil(r.records):
		return fmt.Errorf("%w: the record store must not be a typed nil", ErrConfig)
	}

	if nilcheck.IsNil(c.clock) {
		return fmt.Errorf("%w: WithClock was given no clock", ErrConfig)
	}
	if strings.TrimSpace(c.repudiation) == "" {
		return fmt.Errorf("%w: WithRepudiationContact is required and must not be empty", ErrConfig)
	}
	if c.resolver == nil {
		return fmt.Errorf("%w: WithContactResolver was given no resolver", ErrConfig)
	}
	if nilcheck.IsNil(c.messages) {
		return fmt.Errorf("%w: WithMessages was given no message builder", ErrConfig)
	}
	if err := c.events.Err("WithSecurityEvents"); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}

	return nil
}

// validateProofs checks the proof shape and the port each proof kind needs.
func (r *Recoverer) validateProofs(c *config) error {
	seen := make(map[ProofKind]bool, len(c.proofs))
	for _, k := range c.proofs {
		if !slices.Contains(proofOrder, k) {
			return fmt.Errorf("%w: unknown proof kind %q", ErrConfig, k)
		}
		if seen[k] {
			return fmt.Errorf("%w: proof kind %q is enabled twice", ErrConfig, k)
		}

		seen[k] = true
	}

	if len(seen) < 2 {
		return fmt.Errorf("%w: at least two proof kinds are required, since a recovery needs two of different kinds", ErrConfig)
	}
	if !seen[ProofSaved] && !seen[ProofIssued] {
		return fmt.Errorf("%w: saved or issued recovery codes must be enabled", ErrConfig)
	}

	for _, k := range proofOrder {
		if seen[k] {
			r.proofs = append(r.proofs, k)
		}
	}

	if seen[ProofSaved] && r.codes == nil {
		return fmt.Errorf("%w: saved codes are enabled with no Deps.Codes", ErrConfig)
	}
	if r.sender == nil {
		return fmt.Errorf("%w: a sender is required: every completed recovery notifies the user", ErrConfig)
	}
	if seen[ProofPassword] && r.passwordCheck == nil {
		return fmt.Errorf("%w: the password proof is enabled with no WithPasswordCheck", ErrConfig)
	}
	if c.passwordCheckSet && r.passwordCheck == nil {
		return fmt.Errorf("%w: WithPasswordCheck was given no check", ErrConfig)
	}

	if !c.syncDelivery {
		nb, ok := r.sender.(notify.NonBlocking)
		if !ok || !nb.NonBlocking() {
			return fmt.Errorf(
				"%w: this sender waits for delivery, and synchronous delivery reveals which "+
					"usernames have accounts; wrap it in notify.NewQueuedSender, or accept the "+
					"channel with WithSynchronousDelivery", ErrConfig)
		}
	}

	return nil
}

// validateIssued checks the issued-code settings and builds their manager.
func (r *Recoverer) validateIssued(c *config) error {
	if c.issuedTTL <= 0 || c.issuedTTL > maxIssuedCodeTTL {
		return fmt.Errorf("%w: the issued-code lifetime must be above zero and at most 24 hours, got %s", ErrConfig, c.issuedTTL)
	}
	if c.issuedLimit < 1 {
		return fmt.Errorf("%w: the issued-code limit must be at least 1, got %d", ErrConfig, c.issuedLimit)
	}
	if c.issuedStoreSet && nilcheck.IsNil(c.issuedStore) {
		return fmt.Errorf("%w: WithIssuedCodeStore was given no store", ErrConfig)
	}

	if !slices.Contains(r.proofs, ProofIssued) {
		return nil
	}

	topts := []onetime.Option{onetime.WithTokenTTL(c.issuedTTL), onetime.WithClock(c.clock), onetime.WithLogger(c.logger)}
	if c.issuedStoreSet {
		topts = append(topts, onetime.WithStore(depfault.Store(c.issuedStore, c.logger)))
	}

	m, err := onetime.New(IssuedCodePurpose, topts...)
	if err != nil {
		return fmt.Errorf("%w: issued codes: %w", ErrConfig, err)
	}

	r.issued = m

	return nil
}

// validateMFA keeps the eligible MFA methods.
func (r *Recoverer) validateMFA(c *config) error {
	if len(c.mfaMethods) > 0 {
		if _, err := mfa.LookupsFor(c.mfaMethods...); err != nil {
			return fmt.Errorf("%w: mfa methods: %w", ErrConfig, err)
		}
	}

	r.mfaMethods = make(map[string]mfa.Method, len(c.mfaMethods))
	for _, m := range c.mfaMethods {
		if eligibleMethod(m) {
			r.mfaMethods[m.Name()] = m
		}
	}

	if slices.Contains(r.proofs, ProofMFA) && len(r.mfaMethods) == 0 {
		return fmt.Errorf("%w: the MFA proof is enabled with no method that can serve: one whose response "+
			"is a form field and which has no begin step", ErrConfig)
	}

	return nil
}

// eligibleMethod reports whether m can serve as a recovery proof: a single form
// field, and no begin step.
func eligibleMethod(m mfa.Method) bool {
	if _, challenge := m.(mfa.ChallengeMethod); challenge {
		return false
	}

	return m.Response().Kind() == mfa.ResponseFormField
}

// validateFlow checks the limiter, the reset and the hooks.
func (r *Recoverer) validateFlow(c *config) error {
	// A factory replaced with nothing is refused even beside an explicit
	// limiter that would have won: it is a wiring mistake either way.
	switch {
	case c.userFactorySet && nilcheck.IsNil(c.userFactory):
		return fmt.Errorf("%w: WithUserLimiterFactory was given no factory", ErrConfig)
	case c.userLimiterSet && nilcheck.IsNil(c.userLimiter):
		return fmt.Errorf("%w: WithUserLimiter was given no limiter", ErrConfig)
	case c.userLimiterSet:
		r.userLimiter = c.userLimiter
	default:
		factory := c.userFactory
		if !c.userFactorySet {
			factory = ratelimit.MemoryLimiterFactory(
				ratelimit.WithMemoryLimiterLogger(c.logger),
				ratelimit.WithMemoryLimiterClock(c.clock),
			)
		}

		l, err := factory.NewLimiter(namespaceUser, defaultUserLimit, defaultUserWindow)
		// The factory's error is the consumer's, and fmt.Errorf below reads it
		// eagerly: it is sanitized first, to the logger the options set.
		err = porterr.SanitizeTo(context.Background(), c.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			return fmt.Errorf("%w: limiter for namespace %q: %w", ErrConfig, namespaceUser, err)
		}

		r.userLimiter = l
	}

	mode := resetAll
	switch {
	case c.resetReported && c.resetPolicySet:
		return fmt.Errorf("%w: WithResetReported and WithResetPolicy cannot be combined", ErrConfig)
	case c.resetReported:
		mode = resetReported
	case c.resetPolicySet:
		mode = resetCustom
	}

	p, err := newPlanner(c.kinds, mode, c.resetPolicy)
	if err != nil {
		return err
	}

	r.planner = p

	if c.riskSet && c.risk == nil {
		return fmt.Errorf("%w: WithRisk was given no hook", ErrConfig)
	}

	for _, check := range c.checks {
		if check != nil {
			r.checks = append(r.checks, check)
		}
	}

	return nil
}

// ExpiryTasks returns the tasks that delete the recoverer's expired one-time
// state, in this order, each only when its component is enabled:
//
//   - "recovery-issued-codes": issued recovery codes, when ProofIssued is
//     enabled (WithProofs). Start issues them to anyone who knows a username.
//   - "recovery-finish-tokens" and "recovery-cancel-tokens": the tokens of
//     held recoveries, when holds are enabled (WithHoldDelay or WithRisk; see
//     Holds).
//
// A recoverer with neither returns an empty, non-nil slice. The state lives in
// one-time managers the recoverer builds itself, over WithIssuedCodeStore and
// WithHoldTokenStore, so no task built outside it can reach them. Each task
// purges through its own manager, which removes only tokens that are expired
// and older than that manager's issuance window, so a sweep never frees the
// issued-code limit.
//
// No task sets an Interval, because only the deployment knows its cadence, and
// none accepts a cutoff. They never delete recovery records, which are the
// audit trail of every recovery, nor saved recovery codes or sessions. A store
// that does not implement onetime.Reaper makes its task fail with an error
// matching both expiry.ErrPurgeUnsupported and onetime.ErrReapUnsupported.
// A consumer renames a task by setting Name on the returned value, or leaves
// one out.
func (r *Recoverer) ExpiryTasks() []expiry.Task {
	tasks := make([]expiry.Task, 0, 3)

	if r.issued != nil {
		tasks = append(tasks, onetime.ExpiryTaskNamed("recovery-issued-codes", r.issued))
	}
	if r.finishTokens != nil {
		tasks = append(tasks, onetime.ExpiryTaskNamed("recovery-finish-tokens", r.finishTokens))
	}
	if r.cancelTokens != nil {
		tasks = append(tasks, onetime.ExpiryTaskNamed("recovery-cancel-tokens", r.cancelTokens))
	}

	return tasks
}

// Regenerate replaces user's saved codes with a new set, returns it, and sends
// the user the Regenerated notice. This is the only time the new codes exist
// in readable form. The caller decides who may regenerate: an HTTP layer, for
// example, asks for a recent authentication first.
//
// The notice goes to the address the contact resolver gives (the default is
// mfa.UsernameAsAddress), is built by the recovery's Messages (the default is
// DefaultMessages) and is queued through its sender, so the consumer's
// configuration of each reaches it. It names the time and carries no code.
//
// A set that cannot be generated or written is returned as an error, the
// previous set standing and nothing sent. Once the set is written it stands: a
// user who cannot be loaded, an address that cannot be resolved and a sender
// that refuses the notice are logged, and the codes are still returned. No log
// record or error carries a code.
//
// Loading the user and sending the notice run detached from ctx's
// cancellation, so a caller that leaves once the set is written still has the
// user told of it. The user load and the contact resolver are each bounded by
// the library's detached-write deadline; the sender owns its own bound.
//
// Calling it on a recoverer without ProofSaved enabled is a wiring mistake,
// and returns an error wrapping ErrConfig rather than a dedicated sentinel: no
// request can make it succeed, only a different configuration.
func (r *Recoverer) Regenerate(ctx context.Context, user identity.UserID) ([]string, error) {
	if !r.Enabled(ProofSaved) {
		return nil, fmt.Errorf("%w: saved codes are not enabled, so there is no set to regenerate", ErrConfig)
	}

	codes, err := r.codes.Generate(ctx, user)
	if err != nil {
		return nil, err
	}

	// The set is written and stands, and what follows only tells the user of
	// it: a caller that leaves now must not keep the notice from going. So it
	// runs detached from the caller's cancellation, each call under its bound.
	ctx = context.WithoutCancel(ctx)
	now := r.clock.Now()

	details, err := boundedValue(ctx, detach.WriteTimeout, func(lc context.Context) (*identity.Details, error) {
		return r.users.LoadByUserID(lc, user)
	})
	err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)

	switch {
	case err != nil:
		r.logger.LogAttrs(ctx, slog.LevelError, msgNoticeUserLookupFail, diag.Failure("user-loader", err)...)

		return codes, nil
	case details == nil:
		r.logger.LogAttrs(ctx, slog.LevelError, msgNoticeUserLookupFail, slog.String("reason", "user-loader-no-details"))

		return codes, nil
	}

	subject, body := r.messages.Regenerated(now)
	r.notifyDetached(ctx, details, subject, body)

	return codes, nil
}
