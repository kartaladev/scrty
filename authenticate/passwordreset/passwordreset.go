package passwordreset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"
	"unicode"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/origin"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/token/onetime"
)

// The purposes the three token managers issue under. A token of one is never
// honoured as another, nor by any other manager sharing the store.
//
// PurposeReset is a reset the user requested (Request), PurposeAdminReset a
// reset an administrator triggered (Trigger), and PurposeInvitation an
// invitation (Invite, or Trigger for a user with no password). Redeem accepts
// all three alike. Keeping the two reset purposes apart is what keeps their
// budgets apart: Request's per-user issuance count sees only PurposeReset, so
// triggered resets never spend the user's own quota, nor the reverse.
const (
	PurposeReset      = "password-reset"
	PurposeAdminReset = "password-reset-admin"
	PurposeInvitation = "password-invitation"
)

const (
	defaultResetLifetime       = 30 * time.Minute
	defaultInvitationLifetime  = 72 * time.Hour
	defaultIssuanceLimit       = 3
	defaultRequestTimeout      = 10 * time.Second
	defaultPagePath            = "/password-reset/confirm"
	defaultEmailChangeCooldown = 24 * time.Hour

	// The default Trigger budgets: per administrator, then per user, each
	// counted over defaultTriggerWindow.
	defaultTriggerActorLimit  = 30
	defaultTriggerTargetLimit = 3
	defaultTriggerWindow      = time.Hour

	// minTriggerWindow is the shortest window a Trigger budget may be given.
	minTriggerWindow = time.Second

	// issuanceWindow is the span the issuance limit counts over.
	issuanceWindow = time.Hour

	// grantRevocationCause is the cause a completed reset revokes grants with.
	grantRevocationCause = "password_reset"
)

// ErrConfig is wrapped by every error New returns for a wiring mistake, so a
// mistake is seen at construction and never on the first request.
var ErrConfig = errors.New("passwordreset: invalid configuration")

// ErrInvalidReset is the one error every refused redemption returns.
//
// A malformed, unknown, expired, spent or wrong-purpose token, a user who is
// gone or inactive, a token issued before the user's last password change,
// email change or email verification, an invitation for a user who has a password, a consumer
// check's refusal and a redemption that lost a race are all this error, the
// same value. A caller cannot tell them apart, and neither can whoever holds
// the token. Every one of them, except the lost race, leaves the token
// redeemable.
var ErrInvalidReset = errors.New("passwordreset: invalid or expired reset")

// ErrInvitationNotAllowed is returned by Invite for a user who may not be
// invited, wrapped with the reason: the user has a password, is inactive, has
// no verified email, or was refused by a check.
var ErrInvitationNotAllowed = errors.New("passwordreset: invitation not allowed")

// Check is a consumer's refusal check over the loaded user (WithChecks). A
// nil error allows; any error refuses.
//
// user is a copy: changing it changes nothing the library does.
type Check func(ctx context.Context, user *identity.Details) error

// Result is what a completed redemption reports.
type Result struct {
	// User is the user whose password was set.
	User identity.UserID

	// Username is that user's username, which lockout is keyed on.
	Username string

	// Invitation reports that an invitation token, not a reset token, was
	// redeemed.
	Invitation bool

	// SessionsNotEnded reports that ending the user's sessions failed. The
	// password was still set; the failure was logged.
	SessionsNotEnded bool

	// GrantsNotRevoked reports that revoking the user's grants failed. The
	// password was still set; the failure was logged.
	GrantsNotRevoked bool
}

// Deps are the ports a Resets needs. Every field is required, except Sessions
// under WithoutSessionRevocation.
type Deps struct {
	// Users looks users up, loads them by reference and writes the new
	// password conditionally.
	Users Users

	// Policy checks the new password and runs the change. Pass the same policy
	// the application's own password change uses, so the two cannot drift.
	Policy *password.Policy

	// Tokens is the store both token managers are built over. Only hashes of
	// token secrets are stored in it.
	Tokens onetime.Store

	// Sender delivers the messages. It must declare that it does not wait for
	// delivery (notify.NonBlocking), unless WithSynchronousDelivery is given.
	Sender notify.Sender

	// LinkOrigin is the origin of the consumer's page the emailed link opens:
	// absolute https (http only on a loopback host), with no path, query or
	// fragment. It is configuration and never taken from a request.
	LinkOrigin string

	// Sessions ends the user's sessions once a password is set.
	Sessions SessionEnder
}

// Resets runs password resets and invitations.
//
// Build one with New. It holds no mutable state after construction and is
// safe for concurrent use as far as its ports are.
type Resets struct {
	users    Users
	policy   *password.Policy
	sender   notify.Sender
	sessions SessionEnder
	grants   GrantRevoker

	resets      *onetime.Tokens
	adminResets *onetime.Tokens
	invitations *onetime.Tokens

	linkOrigin     string
	pagePath       string
	issuanceLimit  int
	requestTimeout time.Duration
	checks         []Check
	grantsDecided  bool
	syncDelivery   bool

	resetRenderer      LinkRenderer
	invitationRenderer LinkRenderer
	noticeRenderer     NoticeRenderer

	// emailNoticeRenderer words the notice to the previous address of an
	// email change.
	emailNoticeRenderer NoticeRenderer

	// clock judges the email-change cool-down.
	clock clock.Clock
	// cooldown is how long after an email change Trigger refuses; zero is off.
	cooldown time.Duration

	// actorBudget and targetBudget are Trigger's budgets, charged in that
	// order.
	actorBudget  triggerBudget
	targetBudget triggerBudget

	logger *slog.Logger
}

// New builds a Resets over deps.
//
// It builds three token managers over deps.Tokens: one for reset tokens
// (purpose PurposeReset), one for resets an administrator triggered (purpose
// PurposeAdminReset), both 30 minutes unless WithResetLifetime says otherwise,
// and one for invitation tokens (purpose PurposeInvitation, 72 hours,
// WithInvitationLifetime).
//
// Every refusal wraps ErrConfig.
func New(deps Deps, opts ...Option) (*Resets, error) {
	c := config{
		resetLifetime:      defaultResetLifetime,
		invitationLifetime: defaultInvitationLifetime,
		issuanceLimit:      defaultIssuanceLimit,
		requestTimeout:     defaultRequestTimeout,
		pagePath:           defaultPagePath,
		resetRenderer:      defaultResetRenderer,
		invitationRenderer: defaultInvitationRenderer,
		noticeRenderer:     defaultNoticeRenderer,

		emailNoticeRenderer: defaultEmailChangeNoticeRenderer,

		logger:   ctxlog.Routing(),
		clock:    clock.System(),
		cooldown: defaultEmailChangeCooldown,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}

	if err := validateDeps(deps, c); err != nil {
		return nil, err
	}
	if err := validateConfig(c); err != nil {
		return nil, err
	}

	linkOrigin, err := normalizeOrigin(deps.LinkOrigin)
	if err != nil {
		return nil, err
	}

	r := &Resets{
		users:              deps.Users,
		policy:             deps.Policy,
		sender:             deps.Sender,
		linkOrigin:         linkOrigin,
		pagePath:           c.pagePath,
		issuanceLimit:      c.issuanceLimit,
		requestTimeout:     c.requestTimeout,
		checks:             c.checks,
		grantsDecided:      c.grantsSet || c.keepGrants,
		syncDelivery:       c.syncDelivery,
		resetRenderer:      c.resetRenderer,
		invitationRenderer: c.invitationRenderer,
		noticeRenderer:     c.noticeRenderer,

		emailNoticeRenderer: c.emailNoticeRenderer,

		clock:  c.clock,
		logger: c.logger,
	}

	if !c.cooldownOff {
		r.cooldown = c.cooldown
	}

	if r.actorBudget, err = budgetOf(c.actorBudget, c.actorGiven, defaultTriggerActorLimit, c); err != nil {
		return nil, err
	}
	if r.targetBudget, err = budgetOf(c.targetBudget, c.targetGiven, defaultTriggerTargetLimit, c); err != nil {
		return nil, err
	}

	if !c.keepSessions {
		r.sessions = deps.Sessions
	}
	if !c.keepGrants {
		r.grants = c.grants
	}

	if r.resets, err = newTokens(PurposeReset, c.resetLifetime, deps.Tokens, c); err != nil {
		return nil, err
	}
	if r.adminResets, err = newTokens(PurposeAdminReset, c.resetLifetime, deps.Tokens, c); err != nil {
		return nil, err
	}
	if r.invitations, err = newTokens(PurposeInvitation, c.invitationLifetime, deps.Tokens, c); err != nil {
		return nil, err
	}

	return r, nil
}

// validateDeps refuses a missing port, typed nil included.
func validateDeps(deps Deps, c config) error {
	switch {
	case nilcheck.IsNil(deps.Users):
		return fmt.Errorf("%w: %w", ErrConfig, identity.MissingPort("Deps.Users"))
	case deps.Policy == nil:
		return fmt.Errorf("%w: Deps.Policy is required", ErrConfig)
	case nilcheck.IsNil(deps.Tokens):
		return fmt.Errorf("%w: Deps.Tokens, a one-time token store, is required", ErrConfig)
	case nilcheck.IsNil(deps.Sender):
		return fmt.Errorf("%w: Deps.Sender is required", ErrConfig)
	case !c.keepSessions && nilcheck.IsNil(deps.Sessions):
		return fmt.Errorf(
			"%w: Deps.Sessions is required to end the user's sessions after a reset; "+
				"give one, or keep sessions with WithoutSessionRevocation", ErrConfig)
	}

	return requireNonBlocking(deps.Sender, c.syncDelivery)
}

// validateConfig refuses an option value no deployment could mean.
func validateConfig(c config) error {
	switch {
	case c.resetLifetime <= 0:
		return fmt.Errorf("%w: WithResetLifetime must be above zero", ErrConfig)
	case c.invitationLifetime <= 0:
		return fmt.Errorf("%w: WithInvitationLifetime must be above zero", ErrConfig)
	case c.issuanceLimit < 1:
		return fmt.Errorf("%w: WithIssuanceLimit must be at least 1; below it every request is refused", ErrConfig)
	case c.requestTimeout <= 0:
		return fmt.Errorf("%w: WithRequestTimeout must be above zero", ErrConfig)
	case c.grantsSet && nilcheck.IsNil(c.grants):
		return fmt.Errorf("%w: WithGrantRevoker was given no revoker", ErrConfig)
	case c.grantsSet && c.keepGrants:
		return fmt.Errorf("%w: WithGrantRevoker and WithoutGrantRevocation contradict each other", ErrConfig)
	case c.resetRenderer == nil:
		return fmt.Errorf("%w: WithResetRenderer was given no renderer", ErrConfig)
	case c.invitationRenderer == nil:
		return fmt.Errorf("%w: WithInvitationRenderer was given no renderer", ErrConfig)
	case c.noticeRenderer == nil:
		return fmt.Errorf("%w: WithChangedNoticeRenderer was given no renderer", ErrConfig)
	case c.emailNoticeRenderer == nil:
		return fmt.Errorf("%w: WithEmailChangeNoticeRenderer was given no renderer", ErrConfig)
	case c.loggerGiven && c.logger == nil:
		return fmt.Errorf("%w: WithLogger was given no logger", ErrConfig)
	case c.clockGiven && nilcheck.IsNil(c.clock):
		return fmt.Errorf("%w: WithClock was given no clock", ErrConfig)
	case c.cooldownGiven && c.cooldownOff:
		return fmt.Errorf("%w: WithEmailChangeCooldown and WithoutEmailChangeCooldown contradict each other",
			ErrConfig)
	case c.cooldown <= 0 && !c.cooldownOff:
		return fmt.Errorf("%w: WithEmailChangeCooldown must be above zero; "+
			"to turn the cool-down off, give WithoutEmailChangeCooldown", ErrConfig)
	}

	if c.actorGiven {
		if err := validateBudget(c.actorBudget, "WithTriggerActorLimit"); err != nil {
			return err
		}
	}
	if c.targetGiven {
		if err := validateBudget(c.targetBudget, "WithTriggerTargetLimit"); err != nil {
			return err
		}
	}

	return validatePagePath(c.pagePath)
}

// policyReporter is what a charger that knows its own policy also
// implements, as ratelimit.Limiter and so ratelimit.MemoryLimiter do.
type policyReporter interface {
	Policy() (limit int, window time.Duration)
}

// validateBudget refuses a Trigger budget with no charger, typed nil
// included, a window below minTriggerWindow, or a charger that reports a
// window other than the one given: the refusal tells the caller to wait the
// given window, which would then contradict what the charger counts over.
func validateBudget(b triggerBudget, option string) error {
	switch {
	case nilcheck.IsNil(b.charger):
		return fmt.Errorf("%w: %s was given no charger", ErrConfig, option)
	case b.window < minTriggerWindow:
		return fmt.Errorf("%w: %s needs a window of at least one second, got %s", ErrConfig, option, b.window)
	}

	if p, ok := b.charger.(policyReporter); ok {
		if _, window := p.Policy(); window != b.window {
			return fmt.Errorf("%w: %s was given a window of %s, but its charger counts over %s; "+
				"the retry time would contradict the charger", ErrConfig, option, b.window, window)
		}
	}

	return nil
}

// budgetOf returns the budget given, or, when none was, an in-memory one of
// limit per defaultTriggerWindow on the configured clock and logger.
func budgetOf(given triggerBudget, isGiven bool, limit int, c config) (triggerBudget, error) {
	if isGiven {
		return given, nil
	}

	var opts []ratelimit.MemoryOption
	if c.clockGiven {
		opts = append(opts, ratelimit.WithMemoryLimiterClock(c.clock))
	}
	if c.loggerGiven {
		opts = append(opts, ratelimit.WithMemoryLimiterLogger(c.logger))
	}

	limiter, err := ratelimit.NewMemoryLimiter(limit, defaultTriggerWindow, opts...)
	if err != nil {
		// Both ErrConfig and the limiter's own error stay matchable.
		return triggerBudget{}, fmt.Errorf("%w: the default trigger budget could not be built: %w", ErrConfig, err)
	}

	return triggerBudget{charger: limiter, window: defaultTriggerWindow}, nil
}

// newTokens builds the token manager of one purpose over store.
func newTokens(purpose string, lifetime time.Duration, store onetime.Store, c config) (*onetime.Tokens, error) {
	opts := []onetime.Option{
		onetime.WithStore(store),
		onetime.WithTokenTTL(lifetime),
		onetime.WithIssuanceWindow(issuanceWindow),
	}
	if c.clockGiven {
		opts = append(opts, onetime.WithClock(c.clock))
	}
	if c.loggerGiven {
		opts = append(opts, onetime.WithLogger(c.logger))
	}

	tokens, err := onetime.New(purpose, opts...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfig, err)
	}

	return tokens, nil
}

// requireNonBlocking refuses a sender that would put delivery time into
// Request's response time, which would reveal which addresses have accounts.
func requireNonBlocking(sender notify.Sender, accepted bool) error {
	if accepted {
		return nil
	}

	nb, ok := sender.(notify.NonBlocking)
	if !ok || !nb.NonBlocking() {
		return fmt.Errorf(
			"%w: this sender waits for delivery, and synchronous delivery reveals which "+
				"addresses have accounts; wrap it in notify.NewQueuedSender, or accept the "+
				"channel with WithSynchronousDelivery", ErrConfig)
	}

	return nil
}

// normalizeOrigin checks the link origin and returns it with no trailing
// slash, so the page path can be appended.
//
// The rules are the ones the redirect allowlist applies to a declared origin:
// absolute, no userinfo, path, query or fragment, and https, or http only on a
// loopback host.
func normalizeOrigin(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: Deps.LinkOrigin is required; a link in an email must be absolute", ErrConfig)
	}

	if _, err := origin.NewAllowlist(nil, []string{raw}, "", "Deps.LinkOrigin"); err != nil {
		return "", fmt.Errorf("%w: %w", ErrConfig, err)
	}

	scheme, host, port, ok := origin.Normalize(raw)
	if !ok {
		return "", fmt.Errorf("%w: Deps.LinkOrigin %q is not an absolute http or https origin", ErrConfig, raw)
	}

	// Normalize hands back an IPv6 literal without its brackets. JoinHostPort
	// adds them when there is a port; without one they are added here.
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}

	return scheme + "://" + host, nil
}

// validatePagePath accepts a host-relative path with no fragment.
//
// A second slash or a backslash after the first character is refused because
// a browser reads either as the start of a host; whitespace and control
// characters because they smuggle those shapes past a reader; and "#" because
// the link's own fragment carries the token.
func validatePagePath(path string) error {
	switch {
	case path == "":
		return fmt.Errorf("%w: WithPagePath was given an empty path", ErrConfig)
	case !strings.HasPrefix(path, "/"):
		return fmt.Errorf("%w: WithPagePath entry %q is not host-relative", ErrConfig, path)
	case len(path) > 1 && (path[1] == '/' || path[1] == '\\'):
		return fmt.Errorf("%w: WithPagePath entry %q is not host-relative: a browser reads a second "+
			"slash or a backslash here as the start of a host", ErrConfig, path)
	case strings.ContainsFunc(path, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }):
		return fmt.Errorf("%w: WithPagePath entry %q contains whitespace or a control character", ErrConfig, path)
	case strings.Contains(path, "#"):
		return fmt.Errorf("%w: WithPagePath entry %q carries a fragment; the link's fragment carries the token",
			ErrConfig, path)
	}

	return nil
}

// GrantsDecided reports whether the manager was given a grant revoker or told
// to keep grants. A chain that runs the OpenID Provider refuses an undecided
// manager.
func (r *Resets) GrantsDecided() bool { return r.grantsDecided }
