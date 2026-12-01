package passwordreset

import (
	"log/slog"
	"time"

	"github.com/kartaladev/scrty/pkg/clock"
)

// Option customises the Resets at construction. A nil option is ignored.
//
// Every option replaces a default that already works, so a consumer who passes
// none gets a manager that behaves safely.
type Option func(*config)

// config collects what the options set, before New validates it.
type config struct {
	resetLifetime      time.Duration
	invitationLifetime time.Duration
	issuanceLimit      int
	requestTimeout     time.Duration
	pagePath           string
	checks             []Check
	syncDelivery       bool
	keepSessions       bool

	grants     GrantRevoker
	grantsSet  bool
	keepGrants bool

	resetRenderer      LinkRenderer
	invitationRenderer LinkRenderer
	noticeRenderer     NoticeRenderer

	logger      *slog.Logger
	loggerGiven bool

	clock      clock.Clock
	clockGiven bool
}

// WithResetLifetime replaces how long a reset token stays redeemable. The
// default is 30 minutes. Zero or less fails construction with ErrConfig.
func WithResetLifetime(lifetime time.Duration) Option {
	return func(c *config) { c.resetLifetime = lifetime }
}

// WithInvitationLifetime replaces how long an invitation token stays
// redeemable. The default is 72 hours. Zero or less fails construction with
// ErrConfig.
func WithInvitationLifetime(lifetime time.Duration) Option {
	return func(c *config) { c.invitationLifetime = lifetime }
}

// WithIssuanceLimit replaces how many reset tokens one user may be issued
// within an hour. The default is 3. A limit below 1 fails construction with
// ErrConfig: it would refuse every request.
//
// The limit holds under concurrent requests, on one process or across
// replicas: it is decided by one bounded insert in the token store
// (onetime.Store.InsertWithin), not by a count followed by an issue.
// Invitations are not limited by it.
func WithIssuanceLimit(limit int) Option {
	return func(c *config) { c.issuanceLimit = limit }
}

// WithRequestTimeout replaces the bound on the work one Request does: the
// lookup, the checks, the token issue and the hand-over to the sender. The
// default is 10 seconds, the bound the redemption's password change runs
// under. Zero or less fails construction with ErrConfig.
//
// Request runs detached from its caller's cancellation, so this bound is what
// ends a stalled dependency: the work stops there and the failure is logged.
func WithRequestTimeout(timeout time.Duration) Option {
	return func(c *config) { c.requestTimeout = timeout }
}

// WithPagePath replaces the path, on Deps.LinkOrigin, of the consumer's page
// the emailed link opens. The default is "/password-reset/confirm".
//
// The page is the consumer's own, not an endpoint of the HTTP chain: it reads
// the token from the link's fragment and posts it to the redeem endpoint. The
// path must be host-relative and carry no fragment; anything else fails
// construction with ErrConfig, as a link carrying a live credential must not
// point anywhere a configuration mistake could widen.
func WithPagePath(path string) Option {
	return func(c *config) { c.pagePath = path }
}

// WithChecks adds refusal checks over the loaded user, run in order. The
// default is none: every active user with a verified email may get a
// password. Nil checks are skipped, and calling it again adds to the list.
//
// A check runs when a reset is requested, when a user is invited and when a
// token is redeemed. Any error it returns refuses: a refused request sends
// nothing and answers as for an unknown address, and a refused redemption
// fails with ErrInvalidReset and leaves the token redeemable. This is how a
// consumer keeps accounts that sign in only through SSO or passkeys without a
// password.
//
// A check must have no side effects: racing redemptions of one token each run
// it, and only one of them consumes the token.
func WithChecks(checks ...Check) Option {
	return func(c *config) {
		for _, check := range checks {
			if check != nil {
				c.checks = append(c.checks, check)
			}
		}
	}
}

// WithSynchronousDelivery accepts a sender that waits for delivery. The
// default is to refuse one with ErrConfig.
//
// A sender that waits puts the mail server's response time into Request's
// response time, and a request for an address with an account then takes
// measurably longer than one for an address without: response time then
// reveals which addresses have accounts. Wrapping the sender in
// notify.NewQueuedSender avoids that and needs no option here.
func WithSynchronousDelivery() Option {
	return func(c *config) { c.syncDelivery = true }
}

// WithoutSessionRevocation keeps the user's sessions when a reset or an
// invitation completes. The default ends every one of them through
// Deps.Sessions, which may then be left nil.
//
// This weakens a reset: whoever knew the old password may hold a session,
// and a session kept is a way back in that the reset did not close.
func WithoutSessionRevocation() Option {
	return func(c *config) { c.keepSessions = true }
}

// WithGrantRevoker revokes the user's application grants, offline ones
// included, with cause "password_reset" when a reset or an invitation
// completes. *oidcprovider.Provider satisfies GrantRevoker.
//
// The default is undecided: no grants are revoked, and a chain that runs the
// OpenID Provider refuses an undecided manager. Decide with this option or
// with WithoutGrantRevocation, not both: giving both fails construction with
// ErrConfig, and so does a nil revoker.
func WithGrantRevoker(revoker GrantRevoker) Option {
	return func(c *config) { c.grants, c.grantsSet = revoker, true }
}

// WithoutGrantRevocation decides to keep the user's application grants when a
// reset completes. The default is undecided (see WithGrantRevoker).
//
// This weakens a reset: a grant kept is a way back in for whoever held the
// old password, for as long as its refresh token lives.
func WithoutGrantRevocation() Option {
	return func(c *config) { c.keepGrants = true }
}

// WithResetRenderer replaces the reset message. The default is a neutral
// plain-text message carrying the link and its expiry, naming no product.
// A nil renderer fails construction with ErrConfig.
//
// Whatever it returns, the recipient is forced to the user's verified email.
func WithResetRenderer(renderer LinkRenderer) Option {
	return func(c *config) { c.resetRenderer = renderer }
}

// WithInvitationRenderer replaces the invitation message. The default is a
// neutral plain-text message carrying the link and its expiry, naming no
// product. A nil renderer fails construction with ErrConfig.
//
// Whatever it returns, the recipient is forced to the user's verified email.
func WithInvitationRenderer(renderer LinkRenderer) Option {
	return func(c *config) { c.invitationRenderer = renderer }
}

// WithChangedNoticeRenderer replaces the notice sent once a password was set.
// The default is a neutral plain-text message that carries no link and no
// password and says what to do if the change was not the user's. A nil
// renderer fails construction with ErrConfig.
//
// Whatever it returns, the recipient is forced to the user's verified email.
func WithChangedNoticeRenderer(renderer NoticeRenderer) Option {
	return func(c *config) { c.noticeRenderer = renderer }
}

// WithLogger replaces the logger. The default is the logger of the chain
// handling the request, else slog.Default() when the record is written.
// A nil logger fails construction with ErrConfig.
//
// No record this package writes carries an address, a token, a password, a
// hash or a user reference. A dependency failure is recorded by a fixed reason
// and the error's Go type, never by the error's own text.
func WithLogger(logger *slog.Logger) Option {
	return func(c *config) { c.logger, c.loggerGiven = logger, true }
}

// WithClock replaces the time source of the two token managers New builds.
// The default is clock.System(). A nil clock fails construction with
// ErrConfig.
//
// The token store keeps its own clock: a consumer who gives one here gives the
// store the same one. The time a password changed is the policy's clock
// (password.WithClock).
func WithClock(clk clock.Clock) Option {
	return func(c *config) { c.clock, c.clockGiven = clk, true }
}
