package passwordreset

import (
	"log/slog"
	"time"

	"github.com/kartaladev/scrty/pkg/clock"
	"github.com/kartaladev/scrty/ratelimit"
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

	emailNoticeRenderer NoticeRenderer

	logger      *slog.Logger
	loggerGiven bool

	clock      clock.Clock
	clockGiven bool

	cooldown      time.Duration
	cooldownGiven bool
	cooldownOff   bool

	actorBudget  triggerBudget
	actorGiven   bool
	targetBudget triggerBudget
	targetGiven  bool
}

// triggerBudget is one of Trigger's budgets: the charger that counts it, and
// the window it counts over, which a refusal reports as the time to wait.
type triggerBudget struct {
	charger ratelimit.Charger
	window  time.Duration
}

// WithResetLifetime replaces how long a reset token stays redeemable, one the
// user requested and one an administrator triggered alike. The default is 30
// minutes. Zero or less fails construction with ErrConfig.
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
// Invitations are not limited by it, and neither are resets an administrator
// triggered: those are issued under their own purpose (PurposeAdminReset),
// which this count never sees.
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

// WithEmailChangeNoticeRenderer replaces the notice EmailChangeNotifier sends
// to the address an account's email was changed from, given the instant of the
// change. The default is a neutral plain-text message that carries no link and
// no address and says what to do if the change was not the owner's. A nil
// renderer fails construction with ErrConfig. It is independent of
// WithChangedNoticeRenderer, which words the notice of a changed password.
//
// Whatever it returns, the recipient is forced to the previous address. Keep
// the wording free of the new address: the notice goes to the old one.
func WithEmailChangeNoticeRenderer(renderer NoticeRenderer) Option {
	return func(c *config) { c.emailNoticeRenderer = renderer }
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

// WithClock replaces the time source of the three token managers New builds,
// of the email-change cool-down's judgement (WithEmailChangeCooldown), and of
// the default in-memory Trigger budgets. The default is clock.System(). A nil
// clock fails construction with ErrConfig.
//
// The token store keeps its own clock: a consumer who gives one here gives the
// store the same one. The time a password changed is the policy's clock
// (password.WithClock).
func WithClock(clk clock.Clock) Option {
	return func(c *config) { c.clock, c.clockGiven = clk, true }
}

// WithEmailChangeCooldown replaces how long after a user's email changed no
// link is mailed to them. The default is 24 hours. It is one setting for every
// path that issues one: Trigger refuses with ReasonEmailRecentlyChanged, Invite
// with ErrInvitationNotAllowed naming that reason, and Request sends nothing
// and answers as always. Zero or less fails construction with ErrConfig, and
// so does giving it together with WithoutEmailChangeCooldown.
//
// The cool-down stops an edit-then-reset takeover: an administrator, or
// whoever holds an administrator's session, changes a user's email to their
// own address and at once triggers a reset to it. While it runs, the notice
// sent to the previous address (admin.WithEmailChangeNotice) can reach the
// owner and be acted on. Every path is held, not Trigger alone: a link from
// the public Request or from Invite would reach the new address just the same.
//
// Its cost falls on the owner: a user whose email an administrator just
// changed cannot reset their own password through Request until the cool-down
// passes, and the public form does not say why.
//
// A link is held back while now - identity.Details.EmailChangedAt is less than
// the cool-down, strictly: at exactly the cool-down it is allowed. A zero
// EmailChangedAt, a change no store recorded, never refuses, so a consumer's
// own user store should record when an email changes for the cool-down to
// hold. A change time after now refuses.
//
// The time of the change is written by the user store's clock and judged by
// this package's (WithClock). Both should read one time source: a skew between
// them shortens or lengthens the cool-down by as much, and a skew longer than
// the cool-down defeats it.
func WithEmailChangeCooldown(cooldown time.Duration) Option {
	return func(c *config) { c.cooldown, c.cooldownGiven = cooldown, true }
}

// WithoutEmailChangeCooldown turns the email-change cool-down off, on every
// path at once: Trigger, Invite and Request all serve a user whose email
// changed a moment ago. There is no per-path setting. The default is the
// 24-hour cool-down of WithEmailChangeCooldown; giving both fails construction
// with ErrConfig.
//
// This gives up the protection against an edit-then-reset takeover: whoever
// can change a user's email can then reset their password to the new address
// at once, before the owner, told at the previous address, can act.
func WithoutEmailChangeCooldown() Option {
	return func(c *config) { c.cooldownOff = true }
}

// WithTriggerActorLimit replaces Trigger's budget per administrator: charger
// counts the triggers of each actor (admin.ActorFrom) under the key
// "admin-trigger-actor:" and the actor's identifier, and window is the time a
// refusal reports to wait (TriggerLimited.RetryAfter), the span charger counts
// over. The default is an in-memory budget of 30 triggers per hour per
// administrator, on WithClock's clock. A nil charger, typed nil included, or a
// window below one second fails construction with ErrConfig, and so does a
// charger that reports its own policy (a Policy() (limit int, window
// time.Duration) method, as ratelimit.MemoryLimiter has) with a window other
// than the one given: the retry time would then contradict the charger. Given
// twice, the last one applies.
//
// The actor's budget is charged before the user's (WithTriggerTargetLimit),
// and only once the user is not refused: an administrator past their own
// budget spends no user's. A charge is never refunded, whatever the trigger
// then does, so a burst cannot overshoot the budget, and the charger must
// charge in one indivisible step (ratelimit.Charger). A charger that cannot
// decide refuses the trigger with ErrTriggerUnavailable, and the failure is
// logged.
//
// The in-memory default counts in this process only, and per Resets value: two
// Resets values in one process, built with the default, count separately, and
// each lets an administrator trigger the full budget. A deployment with several
// replicas, or several Resets values that must share one budget, passes a
// charger over a shared store. Because the keys are
// prefixed, one charger may serve both budgets, and other budgets too, without
// mixing their counts. Neither budget counts Request's issuance, nor does
// Request's limit count triggers.
func WithTriggerActorLimit(charger ratelimit.Charger, window time.Duration) Option {
	return func(c *config) { c.actorBudget, c.actorGiven = triggerBudget{charger, window}, true }
}

// WithTriggerTargetLimit replaces Trigger's budget per user: charger counts
// the triggers for each user under the key "admin-trigger-target:" and the
// user's reference, and window is the time a refusal reports to wait. The
// default is an in-memory budget of 3 triggers per hour per user, on
// WithClock's clock, which also caps the invitations sent through Trigger. A
// nil charger, typed nil included, a window below one second, or a charger
// that reports its own policy (as in WithTriggerActorLimit) with a window
// other than the one given fails construction with ErrConfig. Given twice, the
// last one applies.
//
// It is charged after the administrator's budget (WithTriggerActorLimit), and
// everything said there holds here: never refunded, an undecided charge is
// ErrTriggerUnavailable, and the in-memory default counts in this process
// only and per Resets value (two Resets values in one process count
// separately), so a deployment with several replicas passes a charger over a
// shared store.
func WithTriggerTargetLimit(charger ratelimit.Charger, window time.Duration) Option {
	return func(c *config) { c.targetBudget, c.targetGiven = triggerBudget{charger, window}, true }
}
