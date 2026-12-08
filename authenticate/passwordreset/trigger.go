package passwordreset

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/depfault"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/token/onetime"
)

// TriggerKind is what Trigger queued.
type TriggerKind int

// The kinds Trigger reports. The zero value is no kind.
const (
	// TriggerReset is a reset link, for a user who has a password, issued
	// under PurposeAdminReset.
	TriggerReset TriggerKind = iota + 1

	// TriggerInvitation is an invitation, for a user who has no password,
	// issued under PurposeInvitation.
	TriggerInvitation
)

// String returns "reset" or "invitation", and "unknown" for any other value.
func (k TriggerKind) String() string {
	switch k {
	case TriggerReset:
		return "reset"
	case TriggerInvitation:
		return "invitation"
	default:
		return "unknown"
	}
}

// TriggerOutcome is what Trigger queued. It never carries the link.
type TriggerOutcome struct {
	// Kind is what was queued: a reset or an invitation.
	Kind TriggerKind

	// ExpiresAt is when the queued link stops being redeemable.
	ExpiresAt time.Time
}

// The reasons Trigger refuses a user for, carried by TriggerRefusal.Reason.
// They are judged in this order, and the first that applies is the one
// reported.
const (
	// ReasonInactive refuses a user who is not active.
	ReasonInactive = "inactive"

	// ReasonEmailRecentlyChanged refuses a user whose email changed within
	// the cool-down (WithEmailChangeCooldown). Invite's refusal for the same
	// cause names it too.
	ReasonEmailRecentlyChanged = "email-recently-changed"

	// ReasonNoVerifiedEmail refuses a user with no verified email.
	ReasonNoVerifiedEmail = "no-verified-email"

	// ReasonRefusedByCheck refuses a user a consumer check (WithChecks)
	// refused.
	ReasonRefusedByCheck = "refused-by-check"
)

var (
	// ErrTriggerNotAllowed is matched by every refusal of Trigger for the
	// user it names. The concrete error is a *TriggerRefusal carrying the
	// reason.
	ErrTriggerNotAllowed = errors.New("passwordreset: trigger not allowed")

	// ErrTriggerLimited is matched by a refusal of Trigger because a budget
	// is spent. The concrete error is a *TriggerLimited carrying the time to
	// wait.
	ErrTriggerLimited = errors.New("passwordreset: trigger limited")

	// ErrTriggerUnavailable is matched when Trigger could not queue the
	// message, or could not decide a budget. Nothing it issued stays
	// redeemable, except as Trigger's documentation says.
	ErrTriggerUnavailable = errors.New("passwordreset: trigger unavailable")
)

// TriggerRefusal is Trigger's refusal of a user, with the reason: one of the
// Reason constants. It matches ErrTriggerNotAllowed.
type TriggerRefusal struct {
	// Reason is one of the Reason constants.
	Reason string
}

// Error names the reason, and never the user or the address.
func (e *TriggerRefusal) Error() string {
	return "passwordreset: trigger not allowed: " + e.Reason
}

// Unwrap returns ErrTriggerNotAllowed.
func (e *TriggerRefusal) Unwrap() error { return ErrTriggerNotAllowed }

// TriggerLimited is Trigger's refusal because a budget is spent. It matches
// ErrTriggerLimited.
type TriggerLimited struct {
	// RetryAfter is how long to wait before the budget may allow again.
	RetryAfter time.Duration
}

// Error names the time to wait.
func (e *TriggerLimited) Error() string {
	return "passwordreset: trigger limited: retry after " + e.RetryAfter.String()
}

// Unwrap returns ErrTriggerLimited.
func (e *TriggerLimited) Unwrap() error { return ErrTriggerLimited }

// triggerUnavailable is ErrTriggerUnavailable with the cause that made it,
// whose text it never carries: a sender's failure may quote the recipient's
// address, and a charger's the key it was given. errors.Is and errors.As reach
// both ErrTriggerUnavailable and the cause.
type triggerUnavailable struct {
	what  string
	cause error
}

// unavailable returns ErrTriggerUnavailable for what failed, with cause
// reachable but not quoted.
func unavailable(what string, cause error) error {
	return &triggerUnavailable{what: what, cause: cause}
}

// Error names what failed, and never the cause's text.
func (e *triggerUnavailable) Error() string {
	return "passwordreset: trigger unavailable: " + e.what
}

// Unwrap returns ErrTriggerUnavailable and the cause.
func (e *triggerUnavailable) Unwrap() []error { return []error{ErrTriggerUnavailable, e.cause} }

// Trigger queues, for an administrator, the password reset of user: a reset
// link when the user has a password, an invitation when not. It reports which
// was queued and when its link expires; the link itself never leaves the
// message.
//
// Unlike Request, it is told why it refused, and unlike Invite, it serves
// users who have a password. The order is fixed:
//
//  1. the actor is read with admin.ActorFrom; none is admin.ErrNoActor,
//     before anything is loaded;
//  2. the user is loaded by reference; an unknown user is
//     identity.ErrUserNotFound, returned bare. A loader that fails, or that
//     answers no user, another user, or a user with no username (whose link
//     could never be redeemed), is a dependency failure, logged at ERROR;
//  3. the user is refused with a *TriggerRefusal, matching
//     ErrTriggerNotAllowed, for the first reason that applies: inactive
//     (ReasonInactive), email changed within the cool-down
//     (ReasonEmailRecentlyChanged, WithEmailChangeCooldown), no verified
//     email (ReasonNoVerifiedEmail), refused by a consumer check
//     (ReasonRefusedByCheck);
//  4. the administrator's budget, then the user's, is charged
//     (WithTriggerActorLimit, WithTriggerTargetLimit); a spent one is a
//     *TriggerLimited, matching ErrTriggerLimited, carrying the budget's
//     window as the time to wait, and one whose charger cannot decide is
//     ErrTriggerUnavailable, logged. A charge is never refunded;
//  5. a token is issued: of purpose PurposeAdminReset with the reset
//     lifetime for a user with a password, of purpose PurposeInvitation with
//     the invitation lifetime for one without;
//  6. the message is handed to the sender, the reset or invitation renderer's,
//     addressed to the user's verified email whatever the renderer returns.
//
// Nothing is issued on a refusal, a spent budget or an undecided one. A token
// store that fails at issue is a dependency failure, logged, not
// ErrTriggerUnavailable: nothing was handed over.
//
// A dependency failure, the loader's or the token store's, is returned under
// fixed text, which never quotes the dependency's own (it may carry what the
// consumer's store holds), with the dependency's error reachable through
// errors.Is and errors.As. Its outcome is none of Trigger's: the
// administration route answers it 500 whatever the dependency's error wraps.
// A caller that reads the chain itself should know that a consumer's error
// wrapping, say, ErrTriggerNotAllowed is still reachable in it. When the sender refuses
// the message (notify.ErrQueueFull from a queued sender, or a synchronous
// sender's failure under WithSynchronousDelivery), the token is revoked and
// the error matches ErrTriggerUnavailable and wraps the sender's, for
// errors.Is and errors.As, without quoting its text, which may carry the
// address. The
// revocation runs detached from ctx's cancellation and bounded, so a caller
// that hung up still leaves no unqueued link valid. If the revocation fails
// too, it is logged at ERROR, and the token may stay redeemable until it
// expires (accepted).
//
// A nil error means the message was queued, not delivered: a sender that
// queues logs a later delivery failure and reports it to nobody, and the
// token then expires unused.
//
// Triggered resets do not count against Request's per-user issuance limit,
// and Request does not count against them: the two purposes are kept apart.
func (r *Resets) Trigger(ctx context.Context, user identity.UserID) (TriggerOutcome, error) {
	actor, err := admin.ActorFrom(ctx)
	if err != nil {
		return TriggerOutcome{}, err
	}

	details, err := r.loadByID(ctx, user, msgTriggerLoadFailed)
	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		// loadByID answers the bare sentinel, and only for the loader's
		// answer that the user is unknown.
		return TriggerOutcome{}, err
	case err != nil:
		return TriggerOutcome{}, dependencyFault(err, msgTriggerLoadFailed)
	}

	if details.Username == "" {
		// Redemption writes keyed on the username, so the link could never
		// be redeemed, and "queued" would be untrue.
		return TriggerOutcome{}, dependencyFault(
			r.loaderViolation(ctx, "passwordreset: the user loader answered a user with no username"),
			msgTriggerLoadFailed)
	}

	if reason := r.refusalReason(ctx, details); reason != "" {
		return TriggerOutcome{}, &TriggerRefusal{Reason: reason}
	}

	// After every refusal, so a refused user spends no budget, and before
	// anything is issued. The actor first: an administrator past their own
	// budget spends no user's.
	if err := r.charge(ctx, r.actorBudget, actorBudgetKey+actor); err != nil {
		return TriggerOutcome{}, err
	}
	if err := r.charge(ctx, r.targetBudget, targetBudgetKey+string(details.ID)); err != nil {
		return TriggerOutcome{}, err
	}

	tokens, kind, render := r.adminResets, TriggerReset, r.resetRenderer
	if len(details.Password) == 0 {
		tokens, kind, render = r.invitations, TriggerInvitation, r.invitationRenderer
	}

	presented, tok, err := tokens.Issue(ctx, string(details.ID))
	if err != nil {
		r.logFailure(ctx, err, msgTriggerIssueFailed, "token-issue")

		return TriggerOutcome{}, dependencyFault(err, msgTriggerIssueFailed)
	}

	if err := r.deliver(ctx, render(r.link(presented), tok.ExpiresAt), details.Email); err != nil {
		r.revokeIssued(ctx, tokens, presented)

		return TriggerOutcome{}, unavailable("the message was not queued", err)
	}

	return TriggerOutcome{Kind: kind, ExpiresAt: tok.ExpiresAt}, nil
}

// The fixed texts of Trigger's dependency failures, in its records and in the
// errors it returns.
const (
	msgTriggerLoadFailed  = "passwordreset: the user to trigger a reset for could not be loaded"
	msgTriggerIssueFailed = "passwordreset: the triggered token could not be issued"
)

// dependencyFault marks err, a failure of the user loader or the token store,
// as one: text in place of err's own, which may quote what the consumer's
// store holds, and a match for depfault.ErrFailed, which no consumer can build.
// err stays reachable through errors.Is and errors.As. The mark is what lets
// the administration route answer such a failure as an outage, whatever err
// wraps: a consumer's error that wraps a *TriggerRefusal, a *TriggerLimited,
// ErrTriggerUnavailable or admin.ErrNoActor is not Trigger's outcome.
func dependencyFault(err error, text string) error {
	return diag.Wrap(err, text, depfault.ErrFailed)
}

// refusalReason returns the first reason details may not be triggered for,
// or "" when none applies.
func (r *Resets) refusalReason(ctx context.Context, details *identity.Details) string {
	switch {
	case !details.Active:
		return ReasonInactive

	// After the activity check and before the verification check: an
	// administrator's email change clears verification, so the other order
	// would hide the reason the owner most needs reported.
	case r.emailRecentlyChanged(details.EmailChangedAt):
		return ReasonEmailRecentlyChanged

	case !details.EmailVerified() || details.Email == "":
		return ReasonNoVerifiedEmail
	}

	if err := r.runChecks(ctx, details); err != nil {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: a check refused the trigger")

		return ReasonRefusedByCheck
	}

	return ""
}

// The prefixes of the keys Trigger's budgets are charged under, before the
// actor's identifier and the user's reference. They keep the two counts
// apart on one shared charger, and apart from any other budget kept on it.
const (
	actorBudgetKey  = "admin-trigger-actor:"
	targetBudgetKey = "admin-trigger-target:"
)

// charge charges key to budget: nil when the charge was accepted, a
// *TriggerLimited when the budget is spent, and ErrTriggerUnavailable, logged,
// when the charger could not decide. A charge is never refunded, so a burst
// cannot overshoot the budget.
func (r *Resets) charge(ctx context.Context, budget triggerBudget, key string) error {
	_, exceeded, err := budget.charger.Charge(ctx, key)
	// The error first: a charger that cannot decide reports exceeded too, and
	// it is an outage, not a spent budget.
	if err != nil {
		err = r.sanitize(ctx, err)
		r.logFailure(ctx, err, "passwordreset: a trigger budget could not be decided", "trigger-limiter")

		return unavailable("a budget could not be decided", err)
	}

	if exceeded {
		return &TriggerLimited{RetryAfter: budget.window}
	}

	return nil
}

// emailRecentlyChanged reports whether less than the cool-down has passed,
// by the Resets clock, since changedAt. An unknown time (zero) never does, and
// neither does any time when the cool-down is off. A time after now, a store
// clock ahead of this one, does: refusing is the safe side.
func (r *Resets) emailRecentlyChanged(changedAt time.Time) bool {
	if r.cooldown <= 0 || changedAt.IsZero() {
		return false
	}

	return r.clock.Now().Sub(changedAt) < r.cooldown
}

// revokeIssued spends presented, a token tokens issued for a message the
// sender refused, so that no link that was never queued stays redeemable. It
// runs detached from ctx's cancellation and bounded; a failure is logged.
func (r *Resets) revokeIssued(ctx context.Context, tokens *onetime.Tokens, presented string) {
	err := bounded(ctx, func(c context.Context) error {
		checked, err := tokens.Check(c, presented, "")
		if err != nil {
			return err
		}

		return tokens.Consume(c, checked)
	})
	if err != nil {
		// Always ERROR, even when the caller hung up: a live link that was
		// never queued is left behind until it expires.
		// Check and Consume cannot tell a token already spent or expired from a
		// store that failed, so the record claims no more than that.
		r.logger.LogAttrs(ctx, slog.LevelError,
			"passwordreset: the triggered token could not be revoked after the sender refused its message "+
				"(it was spent, it expired, or the token store failed); it may stay redeemable until it expires",
			diag.Failure("token-store", err)...)
	}
}
