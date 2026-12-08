package passwordreset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/kartaladev/scrty/identity"
)

// Invite issues an invitation token for user, who must be active, have a
// verified email and have no password, and sends the invitation message to
// that email. Redeem with the token sets the user's first password.
//
// Unlike Request, Invite is for an administrator, who is told why it refused:
//
//   - an unknown user is identity.ErrUserNotFound;
//   - a user who is inactive, whose email changed within the cool-down
//     (WithEmailChangeCooldown), who has no verified email, who has a
//     password, or who is refused by a consumer check (WithChecks) is
//     ErrInvitationNotAllowed, wrapped with the reason, judged in that order
//     and the first that applies reported. The cool-down's reason is the text
//     of ReasonEmailRecentlyChanged, as Trigger reports it; it is judged
//     before verification because an administrator's email change clears
//     verification, and the other order would hide it;
//   - a failure of the user store or the token store is returned as it is.
//
// Nothing is issued on any refusal. An invitation is not limited per user, and
// invitations already issued stay valid until one sets a password, after which
// Redeem refuses every remaining one.
//
// A failure to send is returned under WithSynchronousDelivery, where the
// administrator is waiting for it; otherwise the sender only queues the
// message and the failure is logged. The token is already issued in either
// case, and expires unused.
func (r *Resets) Invite(ctx context.Context, user identity.UserID) error {
	details, err := r.loadInvitee(ctx, user)
	if err != nil {
		return err
	}

	presented, tok, err := r.invitations.Issue(ctx, string(details.ID))
	if err != nil {
		r.logFailure(ctx, err, "passwordreset: the invitation token could not be issued", "token-issue")

		return fmt.Errorf("passwordreset: issue invitation: %w", err)
	}

	msg := r.invitationRenderer(r.link(presented), tok.ExpiresAt)

	err = r.deliver(ctx, msg, details.Email)
	switch {
	case err == nil:
		return nil
	case r.syncDelivery:
		return fmt.Errorf("passwordreset: send invitation: %w", err)
	default:
		r.logFailure(ctx, err, "passwordreset: the invitation message could not be sent", "sender")

		return nil
	}
}

// loadInvitee loads user and refuses, with the reason, one who may not be
// invited. No record quotes the address or the reference.
func (r *Resets) loadInvitee(ctx context.Context, user identity.UserID) (*identity.Details, error) {
	details, err := r.loadByID(ctx, user, "passwordreset: the invited user could not be loaded")
	if err != nil {
		return nil, err
	}

	switch {
	case !details.Active:
		return nil, notAllowed("user is not active")
	// After the activity check and before the verification check, as Trigger
	// judges it: an administrator's email change clears verification, so the
	// other order would hide the reason worth reporting.
	case r.emailRecentlyChanged(details.EmailChangedAt):
		return nil, notAllowed(ReasonEmailRecentlyChanged)
	case !details.EmailVerified() || details.Email == "":
		return nil, notAllowed("user has no verified email")
	case len(details.Password) > 0:
		return nil, notAllowed("user has a password")
	}

	if err := r.runChecks(ctx, details); err != nil {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: a check refused the invitation")

		return nil, notAllowed("refused by a check")
	}

	return details, nil
}

// loadByID loads user for an administrator's call, holding the loader to its
// contract: an unknown user is identity.ErrUserNotFound, a failure is logged
// under failed and returned, and an answer of no user, or of another user, is
// an error logged at ERROR. No record quotes the reference.
func (r *Resets) loadByID(ctx context.Context, user identity.UserID, failed string) (*identity.Details, error) {
	details, err := r.users.LoadByUserID(ctx, user)
	// Before the not-found check, as in Request: a hostile chain that wraps
	// ErrUserNotFound is an outage.
	err = r.sanitize(ctx, err)

	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		return nil, identity.ErrUserNotFound
	case err != nil:
		r.logFailure(ctx, err, failed, "user-loader")

		return nil, err
	case details == nil:
		return nil, r.loaderViolation(ctx, "passwordreset: the user loader answered no user and no error")
	case details.ID != user:
		return nil, r.loaderViolation(ctx,
			"passwordreset: the user loader answered a different user than the one asked for")
	}

	return details, nil
}

// notAllowed is ErrInvitationNotAllowed with the reason.
func notAllowed(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvitationNotAllowed, reason)
}

// loaderViolation logs msg at ERROR and returns it as an error: the user
// loader broke its contract.
func (r *Resets) loaderViolation(ctx context.Context, msg string) error {
	r.logger.LogAttrs(ctx, slog.LevelError, msg)

	return errors.New(msg)
}
