package passwordreset

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/token/onetime"
)

// changeTimeout bounds the password change that runs once the token is spent,
// detached from the caller's cancellation: the policy's rules again (a breach
// lookup and a history read included), the encoding, the retirement into the
// history and the conditional write.
const changeTimeout = 10 * time.Second

// errUserChanged is returned when the store answers a conditional write with
// a user other than the one the token was issued for.
var errUserChanged = errors.New("passwordreset: the store wrote a different user than the token names")

// RuleContainsNUL is the rule a candidate containing a NUL byte is refused by,
// before the token is consumed, whatever the policy's encoder.
//
// bcrypt refuses such a password only when it encodes it, which is after the
// consume, and that would spend the token over a password the user could have
// been asked to change. No form or keyboard produces a NUL, so refusing it for
// every encoder costs nobody a password they could type.
const RuleContainsNUL password.Rule = "contains NUL"

// SpentError is what Redeem returns for a failure after the token was
// consumed: the token is spent and the password is unchanged, so the user
// needs a new link. Err is the failure, which errors.Is and errors.As reach
// through it.
type SpentError struct {
	// User is the user the spent token was issued for.
	User identity.UserID

	// Invitation reports that the spent token was an invitation token.
	Invitation bool

	// Err is the failure the change returned.
	Err error
}

// Error returns fixed text: a dependency's own text is never part of it.
func (e SpentError) Error() string {
	return "passwordreset: the token was spent and the password was not set"
}

// Unwrap returns Err.
func (e SpentError) Unwrap() error { return e.Err }

// Redeem sets newPassword for the user a reset or invitation token was issued
// for. It signs nobody in.
//
// The order is fixed, and every step before the consume leaves the token
// redeemable:
//
//  1. the token is checked, as a reset token, then as a reset token an
//     administrator triggered, then as an invitation token;
//  2. its user is loaded by reference, and must exist and be active;
//  3. a token issued at or before the user's last password change or email
//     verification, or for a user whose email is not verified, is refused;
//  4. an invitation token for a user who has a password is refused;
//  5. the consumer's checks run (WithChecks);
//  6. newPassword is refused if it contains a NUL byte (RuleContainsNUL), and
//     the policy checks it (password.Policy.Check);
//  7. the token is consumed, atomically: of racing redemptions one wins;
//  8. the policy changes the password (password.Policy.Change), writing it
//     only while the stored hash is still the one loaded in step 2.
//
// Steps 1 to 5 and a lost race refuse with ErrInvalidReset, the same value
// whatever the cause. A policy refusal in step 6 is the policy's
// password.RejectedError, matching password.ErrPasswordRejected. A dependency
// failure before the consume (the user store, the password history, a breach
// lookup) is returned as the dependency returned it.
//
// Accepted: a failure in step 8 happens after the consume, because the
// encoder, the history and the write exist only there. It is returned as a
// SpentError naming the user, wrapping the failure (identity.ErrNotUpdated
// when the password changed meanwhile, an encoder error,
// password.ErrHistoryUnavailable, a write failure); the password is unchanged
// and the token is spent, so the user asks for a new link. Step 8 runs detached from the caller's
// cancellation, bounded, so a client that hangs up once the token is spent
// does not lose it for nothing.
//
// Verification slots: with the WithVerificationSlots option, Redeem takes one
// slot once step 1 has found the token live, so a token that is malformed,
// unknown, expired or spent costs none. It holds the slot through steps 2 to
// 8, the policy's checks (one Argon2id derivation per remembered password), the
// consume and the change, and releases it as soon as step 8 returns, before
// the user's sign-ins are ended and the notice is sent, and on every earlier
// exit. When no slot can be taken, Redeem returns before the consume: the token
// is unspent and redeems later, and the error matches
// authenticate.ErrVerificationBusy (joined with the context's error when the
// caller hung up while waiting). The default, with no option, is that Redeem
// takes no slot and its derivations are not bounded: a caller that calls it
// directly passes its own slots, and the HTTP chain passes form login's
// automatically (httpsec.EnablePasswordReset).
func (r *Resets) Redeem(ctx context.Context, token, newPassword string, opts ...RedeemOption) (Result, error) {
	cfg := redeemOptions(opts)

	tokens, invitation, ok := r.route(ctx, token)
	if !ok {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the presented token is not redeemable")

		return Result{}, ErrInvalidReset
	}

	// The slot is taken only once the token is known to be live, and before
	// anything that derives. A refusal here returns before the consume.
	held, release, err := r.acquire(ctx, cfg.slots)
	if err != nil {
		return Result{}, err
	}

	// Every exit before the explicit release below, a panic included, frees
	// the slot; release runs once whichever call comes first.
	defer release()

	var (
		details *identity.Details

		// refusal is what the check returned: onetime hands it back
		// unchanged, and holding it tells this package's own refusals and the
		// dependencies' failures apart from the token manager's own.
		refusal error
	)

	check := func(ctx context.Context, tok onetime.Token) error {
		d, err := r.admit(ctx, tok, invitation, newPassword)
		if err != nil {
			refusal = err

			return err
		}

		details = d

		return nil
	}

	if _, err := tokens.Redeem(held, token, "", check); err != nil {
		return Result{}, r.redemptionError(ctx, err, refusal)
	}

	changedAt, err := r.change(held, details, newPassword)

	// The derivations are over once the change returns: ending sign-ins and
	// sending the notice hold no slot.
	release()

	if err != nil {
		return Result{}, SpentError{User: details.ID, Invitation: invitation, Err: err}
	}

	res := Result{User: details.ID, Username: details.Username, Invitation: invitation}
	r.endSignIns(ctx, details.ID, &res)
	r.notifyChanged(ctx, details.Email, changedAt)

	return res, nil
}

// acquire takes one of slots, when there are any. It returns the context the
// redemption runs under, holding the slot, and the release, which runs once
// however often it is called: the port's release may not be idempotent, and
// Redeem calls it on its way out and again from a deferred call.
//
// A refusal is authenticate.ErrVerificationBusy, joined with the context's
// error and cause when the caller's context ended. The port's own error is
// logged and never returned, so its text cannot reach a response.
func (r *Resets) acquire(ctx context.Context, slots authenticate.VerificationSlots) (context.Context, func(), error) {
	if nilcheck.IsNil(slots) {
		return ctx, func() {}, nil
	}

	held, release, err := slots.AcquireVerification(ctx)
	if err != nil {
		if release != nil {
			// The contract says a failed acquisition holds nothing; a port
			// that broke it still gets its slot back.
			release()
		}

		return ctx, func() {}, r.busy(ctx, err)
	}

	if held == nil {
		r.logger.LogAttrs(ctx, slog.LevelError,
			"passwordreset: the verification slots granted a slot with no context; the caller's is used")

		held = ctx
	}

	if release == nil {
		return held, func() {}, nil
	}

	return held, sync.OnceFunc(release), nil
}

// busy builds the refusal for a failed acquisition: the library's own error,
// so a port's text is never passed on.
func (r *Resets) busy(ctx context.Context, err error) error {
	err = r.sanitize(ctx, err)
	if !errors.Is(err, authenticate.ErrVerificationBusy) {
		r.logFailure(ctx, err, "passwordreset: the verification slots failed; the redemption is refused as busy",
			"verification-slots")
	} else {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: no verification slot was free in time")
	}

	ctxErr := ctx.Err()
	if ctxErr == nil {
		return authenticate.ErrVerificationBusy
	}

	// The walk is the abort check as well: a cause whose chain cannot be
	// walked is left out, so the refusal stays walkable.
	if matched, abort := detach.CauseWalk(ctx, ctxErr); !matched && abort == nil {
		if cause := context.Cause(ctx); cause != nil {
			return errors.Join(authenticate.ErrVerificationBusy, ctxErr, cause)
		}
	}

	return errors.Join(authenticate.ErrVerificationBusy, ctxErr)
}

// route finds the manager that issued token. Check writes nothing, so asking
// each costs nothing but a read. A reset an administrator triggered is
// redeemed exactly as one the user requested.
func (r *Resets) route(ctx context.Context, token string) (*onetime.Tokens, bool, bool) {
	for _, resets := range []*onetime.Tokens{r.resets, r.adminResets} {
		if _, err := resets.Check(ctx, token, ""); err == nil {
			return resets, false, true
		}
	}

	if _, err := r.invitations.Check(ctx, token, ""); err == nil {
		return r.invitations, true, true
	}

	return nil, false, false
}

// admit runs every check before the consume, in order, and returns the loaded
// user. A refusal is ErrInvalidReset; a policy refusal and a dependency
// failure are returned as they are.
func (r *Resets) admit(ctx context.Context, tok onetime.Token, invitation bool, candidate string) (*identity.Details, error) {
	details, err := r.load(ctx, identity.UserID(tok.Subject))
	if err != nil {
		return nil, err
	}

	if !issuedAfter(tok.IssuedAt, details.PasswordChangedAt) || !issuedAfter(tok.IssuedAt, details.EmailVerifiedAt) ||
		!issuedAfter(tok.IssuedAt, details.EmailChangedAt) || !details.EmailVerified() {
		// A reset that outlived a password change, or an email change, is no
		// longer the user's to redeem: its link went to the address the user
		// had then. An unknown change time (zero) refuses nothing.
		r.logger.LogAttrs(ctx, slog.LevelDebug,
			"passwordreset: the token predates the user's last password change, email change or email verification")

		return nil, ErrInvalidReset
	}

	if invitation && len(details.Password) > 0 {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the invited user already has a password")

		return nil, ErrInvalidReset
	}

	if err := r.runChecks(ctx, details); err != nil {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: a check refused the redemption")

		return nil, ErrInvalidReset
	}

	if strings.ContainsRune(candidate, 0) {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the new password contains a NUL byte")

		return nil, password.RejectedError{Rule: RuleContainsNUL}
	}

	err = r.policy.Check(ctx, details, candidate)
	if err = r.sanitize(ctx, err); err != nil {
		return nil, err
	}

	return details, nil
}

// issuedAfter reports whether a token issued at issued is newer than event.
// An event at the very instant of issue is not older than the token, and is
// refused: the safe side of the boundary.
func issuedAfter(issued, event time.Time) bool {
	return event.IsZero() || issued.After(event)
}

// load loads the token's user by the reference the token records, never by a
// username or address, which are reusable handles.
func (r *Resets) load(ctx context.Context, user identity.UserID) (*identity.Details, error) {
	details, err := r.users.LoadByUserID(ctx, user)
	err = r.sanitize(ctx, err)

	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the token's user no longer exists")

		return nil, ErrInvalidReset
	case err != nil:
		// A dependency failure: returned, not charged, and the token is kept.
		r.logFailure(ctx, err, "passwordreset: the token's user could not be loaded", "user-loader")

		return nil, err
	case details == nil:
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the user loader answered no user and no error")

		return nil, ErrInvalidReset
	case details.ID != user:
		r.logger.LogAttrs(ctx, slog.LevelError,
			"passwordreset: the user loader answered a different user than the token records")

		return nil, ErrInvalidReset
	case details.Username == "":
		// The conditional write is keyed on the username.
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the token's user carries no username")

		return nil, ErrInvalidReset
	case !details.Active:
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the token's user is not active")

		return nil, ErrInvalidReset
	}

	return details, nil
}

// redemptionError maps what the token manager's Redeem returned.
func (r *Resets) redemptionError(ctx context.Context, err, refusal error) error {
	switch {
	case refusal != nil:
		// The check refused, and onetime returned its error unchanged.
		if errors.Is(refusal, ErrInvalidReset) {
			return ErrInvalidReset
		}

		return refusal
	case errors.Is(err, onetime.ErrInvalidToken):
		// Expired or spent between the route and the consume, or a lost race.
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the token was not consumed")

		return ErrInvalidReset
	default:
		// Unreachable under onetime's contract, which returns only
		// ErrInvalidToken or a check's own error. Refused, and recorded.
		r.logFailure(ctx, err, "passwordreset: redeeming the token failed", "token-store")

		return ErrInvalidReset
	}
}

// change runs the policy's change once the token is spent, detached from the
// caller's cancellation and bounded by changeTimeout.
//
// It returns the time the password changed, as the policy's clock read it.
func (r *Resets) change(ctx context.Context, details *identity.Details, candidate string) (time.Time, error) {
	cctx, cancel := detach.Bounded(ctx, changeTimeout)
	defer cancel()

	var changedAt time.Time

	write := func(ctx context.Context, user *identity.Details, hash []byte, at time.Time) error {
		if err := r.write(ctx, user, hash, at); err != nil {
			return err
		}

		changedAt = at

		return nil
	}

	err := r.policy.Change(cctx, details, candidate, write)
	if err = r.sanitize(ctx, err); err != nil {
		level := slog.LevelError
		if errors.Is(err, identity.ErrNotUpdated) {
			level = slog.LevelWarn
		}

		r.logger.LogAttrs(ctx, level,
			"passwordreset: the token was spent and the password could not be changed",
			diag.Failure("password-change", err)...)

		return time.Time{}, err
	}

	return changedAt, nil
}

// write stores the new hash only while the stored hash is still the one
// loaded before the consume, so a password changed meanwhile is never
// overwritten.
func (r *Resets) write(ctx context.Context, user *identity.Details, hash []byte, changedAt time.Time) error {
	got, err := r.users.Update(ctx, user.Username,
		identity.WithUserPasswordChange(hash, changedAt),
		identity.WithUserPasswordIf(user.Password))
	if err = r.sanitize(ctx, err); err != nil {
		return err
	}

	if got == nil || got.ID != user.ID {
		// The username was reassigned between the load and the write, or the
		// store broke its contract: a password may have been written to an
		// account the token does not name.
		r.logger.LogAttrs(ctx, slog.LevelError,
			"passwordreset: the conditional write answered a different user than the token names",
			slog.Bool("alert", true))

		return errUserChanged
	}

	return nil
}

// endSignIns ends the user's sessions and revokes their grants, each detached
// from the caller's cancellation and bounded by detach.RevocationTimeout. The
// password is already set, so a failure is recorded in res and logged, and
// does not undo it.
func (r *Resets) endSignIns(ctx context.Context, user identity.UserID, res *Result) {
	if r.sessions != nil {
		res.SessionsNotEnded = r.revoke(ctx,
			"passwordreset: the password was set and the user's sessions could not be ended", "session-store",
			func(c context.Context) error { return r.sessions.DeleteByUser(c, user) })
	}

	if r.grants != nil {
		res.GrantsNotRevoked = r.revoke(ctx,
			"passwordreset: the password was set and the user's grants could not be revoked", "grant-revoker",
			func(c context.Context) error { return r.grants.RevokeUserGrants(c, user, grantRevocationCause) })
	}
}

// revoke runs call detached and bounded, logs a failure under msg and reports
// whether it failed.
func (r *Resets) revoke(ctx context.Context, msg, port string, call func(context.Context) error) bool {
	err := r.sanitize(ctx, bounded(ctx, call))
	if err == nil {
		return false
	}

	r.logger.LogAttrs(ctx, slog.LevelError, msg, diag.Failure(port, err)...)

	return true
}

// sanitize reduces an error a port returned to what the library may log and
// return, recording a hostile one.
func (r *Resets) sanitize(ctx context.Context, err error) error {
	return porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
}

// bounded runs call on a context that keeps ctx's values, outlives its
// cancellation and ends after detach.RevocationTimeout. The caller logs the
// failure under its own ctx.
func bounded(ctx context.Context, call func(context.Context) error) error {
	bctx, cancel := detach.Bounded(ctx, detach.RevocationTimeout)
	defer cancel()

	return call(bctx)
}
