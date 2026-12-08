package passwordreset

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/hangup"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

// Request issues a reset token for the active user whose verified email is
// address, and sends them a link to the consumer's page carrying it.
//
// It returns nothing, on every branch. An unknown, unverified or inactive
// address, a user whose email changed within the cool-down, a user a check
// refuses, a reached issuance limit, and a failure of the user store, the
// token store or the sender are indistinguishable to the caller, so a caller
// cannot leak the difference even by accident. Each cause is logged, and no
// record carries the address or the user reference.
//
// The email-change cool-down (WithEmailChangeCooldown) holds Request as it
// holds Trigger and Invite, by the same clock and rule: a user whose email
// changed less than the cool-down ago, or at a time after now, is sent
// nothing, and the refusal is logged at DEBUG, naming neither the address nor
// the user reference. This is the cost of the cool-down: an owner whose email
// an administrator just changed cannot reset their own password until it
// passes, and the answer does not say why. WithoutEmailChangeCooldown turns it off here too.
//
// address is passed to the user store exactly as given; matching it is the
// store's (identity.EmailLoader matches ignoring case). The message goes to the
// user's verified email as the store holds it, whatever the renderer returns.
//
// The link is Deps.LinkOrigin, then the page path, then "#token=" and the
// token: the fragment never reaches a server, so the token is not in any
// access log. Nothing of the link comes from a request.
//
// A timing residue remains: the token write runs only for an address that
// resolves. The non-blocking sender removes the largest part, the delivery.
//
// The work runs detached from ctx's cancellation, keeping its values: a caller
// that hangs up must not make a request for an account cheaper than one for
// none. It is bounded instead, by 10 seconds unless WithRequestTimeout says
// otherwise; a dependency still stalled at the bound is cut off and logged.
func (r *Resets) Request(ctx context.Context, address string) {
	ctx, cancel := detach.Bounded(ctx, r.requestTimeout)
	defer cancel()

	details, ok := r.lookup(ctx, address)
	if !ok {
		return
	}

	if err := r.runChecks(ctx, details); err != nil {
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: a check refused the reset request")

		return
	}

	// One bounded issue, not a count and then an issue: of a burst of requests
	// for one user, on this process or another, no more than the limit are
	// issued a token.
	presented, tok, err := r.resets.IssueWithin(ctx, string(details.ID), r.issuanceLimit)
	switch {
	case errors.Is(err, onetime.ErrIssueLimitReached):
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: issuance limit reached",
			slog.Int("limit", r.issuanceLimit))

		return
	case err != nil:
		r.logFailure(ctx, err, "passwordreset: the reset token could not be issued", "token-issue")

		return
	}

	r.send(ctx, r.resetRenderer(r.link(presented), tok.ExpiresAt), details.Email,
		"passwordreset: the reset message could not be sent")
}

// lookup loads the user whose verified email is address, and reports whether
// a reset may go to them. No record quotes the address.
func (r *Resets) lookup(ctx context.Context, address string) (*identity.Details, bool) {
	details, err := r.users.LoadByEmail(ctx, address)
	// Before the not-found check: a hostile chain that wraps ErrUserNotFound is
	// an outage, never an unknown address.
	err = r.sanitize(ctx, err)

	switch {
	case errors.Is(err, identity.ErrUserNotFound):
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: no account for the submitted address")
	case err != nil:
		r.logFailure(ctx, err, "passwordreset: the submitted address could not be looked up", "user-loader")
	case details == nil:
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the user loader answered no user and no error")
	case !details.Active:
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the account is not active")
	case r.emailRecentlyChanged(details.EmailChangedAt):
		// Judged as Trigger and Invite judge it, and before verification for
		// the same reason: a link to an address an administrator just set,
		// and marked verified, is what the cool-down exists to hold back.
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the account's email changed within the cool-down")
	case !details.EmailVerified() || details.Email == "":
		// The loader matches verified emails only; a record that says otherwise
		// is not trusted with a reset.
		r.logger.LogAttrs(ctx, slog.LevelDebug, "passwordreset: the account has no verified email")
	case details.ID == "":
		// A token recorded against no reference could never be redeemed.
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the account carries no user reference")
	case details.Username == "":
		// A loader contract violation: the redemption's conditional write is
		// keyed on the username, so the token could never be redeemed.
		r.logger.LogAttrs(ctx, slog.LevelError, "passwordreset: the account carries no username")
	default:
		return details, true
	}

	return nil, false
}

// runChecks runs the consumer's checks in order over a copy of details, and
// returns the first refusal, sanitized.
func (r *Resets) runChecks(ctx context.Context, details *identity.Details) error {
	for _, check := range r.checks {
		err := check(ctx, cloneDetails(details))
		if err = r.sanitize(ctx, err); err != nil {
			return err
		}
	}

	return nil
}

// cloneDetails copies what a consumer's check could change and the library
// reads afterwards.
func cloneDetails(d *identity.Details) *identity.Details {
	c := *d
	c.Password = slices.Clone(d.Password)
	c.Roles = slices.Clone(d.Roles)

	return &c
}

// link builds the URL a message carries. The token is base64url and a dot, so
// it needs no escaping in a fragment.
func (r *Resets) link(token string) string {
	return r.linkOrigin + r.pagePath + "#token=" + token
}

// send forces the recipient to to and sends msg, logging a failure as failed.
func (r *Resets) send(ctx context.Context, msg notify.Message, to, failed string) {
	// Forced, whatever the renderer returned: a renderer is for wording, and
	// one that could choose the recipient could mail a live credential for one
	// account to another address.
	if err := r.deliver(ctx, msg, to); err != nil {
		r.logFailure(ctx, err, failed, "sender")
	}
}

// deliver forces the recipient to to, sends msg and returns the sender's
// sanitized failure, unlogged.
func (r *Resets) deliver(ctx context.Context, msg notify.Message, to string) error {
	msg.To = to

	return r.sanitize(ctx, r.sender.Send(ctx, msg))
}

// logFailure records a dependency failure by reason and Go type, at ERROR, or
// at DEBUG when the caller's own ending cut it short.
func (r *Resets) logFailure(ctx context.Context, err error, msg, reason string) {
	level := slog.LevelError
	if hangup.ByCaller(ctx, err) {
		level = slog.LevelDebug
	}

	r.logger.LogAttrs(ctx, level, msg, diag.Failure(reason, err)...)
}
