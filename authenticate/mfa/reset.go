package mfa

//go:generate mockgen -source=reset.go -destination=reset_mock_test.go -package=mfa_test -typed
//go:generate mockgen -destination=sender_mock_test.go -package=mfa_test -typed github.com/kartaladev/scrty/notify Sender
//go:generate mockgen -destination=userloader_mock_test.go -package=mfa_test -typed github.com/kartaladev/scrty/identity UserLoader

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/ctxlog"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/eventsink"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/pkg/clock"
)

// SessionRevoker ends every session of a user. *session.Sessions and every
// session.Store satisfy it through their DeleteByUser.
type SessionRevoker interface {
	// DeleteByUser removes every session of user. A reset calls it on a
	// context that keeps the caller's values but not its cancellation, with
	// a deadline of its own, so an implementation honours that deadline and
	// does not rely on the caller's.
	DeleteByUser(ctx context.Context, user identity.UserID) error
}

// resetGrantCause is the cause a reset revokes the user's grants with.
const resetGrantCause = "mfa_reset"

// GrantRevoker revokes every grant an application holds for a user, those with
// offline access included. *oidcprovider.Provider satisfies it.
type GrantRevoker interface {
	// RevokeUserGrants revokes every grant of user, recording cause. Revoking
	// what is already revoked is not an error. A reset calls it on a context
	// detached from the caller's cancellation, with a deadline of its own.
	RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error
}

// ResetDeps is what ResetEnrolment works through. Which fields are required
// depends on the options: every dependency a step needs must be given unless
// that step is turned off by its explicit option, and a missing one is an
// ErrConfig before anything is written. A nil dependency is never read as an
// opt-out, apart from Grants, whose absence means no provider is in use.
type ResetDeps struct {
	// Enrolments are the methods whose enrolment of the user the reset
	// removes, through each one's RemoveEnrolment, in order. Always required:
	// an empty list, or an absent entry, is an ErrConfig.
	Enrolments []Method

	// Sessions ends the user's sessions. Required unless
	// WithoutResetSessionRevocation.
	Sessions SessionRevoker

	// Grants revokes the user's application grants. Nil means no provider is in
	// use and the reset revokes none, which is the one field where absence is
	// not an ErrConfig: nothing else in the reset depends on a provider. A typed
	// nil is an ErrConfig. A consumer running the OpenID provider must set it
	// (the provider's Provider.RevokeUserGrants satisfies it): this package
	// cannot see a provider, so with Grants nil a reset revokes no grant, and
	// the user's refresh tokens keep working after it. It is needed whatever Sessions is: a raw session.Store
	// ends sessions with no report a provider could see, so the provider learns
	// of the reset through this field alone.
	Grants GrantRevoker

	// Users loads the user's details for the contact address. Required unless
	// WithoutResetNotification.
	Users identity.UserLoader

	// Sender queues the notification. Required unless
	// WithoutResetNotification.
	Sender notify.Sender

	// Contact resolves the notification's address. Nil means
	// UsernameAsAddress.
	Contact ContactResolver
}

// resetConfig is what the options set. The zero value is not the default;
// newResetConfig is.
type resetConfig struct {
	revokeSessions bool
	keepGrants     bool
	notify         bool
	clock          clock.Clock
	message        func(at time.Time) (subject, body string)
	// messageUnset records a WithResetMessage given a nil builder, which is
	// refused as ErrConfig rather than read as the default.
	messageUnset bool

	// events is the reset's own security-event sink
	// (WithResetSecurityEvents).
	events eventsink.Own
}

func newResetConfig(opts []ResetOption) resetConfig {
	c := resetConfig{revokeSessions: true, notify: true, clock: clock.System(), message: defaultResetMessage}

	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}

	return c
}

// ResetOption configures ResetEnrolment. A nil option is ignored.
type ResetOption func(*resetConfig)

// WithoutResetSessionRevocation keeps the user's sessions, replacing the default of
// deleting every one of them.
//
// What it gives up: a session that satisfied MFA with the lost or compromised
// authenticator stays usable until it expires. It is for a consumer who
// revokes sessions elsewhere, as part of the same administrative action.
func WithoutResetSessionRevocation() ResetOption {
	return func(c *resetConfig) { c.revokeSessions = false }
}

// WithoutResetGrantRevocation keeps the user's application grants, replacing the
// default of revoking every one of them when ResetDeps.Grants is given. With no
// ResetDeps.Grants it changes nothing. The sessions end as usual.
//
// What it gives up: a reset can mean the second factor is in someone else's
// hands, and a grant kept is what they would keep, for as long as its refresh
// token lives.
func WithoutResetGrantRevocation() ResetOption {
	return func(c *resetConfig) { c.keepGrants = true }
}

// WithoutResetNotification sends nothing, replacing the default of notifying
// the user at their contact address.
//
// What it gives up: the user learns of the reset only when they next sign in.
// A reset they did not ask for — an operator deceived by someone posing as
// them — then goes unnoticed until the attacker has used it.
func WithoutResetNotification() ResetOption {
	return func(c *resetConfig) { c.notify = false }
}

// WithResetClock replaces the source of the instant the notification names.
// The default is clock.System(). A nil clock, typed nil included, is ignored,
// keeping the default: the reset has no configuration error to return before
// it removes the enrolment.
func WithResetClock(clk clock.Clock) ResetOption {
	return func(c *resetConfig) {
		if !nilcheck.IsNil(clk) {
			c.clock = clk
		}
	}
}

// WithResetMessage replaces the default subject and body of the reset
// notification with what build returns for the instant of the reset.
//
// The default is "Your sign-in verification was reset", with a plain-text body
// that names the time of the reset, says the user will be asked to set up the
// second step again, and tells them to contact their administrator if they did
// not ask for it. It carries no code, secret, provisioning URI or user
// reference; a consumer's builder is given only the time, and whatever else it
// writes into the message is its own choice.
//
// The library still sets the recipient, from the contact resolver: a builder
// cannot address the message elsewhere. A nil builder is an ErrConfig,
// returned before anything is removed.
func WithResetMessage(build func(at time.Time) (subject, body string)) ResetOption {
	return func(c *resetConfig) {
		c.message, c.messageUnset = build, build == nil
	}
}

// WithResetSecurityEvents reports a reset outside a chain to sink: once every
// removal is done, as event.MFARemoved naming the user, whatever the later
// steps do, since the removals are never undone. A removal that fails reports
// nothing.
//
// Default: no sink, and nothing is reported outside a chain. On a request an
// httpsec chain reports events for (httpsec.EnableSecurityEvents), the chain's
// sink receives the outcome and this one is not called, so one outcome is
// reported once.
//
// The sink is called synchronously, before the sessions are ended, with a
// context from which the caller's cancellation has been removed. A panic in it
// is recovered and logged, without the event's contents, to the logger of the
// chain handling the request, else to slog.Default() when the record is
// written, since the reset has no logger of its own; the reset goes on. A sink
// that blocks holds the reset (see event.Sink). A nil sink, or the option given
// twice, is an ErrConfig, returned before anything is removed.
//
// The library gives the sink's context no deadline; bound your own work.
func WithResetSecurityEvents(sink event.Sink) ResetOption {
	return func(c *resetConfig) { c.events.Set(sink) }
}

// The notification a reset sends. It names when the reset happened and
// nothing else about the account: no code, secret, provisioning URI or user
// reference.
const (
	resetSubject  = "Your sign-in verification was reset"
	resetBodyText = "The second sign-in step on your account was reset at %s.\n\n" +
		"You will be asked to set it up again the next time you sign in.\n" +
		"If you did not ask for this, contact your administrator at once.\n"
)

// defaultResetMessage is the message a reset sends unless WithResetMessage
// replaces it.
func defaultResetMessage(at time.Time) (subject, body string) {
	return resetSubject, fmt.Sprintf(resetBodyText, at.UTC().Format(time.RFC1123))
}

// ResetEnrolment resets user's second factors: an operator's action for a user
// who lost their authenticator, or whose authenticator is suspected to be in
// someone else's hands.
//
// In order, it:
//
//  1. removes the user's enrolment on every method in ResetDeps.Enrolments,
//     in order, reading each method's Enrolled again after its removal;
//  2. deletes every session of the user, so a session that satisfied MFA with
//     the lost authenticator ends (default; WithoutResetSessionRevocation keeps
//     them);
//  3. revokes every application grant of the user, when ResetDeps.Grants is
//     given (default; WithoutResetGrantRevocation keeps them). With Grants nil
//     it revokes none, since this package cannot see a provider: a consumer
//     using the OpenID provider must set it;
//  4. notifies the user at the address the contact resolver gives, by default
//     the username (default; WithoutResetNotification turns it off).
//
// The removals come first and are never undone. A removal counts as failed
// when RemoveEnrolment returns an error, when the re-read of Enrolled after it
// fails, and when that re-read still reports the user enrolled; the last
// matches ErrEnrolmentNotRemoved. A removal that fails stops further removals,
// and the removals already done stay done. The steps that end the user's access
// still run, so a failed reset never leaves a session running: the user's
// sessions are deleted (unless WithoutResetSessionRevocation) and their grants
// revoked (when ResetDeps.Grants is given, unless WithoutResetGrantRevocation),
// each attempted whatever the other returns. No event.MFARemoved is reported
// and no notification is sent, because telling the user their second factors
// were reset would be false while one remains. The removal's failure is
// returned, joined (errors.Join) with the failure of either of those steps, so
// errors.Is and errors.As match each of them; with neither failing it is
// returned on its own.
//
// Ending the sessions and revoking the grants run, on the failure path and the
// success path alike, each on a context of its own that keeps the caller's
// values but not its cancellation, bounded by 10 seconds (the library's
// revocation limit, which this text follows when it changes): a caller that hangs
// up mid-reset still has the user's access ended, and a store or revoker that
// never answers ends with an error whose text says the time limit passed and
// that matches context.DeadlineExceeded. The removals, the event, the user
// load and the notification run on the caller's context.
//
// Once every removal is done, any failure after them — deleting sessions,
// revoking grants, loading the user, resolving the address or sending the
// message — is returned, never swallowed. A failure to end the sessions does
// not stop the grants being revoked, and the two failures are joined; either
// one means no notification is sent. A failure loading the user or resolving
// the address stops the steps after it. Either way the caller retries the
// reset, which removes an absent enrolment without error. The user's MFA
// requirement is untouched: with the enrolment path on, their next login enters the
// enrolment-only state, and with it off they are refused until enrolled out of
// band.
//
// A dependency's failure, the removal's included, comes back with fixed text
// of the package's own naming the step, never the dependency's text, which may
// quote the user's address. The dependency's error still matches through
// errors.Is and errors.As.
//
// Every dependency and option is checked before anything is written: an empty
// list of methods, an absent method, a missing dependency that a step needs,
// a nil WithResetMessage builder, or a WithResetSecurityEvents given nil or
// twice, is an ErrConfig and every enrolment stays in place.
//
// The sender is used as given: it need not be non-blocking. Unlike a sign-in
// flow, a reset is named by an operator, so its response time reveals nothing
// about which accounts exist; a sender that waits for delivery only makes the
// operator wait, and its failure is returned like any other.
//
// The library does not expose this over HTTP. A consumer puts it behind their
// own authorised administrative route.
func ResetEnrolment(ctx context.Context, user identity.UserID, deps ResetDeps, opts ...ResetOption) error {
	c := newResetConfig(opts)

	if err := deps.check(c); err != nil {
		return err
	}

	// A failed removal stops further removals, but not the steps that end the
	// user's access: a reset that failed must not leave a session running. No
	// event is reported and nothing is sent, since telling the user their second
	// factors were reset would be false while one remains. The removals already
	// done stay done.
	for _, e := range deps.Enrolments {
		if err := removeConfirmed(ctx, e, user); err != nil {
			return deps.lockDown(ctx, user, c, err)
		}
	}

	// Reported once every removal is done, on a request a security-event sink
	// watches: the removals are never undone, whatever follows.
	c.events.Report(ctx, event.Event{
		Name: event.MFARemoved, At: c.clock.Now(), Outcome: event.OutcomeSuccess, User: user,
	}, ctxlog.Routing())

	// Both steps are attempted; a failure of either means no notification.
	if errs := deps.endAccess(ctx, user, c, "mfa: reset removed the enrolment but"); len(errs) == 1 {
		return errs[0]
	} else if len(errs) > 1 {
		return errors.Join(errs...)
	}

	if !c.notify {
		return nil
	}

	return deps.notify(ctx, user, c.clock.Now(), c.message)
}

// lockDown ends user's sessions and revokes their grants, as configured, after
// removalErr stopped the reset. Each failure is joined to removalErr, so
// errors.Is matches every one of them. With nothing else failing, removalErr is
// returned as it is.
func (d ResetDeps) lockDown(ctx context.Context, user identity.UserID, c resetConfig, removalErr error) error {
	errs := d.endAccess(ctx, user, c, "mfa: reset failed at a removal and")
	if len(errs) == 0 {
		return removalErr
	}

	return errors.Join(append([]error{removalErr}, errs...)...)
}

// endAccess ends user's sessions (unless WithoutResetSessionRevocation) and
// revokes their grants (when Grants is given and not kept), and returns what
// failed, each behind fixed text that starts with prefix. Each step is
// attempted whatever the other returns.
//
// Each step runs on a context of its own, detached from the caller's
// cancellation and bounded by detach.RevocationTimeout: a caller that hangs up
// mid-reset must not leave a session running, a store that never answers must
// not hold the reset, and one step that uses up its bound must not leave the
// other none. The caller's values still flow. A step that fails because its
// bound passed says so in its text and still matches
// context.DeadlineExceeded. Errors are sanitised under the caller's ctx, which
// only tags the abort record.
func (d ResetDeps) endAccess(ctx context.Context, user identity.UserID, c resetConfig, prefix string) []error {
	var errs []error

	if c.revokeSessions {
		err := endStep(ctx, prefix+" could not end the sessions", func(bc context.Context) error {
			return d.Sessions.DeleteByUser(bc, user)
		})
		if err != nil {
			errs = append(errs, err)
		}
	}

	if d.Grants != nil && !c.keepGrants {
		err := endStep(ctx, prefix+" could not revoke the grants", func(bc context.Context) error {
			return d.Grants.RevokeUserGrants(bc, user, resetGrantCause)
		})
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errs
}

// endStep runs step on a context detached from ctx's cancellation and bounded
// by detach.RevocationTimeout, and returns its sanitised failure behind text,
// which gains a note when the bound is what ended it.
func endStep(ctx context.Context, text string, step func(context.Context) error) error {
	bc, cancel := detach.Bounded(ctx, detach.RevocationTimeout)
	defer cancel()

	err := porterr.SanitizeTo(ctx, nil, step(bc), porterr.ErrUnwalkable)
	if err == nil {
		return nil
	}

	if detach.BoundReached(bc) {
		text += " before its time limit passed"
	}

	return diag.Wrap(err, text)
}

// removeConfirmed removes user's enrolment through m, then reads m's Enrolled
// again: the removal is done only once the method no longer reports the user
// enrolled. A lookup that cannot confirm it is a failure too, never taken as
// the enrolment gone. Both calls go through the same sanitising, and each
// error carries fixed text naming the method, never the user or the
// dependency's text.
func removeConfirmed(ctx context.Context, m Method, user identity.UserID) error {
	err := porterr.SanitizeTo(ctx, nil, m.RemoveEnrolment(ctx, user), porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, "mfa: reset could not remove the enrolment")
	}

	enrolled, err := m.Enrolled(ctx, user)
	err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, fmt.Sprintf("mfa: reset could not confirm that method %q removed the enrolment", m.Name()))
	}

	if enrolled {
		return diag.Wrap(ErrEnrolmentNotRemoved,
			fmt.Sprintf("mfa: reset method %q reported the enrolment removed, but the user is still enrolled", m.Name()))
	}

	return nil
}

// check refuses a dependency a configured step needs and was not given.
func (d ResetDeps) check(c resetConfig) error {
	if len(d.Enrolments) == 0 {
		return fmt.Errorf("%w: reset requires at least one MFA method", ErrConfig)
	}

	for i, e := range d.Enrolments {
		if nilcheck.IsNil(e) {
			return fmt.Errorf("%w: reset MFA method %d is nil", ErrConfig, i)
		}
	}

	if c.revokeSessions && nilcheck.IsNil(d.Sessions) {
		return fmt.Errorf("%w: reset requires a session revoker, or WithoutResetSessionRevocation", ErrConfig)
	}

	if d.Grants != nil && nilcheck.IsNil(d.Grants) {
		return fmt.Errorf("%w: reset grant revoker is a typed nil; leave it out when no provider is in use", ErrConfig)
	}

	if c.messageUnset {
		return fmt.Errorf("%w: reset message builder must not be nil", ErrConfig)
	}

	if err := c.events.Err("WithResetSecurityEvents"); err != nil {
		return fmt.Errorf("%w: %w", ErrConfig, err)
	}

	if c.notify && (nilcheck.IsNil(d.Sender) || nilcheck.IsNil(d.Users)) {
		return fmt.Errorf("%w: reset notification requires a sender and a user loader, "+
			"or WithoutResetNotification", ErrConfig)
	}

	return nil
}

// notify sends the reset notification to the user's contact address.
func (d ResetDeps) notify(
	ctx context.Context, user identity.UserID, at time.Time,
	message func(at time.Time) (subject, body string),
) error {
	details, err := d.Users.LoadByUserID(ctx, user)
	err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, "mfa: reset could not load the user to notify")
	}

	contact := d.Contact
	if contact == nil {
		contact = UsernameAsAddress
	}

	to, err := contact(ctx, details)
	err = porterr.SanitizeTo(ctx, nil, err, porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, "mfa: reset could not resolve the address to notify")
	}

	subject, body := message(at)

	err = porterr.SanitizeTo(ctx, nil, d.Sender.Send(ctx, notify.Message{To: to, Subject: subject, TextBody: body}), porterr.ErrUnwalkable)
	if err != nil {
		return diag.Wrap(err, "mfa: reset could not queue the notification")
	}

	return nil
}
