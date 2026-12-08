package httpsec

import (
	"errors"
	"net/http"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/depfault"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/internal/hangup"
)

// The reset trigger route (WithAdminPasswordReset): POST users/{id}/password-reset
// queues the user's password reset, or an invitation for a user with no
// password, through the consumer's reset manager. It writes no versioned
// record, so it takes no If-Match and answers no ETag.

// errAdminBodyNotTaken refuses a body sent to the reset trigger, which takes
// none. It matches ErrAdminFieldRefused, so it answers 422.
var errAdminBodyNotTaken = errors.New("httpsec: the administration operation takes no body")

// adminBodyNotTaken is errAdminBodyNotTaken as the route returns it: matching
// both it and ErrAdminFieldRefused.
var adminBodyNotTaken = errors.Join(errAdminBodyNotTaken, ErrAdminFieldRefused)

// The causes an AdminPasswordResetTriggered names for a refusal that is not one
// of the user's reasons (passwordreset.Reason*): a spent budget, and a message
// that could not be queued or a budget that could not decide.
const (
	adminResetCauseLimited     = "limited"
	adminResetCauseUnavailable = "unavailable"

	// adminResetCauseRefused stands for a refusal reason outside the
	// library's own words, which an event never carries as given.
	adminResetCauseRefused = "refused"
)

// msgAdminResetUnavailable is the record of a trigger that could not queue its
// message or decide a budget. It names the failure's type, never its text,
// which may carry the address.
const msgAdminResetUnavailable = "httpsec: the administrator's password reset could not be queued"

// adminResetUnavailableKey is the sampling key of that record: one outage is
// one key, whatever user or administrator it hit.
const adminResetUnavailableKey = "admin-reset-unavailable"

// textAdminResetFailed is the fixed text of a trigger failure that is none of
// its refusals: an outage of the loader or the token store, answered 500.
const textAdminResetFailed = "httpsec: the administrator's password reset failed"

// adminResetDocument is the 202 answer: what was queued, "reset" or
// "invitation", and when its link stops being redeemable, in UTC. The link
// itself never leaves the message.
type adminResetDocument struct {
	Queued    string    `json:"queued"`
	ExpiresAt time.Time `json:"expires_at"`
}

// passwordResetHandlers is the reset trigger's handler, when the route is
// served.
func (a *adminFeature) passwordResetHandlers() map[string]adminHandler {
	if a.cfg.resets == nil {
		return nil
	}

	return map[string]adminHandler{OperationAdminUsersPasswordReset: a.triggerPasswordReset}
}

// triggerPasswordReset refuses a body, asks the store's rules whether the
// caller may act on the user (Users.CheckTarget: 403 for a super actor or the
// caller's own account, 404 for an unknown user), then triggers the reset
// (passwordreset.Resets.Trigger) and answers 202. A queued, refused (409),
// limited (429) or unavailable (503) answer reports an
// AdminPasswordResetTriggered. A loader or token-store failure (500), a user
// deleted since the check (404) and a missing actor (401) report none, and
// the target check's refusals report an AdminAccessDenied, as on every route.
func (a *adminFeature) triggerPasswordReset(ex *Exchange, call adminCall) error {
	if err := refuseAdminBody(ex); err != nil {
		return err
	}

	userID := adminUserID(call)

	if err := a.deps.Users.CheckTarget(ex.Context(), userID); err != nil {
		return a.storeRefusal(ex, call, err)
	}

	outcome, err := a.cfg.resets.Trigger(ex.Context(), userID)
	if err != nil {
		return a.triggerRefusal(ex, call, err)
	}

	a.emitTriggered(ex, call, event.OutcomeSuccess, factor.Kind(outcome.Kind.String()), "")

	return answerAdmin(ex, http.StatusAccepted, nil, adminResetDocument{
		Queued:    outcome.Kind.String(),
		ExpiresAt: outcome.ExpiresAt.UTC(),
	})
}

// refuseAdminBody refuses any request body, before anything else is read:
// even an empty JSON object is a body the route does not take. Nothing beyond
// the first byte is read. A body that cannot be read is ErrAdminMalformed, as
// on every administration route.
func refuseAdminBody(ex *Exchange) error {
	body, err := readBody(ex.Context(), ex.Request, 0)

	switch {
	case errors.Is(err, ErrRequestTooLarge):
		return adminBodyNotTaken
	case err != nil:
		return refusedAs(ErrAdminMalformed, msgAdminBodyUnread, err)
	case len(body) > 0:
		// A Request that ignores its limit still sent a body.
		return adminBodyNotTaken
	}

	return nil
}

// triggerRefusal is the answer to Trigger's error, read through one bounded
// walk. Only Trigger's own outcomes choose the status, so the failures whose
// cause is the consumer's are read first, and nothing inside such a cause can
// pick the answer:
//
//   - a failure Trigger marks as its user loader's or token store's
//     (depfault.ErrFailed, which no consumer can build) is an outage, answered
//     500 behind fixed text with no event, whatever the consumer's error
//     wraps: a refusal, a spent budget, ErrTriggerUnavailable, admin.ErrNoActor
//     or identity.ErrUserNotFound;
//   - passwordreset.ErrTriggerUnavailable (503) is returned bare and its cause
//     logged: the cause, a sender's or a budget's error, is the consumer's, and
//     one that wrapped a refusal, a spent budget or a 401 would otherwise
//     change the status;
//   - a *passwordreset.TriggerRefusal (409) is returned as that value alone,
//     its reason reported as the event's cause;
//   - a *passwordreset.TriggerLimited (429) sets Retry-After to its wait, in
//     whole seconds rounded up (at most a day), and is returned as that value
//     alone;
//   - identity.ErrUserNotFound, a user deleted since the target check (the
//     loader's own answer, which Trigger returns bare), is admin.ErrNotFound
//     (404), and admin.ErrNoActor stays itself (401); neither reports an
//     event;
//   - anything else, and a chain the walk gives up on, is an outage, answered
//     500 behind fixed text whatever it wraps.
func (a *adminFeature) triggerRefusal(ex *Exchange, call adminCall, err error) error {
	var buf [walkBuffer]error

	chain, abort := errwalk.FlattenInto(buf[:], err)
	if abort != nil {
		return dependencyOf(err, textAdminResetFailed)
	}

	if failed, abort := errwalk.Is(chain, depfault.ErrFailed); abort != nil || failed {
		return dependencyOf(err, textAdminResetFailed)
	}

	if unavailable, abort := errwalk.Is(chain, passwordreset.ErrTriggerUnavailable); abort == nil && unavailable {
		a.logTriggerUnavailable(ex, err)
		a.emitTriggered(ex, call, event.OutcomeFailure, "", adminResetCauseUnavailable)

		return passwordreset.ErrTriggerUnavailable
	}

	refusal, refused, abort := errwalk.As[*passwordreset.TriggerRefusal](chain)
	if abort == nil && refused && refusal != nil {
		a.emitTriggered(ex, call, event.OutcomeFailure, "", adminResetReason(refusal.Reason))

		return refusal
	}

	limited, wasLimited, abort := errwalk.As[*passwordreset.TriggerLimited](chain)
	if abort == nil && wasLimited && limited != nil {
		ex.Writer.SetHeader("Retry-After", retryAfterSeconds(limited.RetryAfter))
		a.emitTriggered(ex, call, event.OutcomeFailure, "", adminResetCauseLimited)

		return limited
	}

	if gone, abort := errwalk.Is(chain, identity.ErrUserNotFound); abort == nil && gone {
		return admin.ErrNotFound
	}

	if noActor, abort := errwalk.Is(chain, admin.ErrNoActor); abort == nil && noActor {
		return admin.ErrNoActor
	}

	return dependencyOf(err, textAdminResetFailed)
}

// adminResetReason is reason when it is one of the library's own refusal
// reasons, and adminResetCauseRefused otherwise, so an event's cause is one of
// a fixed set of words.
func adminResetReason(reason string) string {
	switch reason {
	case passwordreset.ReasonInactive, passwordreset.ReasonEmailRecentlyChanged,
		passwordreset.ReasonNoVerifiedEmail, passwordreset.ReasonRefusedByCheck:
		return reason
	}

	return adminResetCauseRefused
}

// logTriggerUnavailable writes one sampled record that the trigger could not
// queue its message or decide a budget, naming the failure's type and no user,
// administrator or address. It writes nothing for a caller who hung up, or
// for an exchange no chain is running.
func (a *adminFeature) logTriggerUnavailable(ex *Exchange, err error) {
	// A caller who left is not an outage worth a record; the reset manager
	// has already logged it at Debug.
	if hungUp, abort := hangup.ByCallerWalk(ex.Context(), err); abort == nil && hungUp {
		return
	}

	a.gate.chain.logSampledError(ex.Context(), adminResetUnavailableKey, msgAdminResetUnavailable,
		diag.Failure("trigger", err)...)
}

// emitTriggered reports an AdminPasswordResetTriggered for call: the caller as
// Actor, the user's identifier the route names as Target (cleaned and bounded,
// eventTarget), what was queued as Factor on a success, and the cause of a
// refusal. It carries no address and nothing a body could carry.
func (a *adminFeature) emitTriggered(ex *Exchange, call adminCall, outcome string, queued factor.Kind, cause string) {
	e := callerEvent(event.AdminPasswordResetTriggered, outcome, ex)
	e.Factor = queued
	e.Cause = cause
	e.Target = eventTarget(call.target())

	if p, ok := identity.PrincipalFromContext(ex.Context()); ok && p != nil {
		e.Actor = string(p.ID)
	}

	emitEvent(ex.Context(), e)
}
