package httpsec

import (
	"log/slog"
	"net/http"
	"slices"

	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/internal/hangup"
	"github.com/kartaladev/scrty/session"
)

// The administration session view (WithAdminSessionView): a super
// administrator lists another user's sign-ins. It is opt-in, and what it
// shares with the other administration routes is in admin.go and
// admin_handlers.go; the sign-in document is the self-service view's
// (signInDocuments), less the current marker.

// AdminSessionListResponder writes the administration session view's answer:
// the sign-ins of user, as session.Sessions.ListSignIns returns them, in no
// particular order and none marked current. Cache-Control: no-store is
// already set when it runs. It is called instead of the default document; an
// error it returns is answered 500, whatever it wraps, and logged by its type
// only.
//
// A replacement owns what it writes: it must keep session identifiers out,
// as the default does, and should leave out what an administrator need not
// see. A sign-in's handle is its family identifier, never a credential.
type AdminSessionListResponder func(ex *Exchange, user identity.UserID, list []session.SignIn) error

// adminSessionsOperation is the session view's operation: served, declared
// and judged as the inventory's operations are, once WithAdminSessionView
// turns it on (adminFeature.operations). It reads; it is charged to the list
// budget.
var adminSessionsOperation = adminOperation{
	id:       OperationAdminSessionsList,
	method:   http.MethodGet,
	segments: []string{"users", "{id}", "sessions"},
	listing:  true,
}

// WithAdminSessionView serves the administration view of a user's sign-ins,
// listed from sessions:
//
//	GET /admin/users/{id}/sessions   list a user's sign-ins   (OperationAdminSessionsList)
//
// The view is served as every administration route is: to super
// administrators only, after the method, the caller, the super role and the
// consumer's added requirements (WithAdminOperation), and charged to the
// administrator's list budget (WithAdminListLimiter), a spent budget answering
// 429 with Retry-After and an undecidable one 503. It reads, so it needs no
// recent sign-in. Only then does the user service judge the target
// (admin.Users.CheckTarget): 404 for an unknown user, and 403, with an
// AdminAccessDenied naming its rule, for a caller demoted since the HTTP check
// (admin.RuleSuperActor) or for the administrator's own identifier
// (admin.RuleSelf), whose own sign-ins are listed by the self-service view
// (EnableSessionManagement). The check and the listing are not atomic: an
// administrator demoted in between lists once more.
//
// The default answer is 200 with
// {"sessions":[{"handle","created_at","last_used_at","first_factor","pending",
// "client_ip","user_agent"}]} as JSON, newest-used first: the self-service
// view's members less "current", which names the caller's own sign-in and
// has no meaning here. It never carries a session identifier. The client
// address and user agent are present and empty when the session manager does
// not collect them (session.WithSessionMetadata). A user with no sign-in is
// answered {"sessions":[]}. created_at and last_used_at are written in UTC,
// as every other administration route writes its times.
// WithAdminSessionListResponder replaces the answer.
//
// The user service's target check must resolve an identifier exactly as the
// session store stores it: the built-in stores accept only the canonical
// identifier. A checker that accepts a non-canonical spelling of an existing
// user's identifier passes the check, and the view then answers an empty list
// for that spelling, not the user's sign-ins.
//
// A session store that cannot list (session.ErrListUnavailable) answers 503
// whatever its error wraps, with no event, and is logged once per sampling
// window by its error type and the operation only; any other failure of the
// listing answers 500. Every answer, refusals included,
// carries Cache-Control: no-store.
//
// The view is read-only, and that is an accepted gap against ASVS 7.4.5: an
// administrator who sees one stolen sign-in cannot end just that one from here.
// Nothing on the administration endpoints ends a single sign-in of another
// user. To end the user's sign-ins now, deactivate the user, which ends them
// all, then reactivate.
//
// Pass the same *session.Sessions the chain and admin.Users use: a different
// manager lists from its own store, and its answer is not the one the user's
// sign-ins were kept in.
//
// Every listing the session store returns, one for a user with no sign-in
// included, is reported as event.SessionsListedByAdmin, naming the
// administrator as Actor and the listed user as Target and carrying nothing
// a listed sign-in holds (its User, ClientIP, Factor and Session describe the
// administrator's own request, as on event.AdminAccessDenied). It is
// reported before the answer is written, so a consumer's responder that fails
// (500) still leaves the one event. A refusal or a failed listing reports none.
//
// Default: off; the path is not an administration route and reaches the
// application. A nil sessions is refused with a configuration error. Given
// twice, the last one applies.
func WithAdminSessionView(sessions *session.Sessions) AdminOption {
	return func(c *adminConfig) error {
		if sessions == nil {
			return newConfigError("WithAdminSessionView was given a nil session manager; give the one the " +
				"chain's sign-ins are kept in, or omit the option to leave the view off")
		}

		c.sessions = sessions

		return nil
	}
}

// WithAdminSessionListResponder replaces how the administration session view
// (WithAdminSessionView) answers a listing. fn is handed the user the path
// names and their sign-ins; it owns keeping session identifiers out of what it
// writes (AdminSessionListResponder).
//
// Default: the JSON document WithAdminSessionView describes. A nil function
// is refused with a configuration error, and so is the option without
// WithAdminSessionView, since there would be nothing to answer. Given twice,
// the last one applies.
func WithAdminSessionListResponder(fn AdminSessionListResponder) AdminOption {
	return func(c *adminConfig) error {
		if fn == nil {
			return newConfigError("WithAdminSessionListResponder was given no function; omit the option " +
				"to keep the default document")
		}

		c.sessionList = fn

		return nil
	}
}

// checkOptIns refuses options that name an opt-in operation the endpoints do
// not serve: a responder for the session view without the view, and an added
// requirement (WithAdminOperation) on an operation not served. Either would
// be accepted and do nothing.
func (a *adminFeature) checkOptIns() error {
	if a.cfg.sessionList != nil && a.cfg.sessions == nil {
		return newConfigError("%s was given WithAdminSessionListResponder without WithAdminSessionView; "+
			"give the view, or omit the responder", optionAdmin)
	}

	served := a.operations()

	for id := range a.cfg.requirements {
		if !slices.ContainsFunc(served, func(op *adminOperation) bool { return op.id == id }) {
			return newConfigError("%s was given WithAdminOperation for %s, which is not served; "+
				"turn the operation on, or omit the requirement", optionAdmin, id)
		}
	}

	return nil
}

// sessionHandlers is the session view's handler, by operation identifier, or
// none when the view is off.
func (a *adminFeature) sessionHandlers() map[string]adminHandler {
	if a.cfg.sessions == nil {
		return nil
	}

	return map[string]adminHandler{OperationAdminSessionsList: a.listSessions}
}

// listSessions answers the sign-ins of the user the path names, in the check
// order: the list budget is charged first (a charge is never refunded), then
// the user service judges the target, and only then is anything listed.
func (a *adminFeature) listSessions(ex *Exchange, call adminCall) error {
	if err := a.chargeList(ex, callerID(ex)); err != nil {
		return answerAdminListThrottled(ex, err)
	}

	user := adminUserID(call)

	if err := a.deps.Users.CheckTarget(ex.Context(), user); err != nil {
		return a.storeRefusal(ex, call, err)
	}

	// No session is current: none of the listed sign-ins is the caller's.
	list, err := a.cfg.sessions.ListSignIns(ex.Context(), user, nil)
	if err != nil {
		return a.sessionsFailure(ex, err)
	}

	// The sign-ins were read, so the listing is reported before the answer is
	// written: an answer that then fails still leaves its record.
	a.emitListed(ex, user)

	if a.cfg.sessionList == nil {
		return answerAdmin(ex, http.StatusOK, nil, signInListDocument{Sessions: signInDocuments(list, false)})
	}

	if err := a.cfg.sessionList(ex, user, list); err != nil {
		return a.sessionResponderFailure(ex, err)
	}

	return nil
}

// emitListed reports a SessionsListedByAdmin for a listing that was read: the
// administrator as Actor and the listed user as Target (cleaned and bounded,
// eventTarget), and no listed sign-in's handle, address or user agent, nor a
// count; the event's User, ClientIP, Factor and Session are the
// administrator's own request's (callerEvent). It runs once
// ListSignIns has returned and before the answer is written, so a listing
// whose answer then fails, a consumer's responder's failure included, still
// reports one; and a sink that panics changes nothing the caller sees
// (emitEvent recovers it).
func (a *adminFeature) emitListed(ex *Exchange, user identity.UserID) {
	e := callerEvent(event.SessionsListedByAdmin, event.OutcomeSuccess, ex)
	e.Target = eventTarget(string(user))

	if p, ok := identity.PrincipalFromContext(ex.Context()); ok && p != nil {
		e.Actor = string(p.ID)
	}

	emitEvent(ex.Context(), e)
}

// forcedStatus is a forcedDependency that answers a status of its own where
// the others answer 500: StatusForError reads it before the status table and
// the dependency sentinels, so what the failure wraps never changes the
// status.
type forcedStatus interface {
	forcedDependency
	forcedStatus() int
}

// adminSessionsOutage marks the session view's listing outage. It is answered
// 503 whatever the session store's error wraps, where the self-service view
// answers the same session.ErrListUnavailable 500. It is unexported: a
// consumer's error handler recognises the outage by session.ErrListUnavailable,
// which stays reachable through Unwrap. Its text is fixed, so the store's
// error text is never carried in it.
type adminSessionsOutage struct{ err error }

// textAdminSessionsUnavailable is the fixed text of adminSessionsOutage.
const textAdminSessionsUnavailable = "httpsec: the user's sign-ins could not be listed"

// Error returns the fixed text, never the cause's.
func (*adminSessionsOutage) Error() string { return textAdminSessionsUnavailable }

// Unwrap returns the session manager's error, session.ErrListUnavailable
// among its chain.
func (o *adminSessionsOutage) Unwrap() error { return o.err }

var _ forcedStatus = (*adminSessionsOutage)(nil)

func (*adminSessionsOutage) forcedDependency() {}

func (*adminSessionsOutage) forcedStatus() int { return http.StatusServiceUnavailable }

// msgAdminSessionsUnavailable is the record a session store outage leaves,
// and adminSessionsUnavailableKey its sampling key: an outage fails every
// listing, and would otherwise write one record for each.
const (
	msgAdminSessionsUnavailable = "httpsec: the administration session view could not list the user's sign-ins"
	adminSessionsUnavailableKey = "admin-sessions-unavailable"
)

// sessionsFailure is the answer to a failed listing: an outage of the session
// store (session.ErrListUnavailable) is marked adminSessionsOutage, 503
// whatever the store's error wraps, and logged once per sampling window by its
// type and the operation only; anything else, the caller hanging up among
// them, is returned as it came. The listing's error is the session manager's,
// behind fixed text, and is read through one bounded walk. ListSignIns returns
// either the caller's context error or ErrListUnavailable, so an error the
// walk gives up on, a chain past its budget, is read from its root alone
// (outageOfRoot), never from the request's context: a store that cancels the
// request and then fails with an error of its own is an outage.
func (a *adminFeature) sessionsFailure(ex *Exchange, err error) error {
	var buf [walkBuffer]error

	unavailable := false

	chain, abort := errwalk.FlattenInto(buf[:], err)
	if abort == nil {
		var stop error

		unavailable, stop = errwalk.Is(chain, session.ErrListUnavailable)
		abort = stop
	}

	if abort != nil {
		unavailable = outageOfRoot(ex, err)
	}

	if !unavailable {
		return err
	}

	attrs := append(diag.Failure("session-store", err), slog.String("operation", OperationAdminSessionsList))
	a.gate.chain.logSampledError(ex.Context(), adminSessionsUnavailableKey, msgAdminSessionsUnavailable, attrs...)

	return &adminSessionsOutage{err: err}
}

// outageOfRoot reports whether err, an error ListSignIns returned that a
// bounded walk gave up on, is the session store's outage. It reads the root
// only, with no walk: ListSignIns returns session.ErrListUnavailable bare, or a
// *diag.Fault whose kinds, ahead of the store's error in its Unwrap, are the
// sentinel the failure stands for, either session.ErrListUnavailable (an
// outage) or the caller's context error (a hang-up). A root of any other shape
// is none the session manager returns, so the request's context decides it: an
// outage unless the caller hung up.
func outageOfRoot(ex *Exchange, err error) bool {
	if err == session.ErrListUnavailable { //nolint:errorlint // identity: the manager's own sentinel, returned bare
		return true
	}

	// A typed-nil fault is no fault: Unwrap would dereference it, so it falls to the context's rule.
	if fault, ok := err.(*diag.Fault); ok && fault != nil { //nolint:errorlint // the root only: the manager's own fault, never a wrapped one
		parts := fault.Unwrap()

		// The last part is the store's error; the ones ahead are the kinds.
		for _, kind := range parts[:len(parts)-1] {
			if kind == session.ErrListUnavailable { //nolint:errorlint // identity: the manager's own sentinel
				return true
			}
		}

		return false
	}

	return ex.Context().Err() == nil
}

// msgAdminSessionResponderFailed is the record a failed session view
// responder leaves, and textAdminSessionResponderFailed the fixed text of the
// error answered 500. The record names the failure's type only: the
// responder's error may carry what it was writing.
const (
	msgAdminSessionResponderFailed  = "httpsec: the administration session view's responder failed"
	textAdminSessionResponderFailed = "httpsec: the administration session view could not be answered"
	adminSessionResponderKey        = "admin-session-responder"
)

// sessionResponderFailure answers the consumer's responder's error 500,
// whatever it wraps, with the error reachable behind fixed text, and writes
// one sampled record of it unless the caller hung up.
func (a *adminFeature) sessionResponderFailure(ex *Exchange, err error) error {
	ctx := ex.Context()

	if hungUp, abort := hangup.ByCallerWalk(ctx, err); abort != nil || !hungUp {
		a.gate.chain.logSampledError(ctx, adminSessionResponderKey, msgAdminSessionResponderFailed,
			diag.Failure("responder", err)...)
	}

	return dependencyOf(err, textAdminSessionResponderFailed)
}
