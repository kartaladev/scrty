package httpsec

import (
	"slices"
	"strings"
	"unicode"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/guardauth"
	"github.com/kartaladev/scrty/internal/hangup"
)

// The causes an AdminAccessDenied names besides the store's escalation rules
// (admin.RuleSuperActor, admin.RuleSelf): a consumer requirement's denial.
const adminCauseRequirement = "requirement"

// msgAdminRequirementOutage is the message of the log record an added
// requirement that could not judge leaves. It names no caller and repeats
// nothing of the requirement's error text. It is the operator's text, grouped
// by log tooling, and is kept apart from textAdminRequirementOutage, the
// returned error's text, so either may change without the other; they read
// the same today.
const msgAdminRequirementOutage = "httpsec: an administration requirement could not be judged"

// adminRequirementOutageKey is that record's sampling key.
const adminRequirementOutageKey = "admin-requirement-outage"

// textAdminRequirementOutage is the fixed text of the error an added
// requirement's outage returns, answered 500 (dependencyOf). It is the
// caller-facing text, kept apart from the log record's message.
const textAdminRequirementOutage = "httpsec: an administration requirement could not be judged"

// adminGate is what the administration endpoints settle from the assembled
// chain to judge a request before its handler: who may call, recency, and the
// authorizer an added requirement sees.
type adminGate struct {
	// cookieChain says the chain authenticates by a cookie, so a session its
	// cookie authentication handed on (Exchange.cookieSession,
	// Exchange.csrfChecked) may be admitted as the cookie caller.
	cookieChain bool

	// confining says the chain confines session references
	// (WithSessionBearerRequests): every session bearer is then refused on
	// the endpoints, whatever the options say: a chain that confines
	// references keeps them off the administration endpoints too.
	confining bool

	// recency judges a write's caller against the window
	// (WithAdminRecency), on the chain's clock, with the recency guards' own
	// time sources and refusals.
	recency *guardauth.Recency

	// authorizer is the chain's (EnableAuthorization), published before an
	// added requirement is judged; nil when the chain has none.
	authorizer authorize.Authorizer

	// chain is the chain the endpoints belong to, for the logger and the
	// sampler of the outage record. Nil before wiring.
	chain *Chain
}

// settleGate builds the gate from c once every option has been applied.
func (a *adminFeature) settleGate(c *config) error {
	recency, reason := guardauth.NewRecency(a.cfg.recency, c.clock,
		guardauth.CallerAuthenticationTime(SessionFromContext, accessTokenAuthTime), recencyRefusals)
	if reason != "" {
		return newConfigError("%s could not build its recency check: %s", optionAdmin, reason)
	}

	reference, hasReference := findInterceptor[*sessionBearer](c)

	a.gate = adminGate{
		cookieChain: hasCookieAuthenticator(c),
		confining:   hasReference && reference.admitted != nil,
		recency:     recency,
		authorizer:  c.authorizer,
	}

	return nil
}

// judge runs the checks of the check order that are the endpoints' own and
// come before the handler, in order: the caller and the token's scope, the
// super role, the consumer's added requirements, and recency on writes. The
// chain's own steps (canonicalisation, authentication, the gates, CSRF) have
// already run. The list budget and the body follow, in the handler's helpers.
func (a *adminFeature) judge(ex *Exchange, call adminCall) error {
	principal, err := a.admitCaller(ex)
	if err != nil {
		return err
	}

	if !isSuperActor(principal) {
		a.emitDenied(ex, call, string(admin.RuleSuperActor))

		return admin.EscalationError{Rule: admin.RuleSuperActor}
	}

	if err = a.judgeRequirements(ex, call); err != nil {
		return err
	}

	if !call.op.write {
		return nil
	}

	// The window is the gate's own (WithAdminRecency), never the guards'.
	return a.gate.recency.Refuse(ex.Context(), 0)
}

// admitCaller returns the request's caller when it is one the endpoints admit,
// and the refusal otherwise:
//
//   - an access token a resource server accepted from a FromProvider source
//     (factor.AccessToken), carrying the administration scope; one without it
//     is refused with 403 and an insufficient_scope challenge. A token of any
//     other source (factor.ExternalAccessToken) is refused with 401, whatever
//     principal its claims map to;
//   - a session a built-in bearer authenticated (a session reference or a
//     signed session bearer), only with WithAdminSessionBearer and never on a
//     chain that confines session references; else 401. It is identified by
//     the mark the built-in bearer left (Exchange.bearerSession), by pointer,
//     never by a recorded credential: a session a consumer's own bearer
//     published is refused with 401, with or without the opt-in, though it
//     recorded its credential with RecordPresentedToken. A request that
//     presented a bearer credential is never judged as a cookie caller, so
//     an unidentified credential is refused even beside a checked cookie
//     session;
//   - on a chain that authenticates by a cookie, the cookie session: a
//     session no bearer authenticated that is still, by identity, the
//     session the chain's cookie authentication handed on. That is the
//     session the built-in cookie session (EnableSessionCookie) published, or
//     the one a consumer's CookieAuthenticator passed to CheckCSRFToken and
//     that call accepted. A cookie caller is identified, never inferred from
//     the absence of a bearer credential: a session a consumer's header
//     authenticator published, one a CookieAuthenticator handed on without
//     CheckCSRFToken, and one that replaced the checked session later in the
//     request (a copy or a successor alike) are refused with 401;
//   - anything else, an API key, HTTP Basic or nothing, 401.
//
// The caller served is the credential identified, not whoever the context
// names last: an interceptor running after authentication may publish
// another principal or another session to the context. On the token path the
// context's principal must be the very one the resource server published
// with the token (ex.Authentication.Principal); on the session paths the
// context's session must be ex.Session itself and the principal must be that
// session's user, whatever role it has switched to. Anything else is refused
// with 401. Recency then reads the context's session, which is by then the
// identified one.
func (a *adminFeature) admitCaller(ex *Exchange) (*identity.Principal, error) {
	ctx := ex.Context()

	principal, ok := identity.PrincipalFromContext(ctx)
	if !ok || principal == nil {
		return nil, authenticationRequired(nil)
	}

	if ex.Authentication != nil {
		if tok, isToken := ex.Authentication.Credentials.(accessTokenCredentials); isToken {
			// Pointer identity: the resource server publishes the principal
			// it built for the token both on the context and on
			// ex.Authentication, and nothing after it may stand in for it.
			if principal != ex.Authentication.Principal {
				return nil, authenticationRequired(nil)
			}

			if err := a.admitToken(ex, tok); err != nil {
				return nil, err
			}

			return principal, nil
		}
	}

	// A credential a resource server claimed as an access token, yet the
	// caller is not published as one, is never taken for one; and a session
	// caller must be the identified session of the request's context.
	// The session check is last: it reads the context, and only when the
	// cheaper checks have passed.
	claimedToken := ex.accessTokenClaimed
	hasSession := ex.Session != nil
	if claimedToken || !hasSession || !identifiedSessionCaller(ex, principal) {
		return nil, authenticationRequired(nil)
	}

	switch {
	case ex.bearerCredential != "":
		// A request that presented a bearer credential is a session-bearer
		// caller or nothing, never a cookie caller, whatever cookie session
		// stands beside it. Pointer identity: only the very session a
		// built-in bearer published for its credential is one. A session a
		// consumer's own bearer published, though it recorded its credential
		// (RecordPresentedToken), is not, nor one that replaced the bearer's.
		bearerAdmitted := a.cfg.sessionBearer && !a.gate.confining
		isBearerSession := ex.bearerSession != nil && ex.Session == ex.bearerSession
		if !bearerAdmitted || !isBearerSession {
			return nil, authenticationRequired(nil)
		}

		return principal, nil
	case a.gate.cookieChain && isCookieSession(ex):
		// Pointer identity: only the very session the cookie authentication
		// handed on is the cookie caller. A copy, a successor or a session
		// another interceptor published is not, whatever it holds.
		return principal, nil
	default:
		return nil, authenticationRequired(nil)
	}
}

// isCookieSession reports whether ex.Session is, by pointer, the session the
// chain's cookie authentication handed on: the one the built-in cookie
// session published, or the one CheckCSRFToken accepted.
func isCookieSession(ex *Exchange) bool {
	return ex.Session == ex.cookieSession || ex.Session == ex.csrfChecked
}

// identifiedSessionCaller reports whether the context of ex names the
// identified session ex.Session, by pointer, and principal is that session's
// user. A user identifier that is blank identifies no one, so it never
// matches. A role switch keeps the user's identifier, so a switched principal
// still matches.
func identifiedSessionCaller(ex *Exchange, principal *identity.Principal) bool {
	s, ok := SessionFromContext(ex.Context())
	if !ok || s != ex.Session {
		return false
	}

	return strings.TrimSpace(string(s.UserID)) != "" && principal.ID == s.UserID
}

// admitToken admits an access-token caller whose token the chain's own
// provider issued and that carries the administration scope.
func (a *adminFeature) admitToken(ex *Exchange, cred accessTokenCredentials) error {
	if cred.kind != factor.AccessToken || cred.external {
		return authenticationRequired(nil)
	}

	tok, ok := AccessTokenFromContext(ex.Context())
	if !ok {
		return authenticationRequired(nil)
	}

	if !slices.Contains(tok.Scopes, a.cfg.scope) {
		// The bearer challenge answers it with error="insufficient_scope" and
		// the scope, and marks it ErrInsufficientScope.
		return &authorize.MissingScopesError{Scopes: []string{a.cfg.scope}, All: true}
	}

	return nil
}

// isSuperActor reports whether p's active role is a super role with a name
// that is not blank, read as the default authorizer reads it.
func isSuperActor(p *identity.Principal) bool {
	role := p.ActiveRole

	return role != nil && strings.TrimSpace(role.Name) != "" && role.SuperRole
}

// judgeRequirements judges the consumer's added requirements on the operation
// (WithAdminOperation), every one of them, in the order given, with the
// chain's authorizer published to the request first.
func (a *adminFeature) judgeRequirements(ex *Exchange, call adminCall) error {
	requirements := a.cfg.requirements[call.op.id]
	if len(requirements) == 0 {
		return nil
	}

	if a.gate.authorizer != nil {
		ex.SetContext(authorize.WithAuthorizer(ex.Context(), a.gate.authorizer))
	}

	for _, requirement := range requirements {
		if err := requirement(ex.Context()); err != nil {
			return a.requirementRefusal(ex, call, err)
		}
	}

	return nil
}

// requirementRefusal answers an added requirement's error: a demand to
// authenticate is 401; a denial is 403, reported as an AdminAccessDenied with
// cause "requirement"; anything else is an outage, answered 500 and logged,
// with no event. The requirement's error is the consumer's, so it is read
// through one bounded walk; one the walk gives up on is returned as it came,
// which the dispatch answers 500.
func (a *adminFeature) requirementRefusal(ex *Exchange, call adminCall, err error) error {
	ctx := ex.Context()

	walk := walkRefusal(err)
	mustAuthenticate := walk.is(authorize.ErrAuthenticationRequired, ErrAuthenticationRequired)
	denied := !mustAuthenticate && walk.is(authorize.ErrAccessDenied)

	switch {
	case walk.abort != nil:
		// Intended: the walk's abort is recorded, and the requirement's own
		// error is returned as it came, unclassified, so the dispatch answers
		// it 500 and no refusal is read from a chain that could not be walked.
		ex.answeringChain().reportQuietly(ctx, err, walk.abort)

		return err
	case mustAuthenticate:
		return authenticationRequired(err)
	case denied:
		a.emitDenied(ex, call, adminCauseRequirement)

		return err
	}

	// A caller who left is not an outage worth a record; the answer is the
	// same either way.
	if hungUp, abort := hangup.ByCallerWalk(ctx, err); abort == nil && !hungUp {
		a.logRequirementOutage(ex, err)
	}

	return dependencyOf(err, textAdminRequirementOutage)
}

// logRequirementOutage writes one sampled record of an added requirement's
// outage, or nothing before the chain is wired.
func (a *adminFeature) logRequirementOutage(ex *Exchange, err error) {
	a.gate.chain.logSampledError(ex.Context(), adminRequirementOutageKey, msgAdminRequirementOutage,
		diag.Failure("requirement", err)...)
}

// adminEventTargetMax is how many bytes of a path value an AdminAccessDenied
// carries as its Target.
const adminEventTargetMax = 256

// emitDenied reports an AdminAccessDenied for call refused by rule cause: the
// caller as Actor, the user's identifier or the role's name the route names as
// Target, the operation's identifier, and nothing a request body carried. The
// target is the refused caller's own text, so it is cleaned and bounded first
// (eventTarget). Handlers report the store's own refusals
// (admin.EscalationError) through it too.
func (a *adminFeature) emitDenied(ex *Exchange, call adminCall, cause string) {
	e := callerEvent(event.AdminAccessDenied, event.OutcomeFailure, ex)
	e.Cause = cause
	e.Operation = call.op.id
	e.Target = eventTarget(call.target())

	if p, ok := identity.PrincipalFromContext(ex.Context()); ok && p != nil {
		e.Actor = string(p.ID)
	}

	emitEvent(ex.Context(), e)
}

// target is the path value naming the record the call concerns: the user's
// identifier or the role's name, the route's first parameter, and "" for a
// route that names none.
func (c adminCall) target() string {
	if len(c.params) == 0 {
		return ""
	}

	return c.params[0]
}

// eventTarget is the path value v as an event may carry it: invalid UTF-8,
// control characters (unicode.IsControl), format characters (Cf, such as
// bidirectional overrides and zero-width characters) and line and paragraph
// separators (Zl, Zp) removed, then cut to at most adminEventTargetMax bytes
// without splitting a character. Removing rather than replacing keeps the
// bound honest: nothing is added to what was sent.
func eventTarget(v string) string {
	v = strings.ToValidUTF8(v, "")

	v = strings.Map(func(r rune) rune {
		if unsafeInTarget(r) {
			return -1
		}

		return r
	}, v)

	return truncateUTF8(v, adminEventTargetMax)
}

// unsafeInTarget reports whether r is removed from an event's target: a
// control or format character, or a line or paragraph separator, any of which
// could change how a log or a console renders the text around it.
func unsafeInTarget(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}
