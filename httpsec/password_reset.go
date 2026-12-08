package httpsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/ratelimit"
)

//go:generate mockgen -destination=passwordresetusers_mock_test.go -package=httpsec_test -typed -mock_names=Users=MockPasswordResetUsers,SessionEnder=MockSessionEnder github.com/kartaladev/scrty/authenticate/passwordreset Users,SessionEnder

// The paths the password-reset endpoints answer when the consumer names none.
const (
	// DefaultPasswordResetRequestPath is where a reset is asked for.
	DefaultPasswordResetRequestPath = "/password-reset"

	// DefaultPasswordResetRedeemPath is where a reset or invitation token is
	// redeemed.
	DefaultPasswordResetRedeemPath = "/password-reset/redeem"
)

// defaultPasswordResetBodyLimit bounds a body at either endpoint, which are
// unauthenticated.
const defaultPasswordResetBodyLimit int64 = 64 << 10

// The flows the password-reset source guards key their buckets under, and
// their default allowances.
const (
	passwordResetRequestFlow          = "password-reset-request"
	defaultPasswordResetRequestLimit  = 10
	defaultPasswordResetRequestWindow = time.Hour

	passwordResetRedeemFlow          = "password-reset-redeem"
	defaultPasswordResetRedeemLimit  = 10
	defaultPasswordResetRedeemWindow = 15 * time.Minute
)

// checkResetGrants refuses, on a chain with EnableOIDCProvider, a reset
// manager that has not decided what a completed reset does to the user's
// grants. The chain never decides for the manager, which may be shared by
// several chains: a manager that left grants undecided would keep a reset
// user's provider grants alive with nobody having chosen it. option names the
// feature in the error.
func checkResetGrants(c *config, resets *passwordreset.Resets, option string) error {
	if c.oidcProvider != nil && !resets.GrantsDecided() {
		return newConfigError("%s on a chain with EnableOIDCProvider needs a manager that says what a "+
			"completed reset does to the user's grants: build it with passwordreset.WithGrantRevoker(provider), "+
			"or with passwordreset.WithoutGrantRevocation() to keep them", option)
	}

	return nil
}

// passwordResetInterceptor answers both password-reset endpoints.
type passwordResetInterceptor struct {
	resets *passwordreset.Resets

	requestPath endpointPath
	redeemPath  endpointPath

	bodyLimit     int64
	countRefusals bool

	requestLimiter ratelimit.Limiter
	redeemLimiter  ratelimit.Limiter
	requestGuard   sourceGuard
	redeemGuard    sourceGuard

	// automation is the automation-challenge gate when it was selected for
	// the reset request, settled at assembly, and nil otherwise.
	automation *challengeGate

	// attempts are the attempt stores of the chain's password logins, handed
	// over at assembly, in which a completed reset clears the user's failures.
	attempts []passwordAttemptStore

	// slots are the verification slots of the chain's form login, handed over
	// at assembly, which a redemption holds while it derives password keys.
	// nil when the chain has no form login, or its authenticator offers none.
	slots authenticate.VerificationSlots

	log     *slog.Logger
	sampler *refusalSampler
	now     func() time.Time
}

// resolvePaths places the endpoints under base.
func (i *passwordResetInterceptor) resolvePaths(base string) {
	i.requestPath.resolve(base)
	i.redeemPath.resolve(base)
}

// declaredPaths reports the request and redeem paths the consumer set.
func (i *passwordResetInterceptor) declaredPaths() []declaredPath {
	return declarations(i.requestPath, i.redeemPath)
}

// check reports the wiring faults only the assembled configuration can see. It
// runs once every option has been applied, so an EnableOIDCProvider given after
// EnablePasswordReset is still seen. Two endpoints on one path are judged over
// the whole chain by the shared collision check.
func (i *passwordResetInterceptor) check(c *config, option string) error {
	enabled := 0
	_ = eachInterceptor(c, func(*passwordResetInterceptor) error {
		enabled++

		return nil
	})

	if enabled > 1 {
		return newConfigError("%s was given twice; one chain answers one password reset", option)
	}

	return checkResetGrants(c, i.resets, option)
}

// wire takes the settings the chain resolved once every option has been
// applied.
func (i *passwordResetInterceptor) wire(c *Chain) {
	i.log = c.logger
	i.sampler = c.sampler
}

// wirePasswordReset builds what the password-reset endpoints cannot build
// until every option has been applied: the two source guards, whose limiters
// and keyer are the chain's, and the attempt stores of the chain's password
// logins, which a completed reset clears.
func (c *config) wirePasswordReset() error {
	const option = "EnablePasswordReset"

	stores := c.passwordAttemptStores()

	var slots authenticate.VerificationSlots

	if login := c.formLogin(); login != nil {
		slots, _ = login.authn.(authenticate.VerificationSlots)
	}

	return eachInterceptor(c, func(i *passwordResetInterceptor) error {
		var err error

		i.requestGuard, err = c.resolveSourceGuard(option, passwordResetRequestFlow, i.requestLimiter,
			defaultPasswordResetRequestLimit, defaultPasswordResetRequestWindow, c.refusalInterval)
		if err != nil {
			return err
		}

		i.redeemGuard, err = c.resolveSourceGuard(option, passwordResetRedeemFlow, i.redeemLimiter,
			defaultPasswordResetRedeemLimit, defaultPasswordResetRedeemWindow, c.refusalInterval)
		if err != nil {
			return err
		}

		i.attempts = stores
		i.slots = slots

		return nil
	})
}

// flushRefusalLogs reports what the source guards are holding back.
func (i *passwordResetInterceptor) flushRefusalLogs() error {
	for _, g := range []sourceGuard{i.requestGuard, i.redeemGuard} {
		if g != nil {
			g.Flush()
		}
	}

	return nil
}

// Intercept answers the two endpoints and passes everything else through.
//
// Both are POST-only. A request sends mail and a redemption spends a token and
// changes a password, so neither is something a link, an image tag or a mail
// scanner's prefetch may trigger, and a token in a URL is one already written
// into every access log that saw it.
func (i *passwordResetInterceptor) Intercept(ex *Exchange, next Next) error {
	if ex.Request.Method() != http.MethodPost {
		return next(ex)
	}

	switch ex.Request.Path() {
	case i.requestPath.at():
		return i.request(ex)
	case i.redeemPath.at():
		return i.redeem(ex)
	default:
		return next(ex)
	}
}

// request answers a POST to the request path.
//
// It answers 202, empty, with Cache-Control: no-store, whatever happened, and
// never passes the request on: a later handler that could see the outcome
// would be a way to leak it. Every branch inside the manager produces this same
// answer, and so do a throttled or unattributable source and a body that could
// not be read, or not read as an address. Two answers differ, and neither depends on any
// account: a body above the bound is refused as too large, and an automation
// challenge (EnableAutomationChallenge) that refuses or fails is answered
// before the address is looked up.
//
// Every request a source makes that reaches the manager is counted against
// it, whatever it asked for: what the guard bounds is how often one source
// asks for mail to be sent.
func (i *passwordResetInterceptor) request(ex *Exchange) error {
	ex.Writer.SetHeader("Cache-Control", "no-store")

	// A throttled or unattributable source is answered as for any address,
	// and nothing is looked up.
	src, throttled := sourceThrottled(ex.Context(), i.requestGuard, ex.Request.ClientIP(),
		passwordResetRequestFlow, i.sampler, i.log, i.now())
	if throttled == nil {
		if err := i.requestFrom(ex, src); err != nil {
			return err
		}
	}

	ex.Writer.WriteHeader(http.StatusAccepted)

	return nil
}

// requestFrom handles a reset request from src, a source the guard let
// through. It returns an error only for the two answers that differ from 202.
func (i *passwordResetInterceptor) requestFrom(ex *Exchange, src ratelimit.Source) error {
	ctx := ex.Context()

	body, err := ex.Request.Body(i.bodyLimit)
	switch {
	case errors.Is(err, ErrRequestTooLarge):
		// Says nothing about an account, so it is not answered as one.
		return err
	case err != nil:
		// A body that could not be read is answered as a malformed one: it
		// names no address, and the answer stays the uniform 202.
		body = nil
	}

	// After the source limit and before the request is counted or the address
	// looked up. The verifier is told no identifier, so neither its refusal
	// nor its decision can say whether the address has an account. The source
	// signal reads the redemption guard, which counts refusals; the request
	// guard counts every request.
	if err := i.automation.ask(ctx, ex.Request, challengeQuery{
		flow:     ChallengeFlowPasswordResetRequest,
		source:   i.redeemGuard,
		clientIP: ex.Request.ClientIP(),
		charge:   func() { recordSourceFailure(ctx, i.requestGuard, src) },
	}); err != nil {
		return err
	}

	recordSourceFailure(ctx, i.requestGuard, src)

	// An empty address names no account, so there is nothing to ask for.
	if address := readPasswordResetField(ex.Request, body, passwordResetAddressParam); address != "" {
		// The manager runs the request detached from the client's
		// cancellation and bounded (passwordreset.WithRequestTimeout): a
		// client that hangs up must not turn a request for an account into a
		// cheaper one than a request for none.
		i.resets.Request(ctx, address)
	}

	return nil
}

// The causes a completed redemption's events carry, naming what was redeemed.
const (
	passwordResetCauseReset      = "password_reset"
	passwordResetCauseInvitation = "invitation"
)

// redeem answers a POST to the redeem path.
//
// Referrer-Policy: no-referrer and Cache-Control: no-store are set first, so
// every answer carries them: the page that posts here was opened from a link
// carrying the token.
//
// The source is checked before anything is read, so a throttled source costs
// one bucket read rather than a token check, and its refusal is the same
// ErrInvalidReset every other invalid token gets: a client must not be able to
// tell a throttled source from a wrong token.
//
// The token and the password are read from the body only, as the Content-Type
// says it is encoded. A token in the query string is not read: the redemption
// then fails as one carrying no token, and the token stays unspent.
func (i *passwordResetInterceptor) redeem(ex *Exchange) error {
	ctx := ex.Context()

	ex.Writer.SetHeader("Referrer-Policy", "no-referrer")
	ex.Writer.SetHeader("Cache-Control", "no-store")

	src, err := sourceThrottled(ctx, i.redeemGuard, ex.Request.ClientIP(), passwordResetRedeemFlow,
		i.sampler, i.log, i.now())
	if err != nil {
		return passwordreset.ErrInvalidReset
	}

	body, err := ex.Request.Body(i.bodyLimit)
	if err != nil {
		return passwordResetBodyError(err)
	}

	fields := readPasswordResetFields(ex.Request, body, passwordResetTokenParam, passwordResetPasswordParam)

	res, err := i.resets.Redeem(ctx, fields[0], fields[1], passwordreset.WithVerificationSlots(i.slots))
	// The manager returns its ports' errors unchanged; one whose chain cannot
	// be walked is answered as a plain outage, recorded once.
	err = porterr.SanitizeTo(ctx, i.log, err, porterr.ErrUnwalkable)
	if err != nil {
		// No slot freed in time: nothing was consumed, so the source is not
		// charged and nothing is reported. The token stays redeemable. The
		// refusal is logged as the login and recovery flows log theirs.
		if verificationBusy(err) {
			return answerBusy(ex, refuseBusy(ctx, i.busyDeps(), err))
		}

		if i.chargesSource(err) {
			recordSourceFailure(ctx, i.redeemGuard, src)
		}

		i.spentFailed(ctx, err)

		return err
	}

	i.completed(ex, res)

	ex.Writer.WriteHeader(http.StatusNoContent)

	return nil
}

// busyDeps is where the redemption records a busy refusal.
func (i *passwordResetInterceptor) busyDeps() busyDeps {
	return busyDeps{log: i.log, sampler: i.sampler, flow: passwordResetRedeemFlow, now: i.now()}
}

// spentFailed reports a redemption that failed after its token was consumed
// (passwordreset.SpentError) as a failed password change of the token's user.
// A refusal before the consume changed nothing and is not reported.
func (i *passwordResetInterceptor) spentFailed(ctx context.Context, err error) {
	var spent passwordreset.SpentError
	if !errors.As(err, &spent) {
		return
	}

	cause := passwordResetCauseReset
	if spent.Invitation {
		cause = passwordResetCauseInvitation
	}

	emitEvent(ctx, event.Event{
		Name: event.AuthnPasswordChangeFail, Outcome: event.OutcomeFailure, User: spent.User, Cause: cause,
	})
}

// chargesSource reports whether a refused redemption counts against its
// source: every ErrInvalidReset, and a password the policy refused unless the
// consumer opted out (WithPasswordResetCountRefusals). Anything else is a
// dependency failure or a failure after the token was spent, which says
// nothing about the source.
func (i *passwordResetInterceptor) chargesSource(err error) bool {
	switch {
	case errors.Is(err, passwordreset.ErrInvalidReset):
		return true
	case errors.Is(err, password.ErrPasswordRejected):
		return i.countRefusals
	default:
		return false
	}
}

// completed does what the chain owes a completed redemption: it clears the
// user's lockout failures, reports the change and what the manager could not
// end, and raises credential_changed. None of it can undo the password change,
// so none of it changes the answer.
func (i *passwordResetInterceptor) completed(ex *Exchange, res passwordreset.Result) {
	ctx := ex.Context()

	cause := passwordResetCauseReset
	if res.Invitation {
		cause = passwordResetCauseInvitation
	}

	emitEvent(ctx, event.Event{
		Name: event.AuthnPasswordChange, Outcome: event.OutcomeSuccess, User: res.User, Cause: cause,
	})

	if res.SessionsNotEnded {
		emitEvent(ctx, event.Event{
			Name: event.SignInEnded, Outcome: event.OutcomeFailure, User: res.User, Cause: cause,
		})
	}

	if res.GrantsNotRevoked {
		emitEvent(ctx, event.Event{Name: event.GrantRevokeFailed, Outcome: event.OutcomeFailure, User: res.User})
	}

	ex.credentialChanged(res.User, CredentialPassword)

	i.clearFailures(ctx, res.User, res.Username)
}

// clearFailures clears the user's lockout failures in the attempt stores of
// the chain's password logins, under the account and under the username, as a
// password change through the chain does (passwordAttemptStore.clear): guesses
// at a password that no longer exists protect nothing, and a hold the lockout
// set would otherwise outlive the reset that was meant to lift it. A store that
// cannot clear is logged by a fixed reason and its error's type, never its text
// and never the username.
func (i *passwordResetInterceptor) clearFailures(ctx context.Context, user identity.UserID, username string) {
	account := policy.AccountKey(user)

	var identifier policy.AttemptKey
	if username != "" {
		identifier = policy.IdentifierKey(username)
	}

	for _, target := range i.attempts {
		failed := target.clear(ctx, account, identifier)
		if len(failed) == 0 {
			continue
		}

		err := porterr.SanitizeTo(ctx, i.log, errors.Join(failed...), porterr.ErrUnwalkable)
		if err != nil {
			i.log.LogAttrs(ctx, slog.LevelError, msgFailuresNotCleared, diag.Failure("attempt-store", err)...)
		}
	}
}

// passwordResetBodyError is the refusal of a body that could not be read:
// ErrRequestTooLarge for one over the bound, unchanged, and ErrMalformedRequest
// for any other failure to read it.
func passwordResetBodyError(err error) error {
	if errors.Is(err, ErrRequestTooLarge) {
		return err
	}

	return fmt.Errorf("%w: the body could not be read", ErrMalformedRequest)
}

// The names the password-reset endpoints read their values under, as form
// fields and as JSON members.
const (
	passwordResetAddressParam  = "email"
	passwordResetTokenParam    = "token"
	passwordResetPasswordParam = "password"
)

// readPasswordResetField reads name out of body, as the Content-Type says the
// body is encoded: a URL-encoded form, or a JSON object. Anything else, and a
// body that does not parse as what it says it is, reads as empty. A member of
// the wrong type reads as absent.
func readPasswordResetField(r Request, body []byte, name string) string {
	return readPasswordResetFields(r, body, name)[0]
}

// readPasswordResetFields is readPasswordResetField for several names, read
// from one parse.
func readPasswordResetFields(r Request, body []byte, names ...string) []string {
	out := make([]string, len(names))
	declared := r.Header("Content-Type")

	switch {
	case len(body) == 0:
	case declaresForm(declared):
		values, err := url.ParseQuery(string(body))
		if err != nil {
			return out
		}

		for k, name := range names {
			out[k] = values.Get(name)
		}
	case declaresJSON(declared):
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			return out
		}

		for k, name := range names {
			// A member of the wrong type, or none, leaves its value empty.
			_ = json.Unmarshal(fields[name], &out[k])
		}
	}

	return out
}

// endpoints declares asking for a reset and redeeming one.
func (i *passwordResetInterceptor) endpoints() []Endpoint {
	const feature = "EnablePasswordReset"

	return []Endpoint{
		declare(feature, "WithPasswordResetRequestPath", OperationPasswordResetRequest, i.requestPath.at(),
			MatchExact, OtherMethodsPassThrough, RequiresNothing, http.MethodPost),
		declare(feature, "WithPasswordResetRedeemPath", OperationPasswordResetRedeem, i.redeemPath.at(),
			MatchExact, OtherMethodsPassThrough, RequiresNothing, http.MethodPost),
	}
}
