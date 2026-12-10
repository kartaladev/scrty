package recovery

//go:generate mockgen -destination=tokenstore_mock_test.go -package=recovery_test -typed -mock_names=Store=MockTokenStore github.com/kartaladev/scrty/token/onetime Store
//go:generate mockgen -destination=challenge_mock_test.go -package=recovery_test -typed github.com/kartaladev/scrty/authenticate/mfa ChallengeMethod

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/depfault"
	"github.com/kartaladev/scrty/internal/detach"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/hangup"
	"github.com/kartaladev/scrty/internal/porterr"
	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
)

// userThrottleFlow prefixes every per-user recovery bucket key.
const userThrottleFlow = "recovery"

// The messages the check and spend phases write. None carries the username, a
// code, a password or a token.
const (
	msgIssuedOtherUser     = "recovery: an issued code minted for another user was presented"
	msgRecoverUnknown      = "recovery: refused: no active account for the submitted username"
	msgRecoverLookupFailed = "recovery: the username could not be resolved"
	msgRecoverNoReference  = "recovery: the resolved account carries no user reference"
	msgUserThrottled       = "recovery: refused: the user is at the recovery limit"
	msgUserLimiterError    = "recovery: user limiter could not be consulted"
	msgUserRefundError     = "recovery: the user's recovery charge could not be refunded"
	msgCodeThrottled       = "recovery: refused: saved-code presentations throttled"
	msgMFALookupFailed     = "recovery: mfa enrolment lookup failed"
	msgListingFailed       = "recovery: authenticator listing failed"
	msgRiskFailed          = "recovery: risk hook failed"
	msgSpendFailed         = "recovery: a proof could not be spent"
	msgPasswordCheckBusy   = "recovery: the password check reported busy after the codes were checked; answered as an outage"
)

// The fixed texts of errors returned for a failed dependency.
const (
	errTextUserLookup = "recovery: user lookup failed"
	errTextRisk       = "recovery: risk assessment failed"
)

// errHoldOutOfRange is the risk hook's failure when the hold it returned,
// added to the completion window, cannot be represented as a duration: the
// hold tokens' lifetime would overflow.
var errHoldOutOfRange = errors.New("recovery: the risk hook's hold plus the completion window cannot be represented")

// Request is one recovery attempt, as the HTTP layer parsed it. A proof is
// present when its field is not empty; exactly two must be.
//
// No expensive work runs before the recovery codes pass, for any user. An
// unknown or disabled username is refused as soon as the lookup finds no
// active account, and a known user with a wrong recovery code is refused by
// the code check, before any password is verified; neither pays for a
// password hash. A small timing difference remains, as it does for Start: a
// known username goes through the per-user limiter and the saved-code and
// issued-code lookups, which an unknown one skips. The difference is stated
// rather than closed.
type Request struct {
	// Username names the account. Required.
	Username string
	// Saved is a saved recovery code.
	Saved string
	// Issued is an issued recovery code.
	Issued string
	// MFAMethod names the MFA method whose code MFACode is. Both or neither.
	MFAMethod string
	MFACode   string
	// Password is the user's password.
	Password []byte
	// Lost names the authenticators the user reports lost, each "kind:id".
	Lost []string
	// Source is the request's canonical client source, for the risk hook.
	Source string
	// KeyBinding binds the recovery-pending session a recovery completing at
	// once creates, and the credential issued for it, to a key the client
	// proved it holds (session.WithKeyBinding). The zero value, the default,
	// creates an unbound session. A held recovery creates its session at its
	// finish, which takes its own binding (WithFinishKeyBinding).
	KeyBinding session.KeyBinding
	// SessionOptions are the caller's own attributes for the
	// recovery-pending session a recovery completing at once creates, such
	// as the sign-in's CSRF token (session.WithCSRFToken) and its client
	// address and user agent (session.WithClientMetadata), applied in the one
	// write that creates it. The default, none, creates the session with
	// neither. A held recovery creates its session at its finish, which takes
	// its own (WithFinishSessionOptions).
	//
	// The recovery's own attributes are applied after them, so none of them
	// can replace those, however a hand-written option sets the session: the
	// first factor, factor.Recovery; the binding KeyBinding names, unless it
	// is the zero value; the recovered user; and the recovery-pending state,
	// confined to the pending lifetime from the deadline the session holds
	// and with no second factor met, whatever an option such as
	// session.WithSecondFactorAtLogin recorded.
	SessionOptions []session.CreateOption
}

// PasswordCheck checks a password proof for the username a recovery names. It
// is supplied with WithPasswordCheck.
//
// An error wrapping authenticate.ErrAuthenticationFailed is a refused password
// and becomes ErrRefused, with ErrRefused's text. The check's error stays
// beneath it, so whatever else it wraps remains identifiable with errors.Is: a
// lock the check concealed as a failed authentication, by joining the lock
// with authenticate.ErrAuthenticationFailed, is refused like a wrong password
// and still reads as a lock to the consumer's handler. Any other error is
// returned by the recovery unchanged, so a lock returned alone is disclosed as
// itself. Either way it is marked as a refusal after a valid code (see
// RefusedAfterValidCode), so it is counted against the source. Only a refused
// password is counted against the user's recovery limit: any other error
// judged no password, so the recovery's charge on that limit is refunded.
//
// A refused password whose error also matches the request context's error or
// its cause, with that context ended, is the check reporting a user load the
// caller's own context cut short, as the password provider does by joining
// the two: no password was compared. It is refused and marked as above, so
// the source pays for it, but it is not counted against the user's recovery
// limit. A refused password whose error names a cancellation while the caller
// still waits is counted against the user as any other, and so is a refused
// password the caller left after: once a password is judged wrong, the charge
// stands whatever happens next.
//
// An error matching authenticate.ErrUnavailable is the one exception: the
// check could not judge the password, because the user store could not
// answer. The recovery returns it unchanged and unmarked, counts nothing
// against the user's recovery limit, and spends nothing. httpsec answers it
// 401, as a refused proof is answered, and charges it to the request's source,
// which bounds the password work an outage costs. A check that meets an outage
// should return that error, and never disguise the outage as a wrong password
// or a lock, which would count it against the user as a guess.
//
// A check MAY return an error matching authenticate.ErrVerificationBusy: no
// verification slot freed in time, so the password was never looked at. The
// check runs after the codes, so a busy answer would tell a valid code from a
// wrong one: the recovery answers it as the outage it stands for, returning a
// bare authenticate.ErrUnavailable in its place (the check's error is logged,
// by its type), unmarked, counted against nothing and spending nothing, and
// httpsec answers it 401 and charges the source, as for any outage. An error
// matching both is the outage, returned unchanged. httpsec answers 503 only for
// its own slot acquisition, taken before the recovery runs.
type PasswordCheck func(ctx context.Context, username string, password []byte) error

// Check is a consumer's refusal check. It runs after every proof has been
// checked and before anything is spent, given the user and the proofs
// presented; an error refuses the recovery and is returned unchanged, leaving
// every code redeemable. A check's refusal is refunded on the user's recovery
// limit: a check sees no proof value and runs after every proof matched, so it
// cannot stand in for a secret-judging proof.
type Check func(ctx context.Context, user identity.UserID, proofs []ProofKind) error

// RiskInput is what the risk hook decides from.
type RiskInput struct {
	User   identity.UserID
	Source string
	Proofs []ProofKind
	Now    time.Time
}

// verified is a recovery whose every proof passed and whose every
// side-effect-free check allowed it. Nothing has been spent.
type verified struct {
	user      identity.UserID
	details   *identity.Details
	proofs    []ProofKind
	savedHash [32]byte
	issued    onetime.Checked
	mfa       mfa.Method
	mfaCode   []byte
	plan      []AuthenticatorRef
	proven    []AuthenticatorRef
	reported  []AuthenticatorRef
	hold      time.Duration
	// charge is the charge the recovery took on the user's recovery limit.
	charge *userCharge
}

func (v *verified) has(k ProofKind) bool { return slices.Contains(v.proofs, k) }

// userCharge is the charge one recovery took on its user's recovery limit,
// before any proof was checked, and whether a presented proof was judged
// wrong.
//
// Recover settles it once, when the recovery has returned (see settle): the
// charge is kept exactly when a proof was judged wrong, and every other
// outcome refunds it. It is owned by one recovery's goroutine.
type userCharge struct {
	receipt ratelimit.Receipt
	// taken is set when the limiter accepted the charge, and cleared when it
	// is settled, so a charge is refunded at most once.
	taken bool
	// wrongProof is set by rejectProof, once a presented proof is judged
	// wrong, and never cleared: whatever happens next, the charge stands.
	wrongProof bool
}

// UserThrottleKey is the limiter key failed recoveries for user are counted
// under: "recovery|" followed by the user reference, unparsed.
//
// It is exported so a consumer who supplies their own limiter, shared with
// other flows, can read or clear this bucket and keep their own keys from
// colliding with it.
func UserThrottleKey(user identity.UserID) string {
	return userThrottleFlow + "|" + string(user)
}

// refusedAfterCode marks a refusal decided after every recovery code the
// request presented had passed its check. It is invisible otherwise: its text
// is the refusal's own, and errors.Is and errors.As see through it.
type refusedAfterCode struct{ err error }

func (e *refusedAfterCode) Error() string { return e.err.Error() } //nolint:forbidigo // an Error() method delegating to the refusal it marks, whose text is returned unchanged by design
func (e *refusedAfterCode) Unwrap() error { return e.err }

// RefusedAfterValidCode reports whether err refused a recovery after the
// recovery codes it presented had passed their check. It marks exactly these:
//   - any error from the password check, whether a wrong password, a lockout
//     or another failure the check reports, except authenticate.ErrUnavailable
//     and authenticate.ErrVerificationBusy, which is answered as it
//     (see PasswordCheck);
//   - an MFA method the user is not enrolled on;
//   - in the reported mode, a reported loss the user does not hold;
//   - a reset policy error;
//   - a risk hook error;
//   - a consumer check's error;
//   - a failed spend: a wrong MFA code, an issued code that could not be
//     consumed, or a saved code lost to a racing recovery.
//
// The HTTP layer counts such a refusal against the request's source unless the
// consumer turns that off, since a presenter holding a valid code is still
// trying the other proof. Everything else reports false: a refusal of the
// codes themselves, an unknown or throttled user, a malformed request
// (including the reported mode's empty report and a reported loss the request
// also proves), and a dependency outage the recovery can tell apart, such as a
// user lookup, MFA enrolment lookup, authenticator listing or saved-code store
// failure, or a password check returning authenticate.ErrUnavailable or
// authenticate.ErrVerificationBusy.
//
// The error it looks for wraps the refusal without changing it: its text is
// the refusal's own, and errors.Is and errors.As find the refusal, a consumer
// check's error included, exactly as they would unwrapped.
func RefusedAfterValidCode(err error) bool {
	var r *refusedAfterCode

	return errors.As(err, &r)
}

// verify runs a recovery's checks, spending nothing: the shape, the user, the
// per-user limit, the recovery codes, the password, and the side-effect-free
// checks.
//
// The shape is checked first and counted nowhere. Once the user is resolved the
// recovery charges the user's limit, before any proof is checked, into charge;
// a proof judged wrong marks the charge kept (rejectProof), and every other
// outcome leaves it to be refunded (see Recoverer.settle).
func (r *Recoverer) verify(ctx context.Context, req Request, charge *userCharge) (*verified, error) {
	proofs, method, reported, err := r.shape(req)
	if err != nil {
		return nil, err
	}

	details, err := r.resolveForRecover(ctx, req.Username)
	if err != nil {
		return nil, err
	}

	v := &verified{user: details.ID, details: details, proofs: proofs, mfa: method, reported: reported, charge: charge}
	if method != nil {
		v.mfaCode = []byte(req.MFACode)
		v.proven = []AuthenticatorRef{{Kind: MFAKind, ID: method.Name()}}
	}

	if err := r.checkUserLimit(ctx, v); err != nil {
		return nil, err
	}

	if err := r.checkCodes(ctx, v, req); err != nil {
		return nil, err
	}

	if v.has(ProofPassword) {
		err := r.passwordCheck(ctx, req.Username, req.Password)
		err = porterr.SanitizeTo(ctx, r.logger, err, authenticate.ErrUnavailable)
		err = r.lateBusyAsOutage(ctx, err)
		if err != nil {
			// The user store could not answer, so no proof was refused and
			// the password was never looked at: returned as it is, unmarked,
			// and nothing is counted against the user. The HTTP layer charges
			// it to the source.
			if errors.Is(err, authenticate.ErrUnavailable) {
				return nil, err
			}

			// An error that is no refused password judged no password: the
			// check failed, or the caller left. Refused, and not counted.
			if !errors.Is(err, authenticate.ErrAuthenticationFailed) {
				return nil, refuse(err, true)
			}

			// The caller's own context ended the check's user load, so no
			// password was compared: refused and marked, so the source pays
			// for it, but not counted against the user's recovery limit.
			if passwordLoadEndedByCaller(ctx, err) {
				return nil, &refusedAfterCode{err: refusedByCheck(err)}
			}

			return nil, r.rejectProof(v, refusedByCheck(err), true)
		}
	}

	if err := r.checkRest(ctx, v, req); err != nil {
		return nil, err
	}

	return v, nil
}

// lateBusyAsOutage returns err, a password check's error, with a busy
// refusal (authenticate.ErrVerificationBusy) that is not also an outage
// replaced by a bare authenticate.ErrUnavailable, and anything else as it is.
//
// The check runs after the user is loaded, its limit checked and the codes
// checked, so a busy answer here, unlike one decided before the user is
// loaded, would tell a valid code from a wrong one. It stands for a check that
// could not judge the password, which is what an outage is, so it is answered
// as one. The check's own error is logged, by its type, never returned: its
// text and its chain are the consumer's.
func (r *Recoverer) lateBusyAsOutage(ctx context.Context, err error) error {
	if !errors.Is(err, authenticate.ErrVerificationBusy) || errors.Is(err, authenticate.ErrUnavailable) {
		return err
	}

	r.logger.LogAttrs(ctx, slog.LevelWarn, msgPasswordCheckBusy, diag.Failure("password-check-busy", err)...)

	return authenticate.ErrUnavailable
}

// passwordLoadEndedByCaller reports whether a password check's error is the
// uniform failure for a load ctx's own end cut short: ctx has ended, and err
// matches authenticate.ErrAuthenticationFailed and ctx's error or its cause.
// It decides from the error, not from ctx alone: a password compared and
// refused before the caller left is a failed proof like any other.
func passwordLoadEndedByCaller(ctx context.Context, err error) bool {
	return errors.Is(err, authenticate.ErrAuthenticationFailed) && hangup.ByCaller(ctx, err)
}

// refusedByCheck turns a password check's authentication failure into
// ErrRefused.
//
// The check's error stays beneath ErrRefused, so a consumer's handler can
// still identify what it carried, such as a lock the check concealed as a
// failed authentication, with errors.Is. The text is ErrRefused's alone: the
// check's own text may name the user or the reason, and the refusal must read
// the same as a wrong password, a wrong code or an unknown user.
func refusedByCheck(err error) error {
	return diag.Wrap(err, ErrRefused.Error(), ErrRefused) //nolint:forbidigo // the library's own sentinel text, not the dependency's
}

// shape checks the request's form: a username, exactly two proofs of
// different, enabled kinds with at least one recovery code, an MFA method named
// with its code and able to serve, no issued code paired with an MFA method
// delivered by email, and well-formed reported losses. In the
// reported mode it also needs at least one reported loss, none of them the MFA
// method presented as a proof. Anything else is ErrMalformed.
func (r *Recoverer) shape(req Request) ([]ProofKind, mfa.Method, []AuthenticatorRef, error) {
	if req.Username == "" {
		return nil, nil, nil, fmt.Errorf("%w: a username is required", ErrMalformed)
	}

	present := map[ProofKind]bool{
		ProofSaved:    req.Saved != "",
		ProofIssued:   req.Issued != "",
		ProofPassword: len(req.Password) > 0,
		ProofMFA:      req.MFAMethod != "" || req.MFACode != "",
	}

	if present[ProofMFA] && (req.MFAMethod == "" || req.MFACode == "") {
		return nil, nil, nil, fmt.Errorf("%w: an MFA proof needs both a method and a code", ErrMalformed)
	}

	var proofs []ProofKind
	for _, k := range proofOrder {
		if present[k] {
			proofs = append(proofs, k)
		}
	}

	if len(proofs) != 2 {
		return nil, nil, nil, fmt.Errorf("%w: a recovery needs exactly two proofs, got %d", ErrMalformed, len(proofs))
	}
	if !present[ProofSaved] && !present[ProofIssued] {
		return nil, nil, nil, fmt.Errorf("%w: one proof must be a recovery code", ErrMalformed)
	}
	for _, k := range proofs {
		if !slices.Contains(r.proofs, k) {
			return nil, nil, nil, fmt.Errorf("%w: proof kind %q is not enabled", ErrMalformed, k)
		}
	}

	var method mfa.Method
	if present[ProofMFA] {
		m, ok := r.mfaMethods[req.MFAMethod]
		if !ok {
			return nil, nil, nil, fmt.Errorf("%w: the MFA method named cannot serve as a recovery proof", ErrMalformed)
		}

		// An issued code is delivered by email, so pairing it with an MFA
		// code delivered by email would let one mailbox supply both proofs.
		// A stated limit with no override: it would void the two-proof
		// guarantee. A saved code still pairs with such a method.
		if present[ProofIssued] && m.Channel() == factor.Email {
			return nil, nil, nil, fmt.Errorf("%w: an issued code cannot pair with an MFA method delivered by email", ErrMalformed)
		}

		method = m
	}

	reported := make([]AuthenticatorRef, 0, len(req.Lost))
	for _, s := range req.Lost {
		ref, err := ParseAuthenticatorRef(s)
		if err != nil {
			return nil, nil, nil, err
		}

		reported = append(reported, ref)
	}

	// The reported mode's refusals that need no lookup belong here, counted
	// nowhere. The planner keeps its own guard as well.
	if r.planner.mode == resetReported {
		if len(reported) == 0 {
			return nil, nil, nil, fmt.Errorf("%w: the reported-loss mode needs at least one reported loss", ErrMalformed)
		}
		if method != nil && slices.Contains(reported, AuthenticatorRef{Kind: MFAKind, ID: method.Name()}) {
			return nil, nil, nil, fmt.Errorf("%w: the MFA method presented as a proof is reported lost", ErrMalformed)
		}
	}

	return proofs, method, reported, nil
}

// CheckShape reports whether Recover would refuse req for its form alone:
// nil when the form is accepted, else the error matching ErrMalformed that
// Recover would return, before any port is called.
//
// It reads nothing and records nothing, and Recover still checks the form
// itself. It is for a caller that must decide something before Recover runs
// only for a request Recover will judge: httpsec takes a password
// verification slot only for a completion whose form is accepted, so a
// malformed one is answered as malformed however busy the slots are.
func (r *Recoverer) CheckShape(req Request) error {
	_, _, _, err := r.shape(req)

	return err
}

// resolveForRecover loads the named user. An unknown, disabled or
// reference-less user is ErrRefused at once, with no further work: in
// particular the password check never runs for it, since a known user with a
// wrong recovery code never reaches that check either, and a hash paid only
// for unknown usernames would make them the slow ones.
//
// A load that fails for any other reason, which the caller's own context did
// not end, is authenticate.ErrUnavailable with none of the loader's text: the
// failure is logged, and the caller answers it as it answers an unknown user,
// so a user store that fails for some usernames and not others does not tell
// them apart. A load the caller's context ended returns that error behind
// fixed text.
func (r *Recoverer) resolveForRecover(ctx context.Context, username string) (*identity.Details, error) {
	details, err := r.users.LoadByUsername(ctx, username)
	err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)

	switch {
	case errors.Is(err, identity.ErrUserNotFound), err == nil && (details == nil || !details.Active):
	case err != nil:
		endedByCaller := hangup.ByCaller(ctx, err)

		level := slog.LevelError
		if endedByCaller {
			level = slog.LevelDebug
		}

		r.logger.LogAttrs(ctx, level, msgRecoverLookupFailed, diag.Failure("user-loader", err)...)

		if endedByCaller {
			return nil, diag.Wrap(err, errTextUserLookup)
		}

		return nil, authenticate.ErrUnavailable
	case details.ID == "":
		r.logger.LogAttrs(ctx, slog.LevelError, msgRecoverNoReference)
	default:
		return details, nil
	}

	r.logger.LogAttrs(ctx, slog.LevelDebug, msgRecoverUnknown)

	return nil, ErrRefused
}

// checkUserLimit charges v's user's recovery limit, in the limiter's one
// indivisible step, before any proof is checked, so concurrent recoveries for
// one user check no more proofs than the limit allows in its window. It
// refuses a user at the limit, and one the limiter cannot charge. The refusal
// is ErrRefused, like any other, and nothing was charged for it, so there is
// nothing to refund.
//
// The charge is made with the caller's cancellation stripped, as the port
// expects, so a client that hangs up cannot slip past the limit. An accepted
// charge is kept in v.charge for Recoverer.settle.
func (r *Recoverer) checkUserLimit(ctx context.Context, v *verified) error {
	receipt, exceeded, err := r.userLimiter.Charge(context.WithoutCancel(ctx), UserThrottleKey(v.user))
	err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		r.logger.LogAttrs(ctx, slog.LevelError, msgUserLimiterError, diag.Failure("limiter", err)...)

		return depfault.Refusal(err, ErrRefused)
	}
	if exceeded {
		r.logger.LogAttrs(ctx, slog.LevelDebug, msgUserThrottled)

		return ErrRefused
	}

	v.charge.receipt, v.charge.taken = receipt, true

	return nil
}

// settle settles the charge a recovery took on its user's recovery limit,
// once the recovery has returned. This is the one place the rule is applied:
// the charge stands exactly when a presented proof was judged wrong
// (rejectProof), and every other outcome refunds it, a success, a dependency
// failure, a caller that left, a busy check, a risk hook that failed, a hold
// that cannot be represented, a consumer check's refusal and any failure
// during or after the spend among them. So only wrong guesses spend the
// user's allowance. A charge never taken, or already settled, is left alone.
//
// The limiter is given a context with the caller's cancellation stripped, as
// that port says to expect, and it bounds its own I/O. A refund that fails is
// logged and otherwise ignored: it never changes the recovery's outcome, and
// the charge stays counted until its window passes, so the user loses one
// attempt.
func (r *Recoverer) settle(ctx context.Context, c *userCharge) {
	if !c.taken || c.wrongProof {
		return
	}

	c.taken = false

	err := r.userLimiter.Refund(context.WithoutCancel(ctx), c.receipt)
	err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		r.logger.LogAttrs(ctx, slog.LevelError, msgUserRefundError, diag.Failure("limiter", err)...)
	}
}

// checkCodes checks every recovery code presented, spending nothing. A code
// that is not good, another user's issued code and a throttled saved-code
// presentation are all ErrRefused; only the first two judged a code wrong. A
// saved-code store outage is returned, and an issued-code store that failed,
// or a check the caller ended, is refused; none of these judged a code.
func (r *Recoverer) checkCodes(ctx context.Context, v *verified, req Request) error {
	if v.has(ProofSaved) {
		hash, err := r.codes.check(ctx, v.user, req.Saved)

		switch {
		case err == nil:
			v.savedHash = hash
		case errors.Is(err, ErrCodeThrottled):
			r.logger.LogAttrs(ctx, slog.LevelDebug, msgCodeThrottled)

			refusal := ErrRefused
			// A limiter that could not charge throttled nobody: its own
			// failure is carried beneath the refusal, as a user limiter's is.
			var failed *limiterFailure
			if errors.As(err, &failed) {
				refusal = depfault.Refusal(failed.cause, ErrRefused)
			}

			return refuse(refusal, false)
		case errors.Is(err, ErrRefused):
			return r.rejectProof(v, ErrRefused, false)
		default:
			return err
		}
	}

	if v.has(ProofIssued) {
		checked, err := r.checkIssued(ctx, v.user, req.Issued)
		if err != nil {
			// A refusal answering the store's failure, which a check the
			// caller ended is too, judged no code.
			if errors.Is(err, depfault.ErrFailed) {
				return refuse(err, false)
			}

			return r.rejectProof(v, err, false)
		}

		v.issued = checked
	}

	return nil
}

// checkIssued is the write-free check of an issued code presented for user.
// A code that is not good, and one minted for another user, are both
// ErrRefused, and so is a store that could not answer, with the store's
// failure kept beneath it so that no refusal event is reported for it.
func (r *Recoverer) checkIssued(ctx context.Context, user identity.UserID, presented string) (onetime.Checked, error) {
	wctx, watch := depfault.Watching(ctx)

	checked, err := r.issued.Check(wctx, presented, "")
	if err != nil {
		return onetime.Checked{}, refusedByStore(watch)
	}

	if identity.UserID(checked.Token().Subject) != user {
		r.logger.LogAttrs(ctx, slog.LevelDebug, msgIssuedOtherUser)

		return onetime.Checked{}, ErrRefused
	}

	return checked, nil
}

// refusedByStore is ErrRefused for a token the one-time manager refused. When
// watch saw its store fail, the refusal answers that failure instead: the same
// error and text, with the failure kept beneath it (see depfault.Refusal).
func refusedByStore(watch *depfault.Watch) error {
	if cause := watch.Failure(); cause != nil {
		return depfault.Refusal(cause, ErrRefused)
	}

	return ErrRefused
}

// checkRest runs the side-effect-free checks, in order: the MFA method's
// enrolment, the reset plan, the risk hook and the consumer's checks.
func (r *Recoverer) checkRest(ctx context.Context, v *verified, req Request) error {
	if v.mfa != nil {
		enrolled, err := v.mfa.Enrolled(ctx, v.user)
		err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			r.logger.LogAttrs(ctx, slog.LevelError, msgMFALookupFailed, diag.Failure("mfa-enrolment", err)...)

			return diag.Wrap(err, errTextMFALookup)
		}
		// An MFA proof naming a method the user is not enrolled on cannot be
		// right: it is judged wrong.
		if !enrolled {
			return r.rejectProof(v, ErrRefused, true)
		}
	}

	plan, err := r.planner.plan(ctx, v.user, v.reported, v.proven)

	switch {
	case errors.Is(err, errListingFailed):
		r.logger.LogAttrs(ctx, slog.LevelError, msgListingFailed, diag.Failure("authenticator-listing", err)...)

		return err
	case err != nil:
		return refuse(err, true)
	}

	v.plan = plan

	if r.risk != nil {
		hold, err := r.risk(ctx, RiskInput{User: v.user, Source: req.Source, Proofs: slices.Clone(v.proofs), Now: r.clock.Now()})
		err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			r.logger.LogAttrs(ctx, slog.LevelError, msgRiskFailed, diag.Failure("risk", err)...)

			return refuse(diag.Wrap(err, errTextRisk, ErrRefused, depfault.ErrFailed), true)
		}

		// The hold tokens live for the hold plus the completion window. A hold
		// that sum would overflow is a hook failure, refused here, before
		// anything is spent, rather than once the proofs are gone. Saturating
		// it instead would change what the hook asked for silently.
		if hold > time.Duration(math.MaxInt64)-r.window {
			r.logger.LogAttrs(ctx, slog.LevelError, msgRiskFailed, diag.Failure("risk-hold-out-of-range", errHoldOutOfRange)...)

			return refuse(diag.Wrap(errHoldOutOfRange, errTextRisk, ErrRefused, depfault.ErrFailed), true)
		}

		v.hold = max(hold, 0)
	}

	for _, check := range r.checks {
		err := check(ctx, v.user, slices.Clone(v.proofs))
		// A walkable refusal is returned unchanged; one whose chain cannot
		// be walked is replaced by a fixed error, refused as any other.
		err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
		if err != nil {
			return refuse(err, true)
		}
	}

	return nil
}

// spend spends a verified recovery's proofs, last and in this order: the MFA
// proof, whose verification records its time step as it accepts it, so a
// wrong code spends nothing else; then the issued code; then the saved code.
// The first failure stops it. A refusal is ErrRefused; only a wrong MFA code
// keeps the charge on the per-user limiter, since the codes were already judged
// good. A saved-code store outage is returned uncounted. Of racing
// recoveries presenting the same code, at most one gets through.
//
// The whole phase runs detached from the caller's cancellation: once one
// proof is spent, a client that hangs up must not leave the others unspent
// and the recovery half done.
//
// A held recovery spends through it and revokes nothing. One completing at once
// goes through revokeThenSpend.
func (r *Recoverer) spend(ctx context.Context, v *verified) error {
	ctx = context.WithoutCancel(ctx)

	if err := r.spendMFA(ctx, v); err != nil {
		return err
	}

	return r.spendCodes(ctx, v)
}

// revokeThenSpend is spend for a recovery completing at once, with the first
// grant revocation in its place: after the MFA proof and before the codes.
//
// The MFA proof comes first because nothing else checks it: its verification is
// its check, and it cannot be undone. Revoking before it would let one stolen
// code and any wrong MFA code end all the user's grants. So a first revocation
// that fails has spent the MFA code, and only that: the user retries with the
// next one.
//
// Once the MFA proof is spent the rule of spend applies, so the revocation runs
// detached from the caller's cancellation. With no MFA proof nothing is spent
// yet, so it runs on ctx, and a client that hangs up during it spends nothing,
// even when the revoker succeeds regardless: the recovery then returns ctx's
// error, and the grants it ended stay ended.
func (r *Recoverer) revokeThenSpend(ctx context.Context, v *verified) error {
	detached := context.WithoutCancel(ctx)

	// The revocation is bounded only once it runs detached, after the MFA
	// proof is spent. With no MFA proof it stays on the caller's own context,
	// whose end must spend nothing.
	var revokeBound time.Duration

	if v.mfa != nil {
		if err := r.spendMFA(detached, v); err != nil {
			return err
		}

		ctx = detached
		revokeBound = detach.RevocationTimeout
	}

	if err := r.revokeGrantsFirst(ctx, v.user, revokeBound); err != nil {
		return err
	}

	// A revoker whose write is detached from the caller, as a provider's is,
	// succeeds even when the client hung up during it. With no proof spent yet
	// the hang-up must still spend nothing, so it ends the recovery here. The
	// grants it ended stay ended, which the revoker's godoc states as its cost.
	if v.mfa == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	return r.spendCodes(detached, v)
}

// spendMFA spends the MFA proof, if there is one. ctx is already detached from
// the caller's cancellation.
func (r *Recoverer) spendMFA(ctx context.Context, v *verified) error {
	if v.mfa == nil {
		return nil
	}

	err := bounded(ctx, detach.WriteTimeout, func(c context.Context) error {
		return v.mfa.Verify(c, v.user, v.mfaCode)
	})
	err = porterr.SanitizeTo(ctx, r.logger, err, porterr.ErrUnwalkable)
	if err != nil {
		r.logSpendFailed(ctx, "mfa-verify", err)

		// The verification is the MFA proof's check: a code it refused is
		// the one proof judged wrong here.
		if errors.Is(err, mfa.ErrInvalidCode) {
			return r.rejectProof(v, ErrRefused, true)
		}

		return refuse(mfaRefusal(err), true)
	}

	return nil
}

// spendCodes spends the issued code and then the saved code, whichever of them
// the recovery presented. ctx is already detached from the caller's
// cancellation.
func (r *Recoverer) spendCodes(ctx context.Context, v *verified) error {
	if v.has(ProofIssued) {
		cctx, watch := depfault.Watching(ctx)
		err := bounded(cctx, detach.WriteTimeout, func(c context.Context) error {
			return r.issued.Consume(c, v.issued)
		})
		if err != nil {
			r.logSpendFailed(ctx, "token-consume", err)

			return refuse(refusedByStore(watch), true)
		}
	}

	if v.has(ProofSaved) {
		// Only this leg can tell a lost race from an outage: the MFA
		// method and onetime.Consume both report an outage as a refusal
		// (Consume as onetime.ErrInvalidToken, by design), so those legs
		// count every failure. codes.spend returns ErrRefused for a lost race
		// and, for an outage, an error it has already logged and whose text
		// it has replaced with fixed text; that error is returned uncounted
		// and unmarked.
		if err := r.codes.spend(ctx, v.user, v.savedHash); err != nil {
			if !errors.Is(err, ErrRefused) {
				return err
			}

			r.logSpendFailed(ctx, "code-spend", err)

			return refuse(ErrRefused, true)
		}
	}

	return nil
}

// mfaRefusals are the refusals an MFA method's Verify documents: a code it
// refused, a throttled or exhausted attempt budget, an authenticator it
// refused and a channel it cannot serve. Any other error is the method's
// dependency failing.
var mfaRefusals = []error{
	mfa.ErrInvalidCode,
	mfa.ErrVerifyThrottled,
	mfa.ErrAuthenticatorRefused,
	mfa.ErrSameChannel,
}

// mfaRefusal answers a failed MFA verification as ErrRefused: a refusal the
// method documents is reported as one, and any other error is a dependency
// that failed, answered the same way and carried beneath it, so no refusal
// event is reported for it.
func mfaRefusal(err error) error {
	for _, kind := range mfaRefusals {
		if errors.Is(err, kind) {
			return ErrRefused
		}
	}

	return depfault.Refusal(err, ErrRefused)
}

// logSpendFailed logs a failed spend at debug level: the usual cause is a
// wrong MFA code or a racing recovery, not an outage, and each store logs its
// own outage.
func (r *Recoverer) logSpendFailed(ctx context.Context, reason string, err error) {
	r.logger.LogAttrs(ctx, slog.LevelDebug, msgSpendFailed, diag.Failure(reason, err)...)
}

// rejectProof refuses a recovery because a presented proof was judged wrong,
// and marks v's charge on the user's recovery limit to stand, whatever happens
// next (see settle). err and afterCodes are as refuse takes them.
func (r *Recoverer) rejectProof(v *verified, err error, afterCodes bool) error {
	v.charge.wrongProof = true

	return refuse(err, afterCodes)
}

// refuse returns err, marked when the recovery codes had passed their check
// (see RefusedAfterValidCode). It touches no charge: a refusal that judged no
// proof wrong leaves the charge to be refunded, and one that did goes through
// rejectProof.
func refuse(err error, afterCodes bool) error {
	if afterCodes {
		return &refusedAfterCode{err: err}
	}

	return err
}
