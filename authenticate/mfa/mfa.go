package mfa

//go:generate mockgen -destination=method_mock_test.go -package=mfa_test -typed github.com/kartaladev/scrty/authenticate/mfa Method

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/nilcheck"
	"github.com/kartaladev/scrty/policy"
)

// ErrInvalidCode is returned for every code a method refuses: a wrong code, a
// code from outside the accepted window, a malformed one, a code for a user
// with no confirmed enrolment, and a code already spent within its time step.
//
// The cases are deliberately indistinguishable. Telling them apart would say
// whether a user exists and whether they have enrolled, to a caller who has
// only guessed a code.
var ErrInvalidCode = errors.New("mfa: invalid code")

// ErrAuthenticatorRefused is what a method's refusal wraps when it refuses the
// authenticator itself rather than the response it gave: an authenticator
// suspected to be a clone, or one that is suspended. The response may well have
// been genuine, so it is not a wrong guess.
//
// A method returns an error wrapping it, never this sentinel bare when it has
// more to say. The verify endpoint returns that error unchanged and does not
// count it against the verification throttle; every other refusal is counted.
var ErrAuthenticatorRefused = errors.New("mfa: the authenticator itself was refused")

// ErrAlreadyEnrolled refuses an enrolment for a user who already has a
// confirmed one. The existing enrolment is left exactly as it was: replacing a
// working second factor silently is how a user is locked out of their account.
var ErrAlreadyEnrolled = errors.New("mfa: this user already has a confirmed enrolment")

// ErrSameChannel refuses a verification whose method delivers on the very
// channel the session's first factor arrived on. Two factors on one channel are
// one factor, so the code is refused before it is read.
var ErrSameChannel = errors.New("mfa: the second factor arrives on the first factor's own channel")

// ErrVerifyThrottled refuses a verification because this user has accumulated
// too many failures, or because the limiter could not say. An undecidable
// limiter is an outage, and letting guesses through during one would turn a
// dependency failure into an open door.
var ErrVerifyThrottled = errors.New("mfa: too many failed verifications for this user")

// ErrVerifyAttemptsExhausted refuses a TOTP verification whose attempt could
// not be charged: the enrolment's charging window already holds its limit, so
// the code is not compared. It matches ErrVerifyThrottled, so a caller that
// branches on the throttled refusal treats both alike.
var ErrVerifyAttemptsExhausted = fmt.Errorf(
	"%w: the enrolment's verification attempts are spent for this window", ErrVerifyThrottled)

// The defaults of the TOTP verification charge: every presented code is
// charged against the enrolment before it is compared, and no more than
// DefaultVerifyAttemptLimit are charged in one window of
// DefaultVerifyAttemptWindow, however many requests arrive at once.
const (
	// DefaultVerifyAttemptLimit is how many TOTP verification attempts may be
	// charged against one enrolment within a window, unless [WithVerifyAttempts]
	// replaces it.
	DefaultVerifyAttemptLimit = 5

	// DefaultVerifyAttemptWindow is the length of a charging window, unless
	// [WithVerifyAttempts] replaces it.
	DefaultVerifyAttemptWindow = 15 * time.Minute
)

// ErrConfig reports a configuration this package refuses: a dependency an
// operation needs and was not given, where an explicit option is the way to
// do without it, or a parameter outside what the operation accepts. Every
// construction failure of NewTOTP and NewVerifyThrottle matches it.
var ErrConfig = errors.New("mfa: invalid configuration")

// ErrEmailCodeInvalid refuses an emailed enrolment code: a wrong one, a
// malformed one, an expired one, one presented after its attempts ran out, and
// one presented for a generation that is no longer current.
//
// The cases are deliberately indistinguishable, for the reason ErrInvalidCode's
// are, and each has already been charged as an attempt by the time it is
// returned.
//
// It wraps ErrInvalidCode, so a caller that maps the invalid second-factor code
// refusal answers an emailed one the same way; its own message still tells an
// operator which code was refused.
var ErrEmailCodeInvalid = fmt.Errorf("%w: the emailed code is wrong or expired", ErrInvalidCode)

// ErrEnrolmentThrottled refuses an enrolment step because this user has begun
// or failed too many, or because the limiter could not say. Like
// ErrVerifyThrottled, an undecidable limiter refuses rather than admits.
var ErrEnrolmentThrottled = errors.New("mfa: too many enrolment attempts for this user")

// ErrEnrolmentNotRemoved reports a method that said it removed a user's
// enrolment while its Enrolled still reports the user enrolled.
//
// ResetEnrolment and the account-recovery reset (recovery.MFAEnrolments) read
// the method's Enrolled again after every RemoveEnrolment. When the user is
// still enrolled they fail with an error matching it, rather than leave a lost
// or stolen second factor valid. That error's text is fixed, names the method
// and never the user. A re-read that itself fails is returned as that lookup's
// failure, which does not match it.
//
// Its dynamic type is its own, so a log record that names a failure's Go type
// tells it from every other removal failure.
var ErrEnrolmentNotRemoved error = enrolmentNotRemovedError{}

// enrolmentNotRemovedError is ErrEnrolmentNotRemoved's type, which exists only
// to give the sentinel a Go type no other error has.
type enrolmentNotRemovedError struct{}

func (enrolmentNotRemovedError) Error() string {
	return "mfa: the method reported the enrolment removed, but the user is still enrolled"
}

// Method is one way a user proves a second factor.
//
// # The channel
//
// Channel is the medium this method's codes travel over, and it must be
// constant for the method's lifetime and never empty. It is compared with the
// channel of the first factor the session was established with: a code that
// arrives the same way the first factor did is not a second factor, and the
// verify endpoint refuses one outright.
//
// The values are factor's. This package defines no channel of its own, so there
// is one vocabulary to read. The built-in TOTP method reports
// factor.AuthenticatorApp, which is the channel of no first-factor kind the
// library names. A consumer's method reports whichever factor channel its codes
// travel over — factor.Email for an emailed one-time code, for one.
//
// # Enrolment answers
//
// Enrolled reports false only when the store definitively holds no confirmed
// enrolment. A store failure, or an enrolment whose secret cannot be read, is an
// error. Reporting either as false would let a login through on its first factor
// for exactly the users who had enrolled, which is the downgrade this whole
// capability exists to prevent.
//
// An implementation is expected to be safe for concurrent use.
type Method interface {
	// Name identifies the method in logs, in the library's per-method paths
	// and in a consumer's own routing. It is one path segment of lowercase
	// letters, digits and hyphens, starting with a letter or digit, unique
	// among the methods served, and constant.
	Name() string

	// Channel reports the medium this method's codes travel over. Constant,
	// never empty.
	Channel() factor.Channel

	// Enrolled reports whether user has a confirmed, readable enrolment.
	Enrolled(ctx context.Context, user identity.UserID) (bool, error)

	// Response declares how the verification response is carried and the
	// largest body accepted. Constant for the method's lifetime.
	Response() ResponseFormat

	// Verify checks response for user. The response is the bytes the library
	// read as Response declares: a form field's value, or a whole JSON body.
	// A wrong, reused or malformed response returns ErrInvalidCode.
	//
	// Single use is the method's own for a method that is not a
	// ChallengeMethod: Verify must refuse a response it has accepted before.
	// For a ChallengeMethod the library's challenge spend gives single use, so
	// Verify need not track it.
	//
	// A refusal matches ErrInvalidCode, ErrVerifyThrottled,
	// ErrAuthenticatorRefused or ErrSameChannel; any other error is taken for
	// a dependency failure. The distinction is what security events rest on:
	// account recovery reports a refused second factor as a refusal and a
	// failed one as nothing, so a method's own refusal that should be reported
	// wraps one of those errors.
	Verify(ctx context.Context, user identity.UserID, response []byte) error

	// RemoveEnrolment removes user's enrolment, pending or confirmed, so an
	// operator's reset or an account recovery can take a lost or compromised
	// second factor away. Removing an absent enrolment is not an error.
	//
	// Success means the enrolment is gone. The operator reset
	// (ResetEnrolment) and the account-recovery reset (recovery.MFAEnrolments)
	// read Enrolled again after it, and a method that still reports the user
	// enrolled fails that reset with ErrEnrolmentNotRemoved rather than
	// leaving the factor valid. Enrolled must therefore read the method's own
	// writes: one served from a replica that lags the removal makes every
	// reset fail.
	//
	// Enrolled must report false once RemoveEnrolment returns nil. A method
	// that keeps the enrolment fails every recovery after its proofs are
	// spent, so each attempt costs the saved codes it spent. The suite in
	// test/mfamethodtest checks this for a consumer's own method.
	//
	// A method that embeds another Method and overrides Enrolled
	// inherits the embedded RemoveEnrolment, which removes the embedded
	// method's enrolment and not the one the override reads: the reset then
	// reports the factor not removed (ErrEnrolmentNotRemoved), or removes a
	// record the override never used. Such a method overrides RemoveEnrolment
	// too.
	RemoveEnrolment(ctx context.Context, user identity.UserID) error
}

// ChallengeMethod is a Method whose response answers a challenge the server
// issued, such as a WebAuthn assertion or an emailed code bound to one attempt.
//
// The library owns the pending challenge: it issues it as a single-use token
// bound to the session, hands its string to BeginChallenge, and on verify
// checks the challenge PresentedChallenge extracts against the one it issued,
// spending it on every attempt, before Verify is called. The method owns its
// protocol: what the client is sent, and how the answer is checked.
//
// Single use of an answer comes from that challenge spend, not from Verify:
// a replayed response carries a spent challenge and is refused before Verify
// runs, so Verify does not have to remember what it accepted.
//
// An implementation is expected to be safe for concurrent use.
type ChallengeMethod interface {
	Method

	// BeginChallenge returns the JSON the client needs to answer, built around
	// challenge, a server-issued random string the library will later match.
	BeginChallenge(ctx context.Context, user identity.UserID, challenge string) (json.RawMessage, error)

	// PresentedChallenge extracts from response the challenge the client
	// answered. A response it cannot read is an error, and the verification is
	// refused as an invalid code.
	PresentedChallenge(response []byte) (string, error)
}

// LookupsFor validates methods and returns them, in the same order, as the
// lookups the security policies consult.
//
// A Method already has everything policy.MFAMethodLookup needs, so this is a
// validating constructor rather than a translation: it is the one place a
// wrongly declared method is caught, at construction rather than at a user's
// first verification. Every refusal wraps ErrConfig and names the method's
// position. It refuses:
//   - an empty set;
//   - an absent method, nil or typed nil;
//   - an empty channel. An empty channel equals the channel of an unrecorded
//     first factor, so every session established without a recorded kind would
//     be refused at verify as a same-channel attempt;
//   - a name that is not one path segment of lowercase letters, digits and
//     hyphens, starting with a letter or digit;
//   - two methods sharing a name;
//   - a response format not built by FormField or JSONBody, a limit of zero or
//     less or above 1 MiB, or a form field with no name.
//
// Each returned lookup carries its method's contract unchanged: Enrolled is
// true only for a confirmed, readable enrolment, and a store failure is an
// error rather than a false. There is no default set: the library cannot guess
// which methods a consumer serves.
func LookupsFor(methods ...Method) ([]policy.MFAMethodLookup, error) {
	if len(methods) == 0 {
		return nil, fmt.Errorf("%w: at least one method is required", ErrConfig)
	}

	lookups := make([]policy.MFAMethodLookup, 0, len(methods))
	seen := make(map[string]struct{}, len(methods))

	for i, m := range methods {
		if nilcheck.IsNil(m) {
			return nil, fmt.Errorf("%w: method %d is nil", ErrConfig, i)
		}

		name := m.Name()
		if !methodName.MatchString(name) {
			return nil, fmt.Errorf("%w: method %d is named %q, which is not one path segment "+
				"of lowercase letters, digits and hyphens", ErrConfig, i, name)
		}

		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("%w: method %d is named %q, as an earlier method is", ErrConfig, i, name)
		}

		seen[name] = struct{}{}

		if m.Channel() == "" {
			return nil, fmt.Errorf("%w: method %d (%q) reports no channel", ErrConfig, i, name)
		}

		if err := checkResponse(m.Response()); err != nil {
			return nil, fmt.Errorf("%w: method %d (%q) %w", ErrConfig, i, name, err)
		}

		lookups = append(lookups, m)
	}

	return lookups, nil
}

// methodName is one path segment: lowercase letters, digits and hyphens,
// starting with a letter or digit.
var methodName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

// maxResponseLimit is the largest body a method may declare: 1 MiB.
const maxResponseLimit = 1 << 20

// checkResponse refuses a format FormField or JSONBody would not describe.
func checkResponse(f ResponseFormat) error {
	switch f.Kind() {
	case ResponseFormField:
		if f.Field() == "" {
			return errors.New("declares a form field with no name")
		}
	case ResponseJSONBody:
	default:
		return errors.New("declares a response format not built by FormField or JSONBody")
	}

	if f.Limit() <= 0 || f.Limit() > maxResponseLimit {
		return fmt.Errorf("declares a response limit of %d bytes, outside (0, %d]", f.Limit(), maxResponseLimit)
	}

	return nil
}

// ResponseKind names how a method's verification response is carried in the
// request body.
type ResponseKind int

const (
	// ResponseFormField is one field of a URL-encoded body. The method receives
	// that field's value.
	ResponseFormField ResponseKind = iota + 1

	// ResponseJSONBody is a whole body declared as JSON. The method receives
	// the body's bytes unchanged.
	ResponseJSONBody
)

// ResponseFormat is how a method's verification response is carried, and the
// largest body it accepts.
//
// It is built only through FormField or JSONBody; the zero value is not a
// format, and LookupsFor refuses it. The library reads the response with a
// reader of its own and hands the method only the response bytes, so a method
// never reads the request.
type ResponseFormat struct {
	kind  ResponseKind
	field string
	limit int64
}

// FormField declares a response carried as the field name of a URL-encoded
// body, in a body of at most limit bytes.
//
// The limit must be in (0, 1 MiB] and name must not be empty; LookupsFor
// refuses a method declaring anything else.
func FormField(name string, limit int64) ResponseFormat {
	return ResponseFormat{kind: ResponseFormField, field: name, limit: limit}
}

// JSONBody declares a response carried as a whole JSON body of at most limit
// bytes.
//
// The limit must be in (0, 1 MiB]; LookupsFor refuses a method declaring
// anything else.
func JSONBody(limit int64) ResponseFormat {
	return ResponseFormat{kind: ResponseJSONBody, limit: limit}
}

// Kind reports how the response is carried. The zero format reports 0, which is
// neither kind.
func (f ResponseFormat) Kind() ResponseKind { return f.kind }

// Field reports the form field's name, or "" for a JSON body.
func (f ResponseFormat) Field() string { return f.field }

// Limit reports the largest body accepted, in bytes.
func (f ResponseFormat) Limit() int64 { return f.limit }

// ContactResolver returns the address the enrolment path and an operator reset
// send a user's messages to — the emailed code and the notifications — from
// the user's loaded details.
//
// The default is UsernameAsAddress: where usernames are email addresses, which
// is the convention magic links already rely on, nothing needs configuring. A
// consumer whose usernames are not addresses supplies their own, reading
// whatever field of their own records holds the address. The library does not
// interpret the details beyond the default.
//
// An error refuses the step that needed the address. The address is never
// written to a log.
type ContactResolver func(ctx context.Context, details *identity.Details) (string, error)

// LabelResolver returns the account label a provisioning URI carries, which an
// authenticator app shows beside the issuer, from the user's loaded details.
// It is never taken from the request.
//
// The default is UsernameAsAddress. A consumer replaces it, for instance with
// one returning the display email held elsewhere in their records.
type LabelResolver func(ctx context.Context, details *identity.Details) (string, error)

// UsernameAsAddress is the default ContactResolver and LabelResolver: the
// user's username, unchanged — never trimmed, case-folded or parsed.
//
// An empty username, or no details at all, is an error rather than an empty
// address. A username containing ':' is returned as it is, and TOTP then
// refuses it as an account label when an enrolment begins, storing nothing; a
// deployment whose usernames may contain ':' supplies its own LabelResolver.
func UsernameAsAddress(_ context.Context, details *identity.Details) (string, error) {
	if details == nil || details.Username == "" {
		return "", errors.New("mfa: the user has no username to use as an address")
	}

	return details.Username, nil
}

var (
	_ ContactResolver = UsernameAsAddress
	_ LabelResolver   = UsernameAsAddress
)
