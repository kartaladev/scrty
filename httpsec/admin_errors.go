package httpsec

import (
	"errors"
	"time"

	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/ratelimit"
)

// The refusals the administration endpoints raise for the shape of a request,
// as opposed to the administration service's own reasons (the admin package's
// Err values). Each has a row in the status table, so an error wrapping one
// answers as its row says (StatusForError), and a consumer's error handler or
// the prblmsec module recognises it with errors.Is. Their text is fixed and
// names no user, header value or field value.
var (
	// ErrAdminPreconditionRequired reports an administration write to an
	// existing record sent without the If-Match precondition it needs. It
	// answers 428.
	ErrAdminPreconditionRequired = errors.New("httpsec: the administration write needs an If-Match precondition")

	// ErrAdminFieldRefused reports an administration write that names a field
	// the endpoint does not accept, such as a server-owned one. It answers 422,
	// as admin.ErrInvalidInput does.
	ErrAdminFieldRefused = errors.New("httpsec: the administration request names a field the endpoint refuses")

	// ErrAdminMalformed reports an administration request whose body is not a
	// JSON object, or whose If-Match header is not a valid entity tag. It
	// answers 400.
	ErrAdminMalformed = errors.New("httpsec: the administration request is malformed")

	// ErrAdminBodyTooLarge reports an administration request body over the size
	// the endpoint reads. It answers 413.
	ErrAdminBodyTooLarge = errors.New("httpsec: the administration request body is too large")

	// ErrAdminMediaType reports an administration request body whose media type
	// is not JSON. It answers 415.
	ErrAdminMediaType = errors.New("httpsec: the administration request body is not JSON")

	// ErrAdminListThrottled reports a spent per-administrator list budget. It
	// answers 429, and the chain sets Retry-After to the budget's window. The
	// error that carries the window also matches ratelimit.ErrThrottled, which
	// answers 401 elsewhere: this row stands first, so a spent budget is never
	// an authentication refusal.
	ErrAdminListThrottled = errors.New(textAdminListThrottled)

	// ErrAdminListUnavailable reports a list budget the limiter could not
	// decide: the charger returned an error. The listing fails closed and
	// answers 503, and the charger's own error, which may name a host or a
	// key, is logged and never carried. It is the administration's own
	// sentinel: it matches no other feature's.
	ErrAdminListUnavailable = errors.New("httpsec: the administrator's list budget could not be decided")
)

// adminListThrottledError is a spent list budget together with the window
// after which it may be tried again. It matches ErrAdminListThrottled, and
// also ratelimit.ErrThrottled, so code that treats every throttle alike still
// does; the status table's order makes the first the one that decides.
type adminListThrottledError struct {
	window time.Duration
}

// newAdminListThrottled returns the refusal for a spent list budget whose
// window is window.
func newAdminListThrottled(window time.Duration) error {
	return adminListThrottledError{window: window}
}

// textAdminListThrottled is the fixed text of ErrAdminListThrottled and of the
// error that carries the window: it names no administrator.
const textAdminListThrottled = "httpsec: the administrator's list budget is spent"

// Error returns fixed text: it names no administrator.
func (adminListThrottledError) Error() string { return textAdminListThrottled }

// Unwrap returns the sentinels the error matches.
func (adminListThrottledError) Unwrap() []error {
	return []error{ErrAdminListThrottled, ratelimit.ErrThrottled}
}

// adminRetryAfter is the Retry-After value err asks for, in whole seconds
// (retryAfterSeconds): the window of the first adminListThrottledError in its
// chain. It reports false when err carries none, or when the chain walk gives
// up, so no header is set on a guess.
func adminRetryAfter(err error) (string, bool) {
	var buf [walkBuffer]error

	chain, abort := errwalk.FlattenInto(buf[:], err)
	if abort != nil {
		return "", false
	}

	throttled, found, abort := errwalk.As[adminListThrottledError](chain)
	if abort != nil || !found {
		return "", false
	}

	return retryAfterSeconds(throttled.window), true
}

// answerAdminListThrottled sets Retry-After on a spent list budget before it
// leaves the chain, so whatever renders it, the default handler, a consumer's
// or a problem document, keeps the hint. Any other error is left alone. It
// returns err unchanged.
func answerAdminListThrottled(ex *Exchange, err error) error {
	if value, ok := adminRetryAfter(err); ok {
		ex.Writer.SetHeader("Retry-After", value)
	}

	return err
}
