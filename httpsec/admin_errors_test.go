package httpsec

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/ratelimit"
)

func TestStatusForAdminErrors(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, status int, ok bool)
	}

	is := func(want int) func(t *testing.T, status int, ok bool) {
		return func(t *testing.T, status int, ok bool) {
			t.Helper()
			assert.True(t, ok, "the lookup must recognise the error")
			assert.Equal(t, want, status)
		}
	}

	cases := []testCase{
		{name: "not found", err: admin.ErrNotFound, assert: is(http.StatusNotFound)},
		{name: "escalation", err: admin.ErrEscalation, assert: is(http.StatusForbidden)},
		{name: "escalation with its rule", err: admin.EscalationError{Rule: admin.RuleSelf}, assert: is(http.StatusForbidden)},
		{name: "last holder", err: admin.ErrLastHolder, assert: is(http.StatusConflict)},
		{name: "last super holder", err: admin.LastSuperHolderError(), assert: is(http.StatusConflict)},
		{name: "still assigned", err: admin.ErrStillAssigned, assert: is(http.StatusConflict)},
		{name: "already exists", err: admin.ErrAlreadyExists, assert: is(http.StatusConflict)},
		{name: "already exists naming the field", err: admin.AlreadyExistsError{Field: "username"}, assert: is(http.StatusConflict)},
		{name: "stale update", err: admin.ErrStaleUpdate, assert: is(http.StatusPreconditionFailed)},
		{name: "invalid input", err: admin.ErrInvalidInput, assert: is(http.StatusUnprocessableEntity)},
		{name: "no actor", err: admin.ErrNoActor, assert: is(http.StatusUnauthorized)},
		{name: "sessions not revoked", err: admin.ErrSessionsNotRevoked, assert: is(http.StatusInternalServerError)},
		{name: "precondition required", err: ErrAdminPreconditionRequired, assert: is(http.StatusPreconditionRequired)},
		{name: "field refused", err: ErrAdminFieldRefused, assert: is(http.StatusUnprocessableEntity)},
		{name: "malformed", err: ErrAdminMalformed, assert: is(http.StatusBadRequest)},
		{name: "body too large", err: ErrAdminBodyTooLarge, assert: is(http.StatusRequestEntityTooLarge)},
		{name: "media type", err: ErrAdminMediaType, assert: is(http.StatusUnsupportedMediaType)},
		{name: "list budget bare sentinel", err: ErrAdminListThrottled, assert: is(http.StatusTooManyRequests)},
		{name: "list limiter unavailable", err: ErrAdminListUnavailable, assert: is(http.StatusServiceUnavailable)},
		{name: "list limiter unavailable, wrapped", err: fmt.Errorf("list: %w", ErrAdminListUnavailable), assert: is(http.StatusServiceUnavailable)},
		{name: "list budget with its window", err: newAdminListThrottled(time.Minute), assert: is(http.StatusTooManyRequests)},
		{
			name:   "list budget also wrapping the general throttle is 429, not 401",
			err:    fmt.Errorf("list: %w", errors.Join(ErrAdminListThrottled, ratelimit.ErrThrottled)),
			assert: is(http.StatusTooManyRequests),
		},
		{
			name:   "wrapped admin reason keeps its status",
			err:    fmt.Errorf("update user: %w", admin.ErrStaleUpdate),
			assert: is(http.StatusPreconditionFailed),
		},
		{
			name:   "general throttle stays 401",
			err:    ratelimit.ErrThrottled,
			assert: is(http.StatusUnauthorized),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			status, ok := LookupStatus(tc.err)
			tc.assert(t, status, ok)
		})
	}
}

func TestAdminRetryAfter(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, value string, ok bool)
	}

	cases := []testCase{
		{
			name: "window in whole seconds",
			err:  newAdminListThrottled(time.Minute),
			assert: func(t *testing.T, value string, ok bool) {
				require.True(t, ok)
				assert.Equal(t, "60", value)
			},
		},
		{
			name: "fraction rounds up",
			err:  fmt.Errorf("list: %w", newAdminListThrottled(1500*time.Millisecond)),
			assert: func(t *testing.T, value string, ok bool) {
				require.True(t, ok)
				assert.Equal(t, "2", value)
			},
		},
		{
			name: "zero window says one second",
			err:  newAdminListThrottled(0),
			assert: func(t *testing.T, value string, ok bool) {
				require.True(t, ok)
				assert.Equal(t, "1", value)
			},
		},
		{
			name: "bare sentinel carries no window",
			err:  ErrAdminListThrottled,
			assert: func(t *testing.T, value string, ok bool) {
				assert.False(t, ok)
				assert.Empty(t, value)
			},
		},
		{
			name: "general throttle carries none",
			err:  ratelimit.ErrThrottled,
			assert: func(t *testing.T, _ string, ok bool) {
				assert.False(t, ok)
			},
		},
		{
			name: "nil carries none",
			err:  nil,
			assert: func(t *testing.T, _ string, ok bool) {
				assert.False(t, ok)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			value, ok := adminRetryAfter(tc.err)
			tc.assert(t, value, ok)
		})
	}
}

// headerCapture records SetHeader; any other ResponseWriter method panics on
// the nil embedded interface, which the code under test must not call.
type headerCapture struct {
	ResponseWriter
	headers map[string]string
}

func (h *headerCapture) SetHeader(name, value string) { h.headers[name] = value }

func TestAnswerAdminListThrottled(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    error
		assert func(t *testing.T, headers map[string]string, in, out error)
	}

	cases := []testCase{
		{
			name: "spent budget sets Retry-After to the window",
			err:  newAdminListThrottled(90 * time.Second),
			assert: func(t *testing.T, headers map[string]string, in, out error) {
				assert.Equal(t, map[string]string{"Retry-After": "90"}, headers)
				assert.Equal(t, in, out)
			},
		},
		{
			name: "another refusal sets nothing",
			err:  ratelimit.ErrThrottled,
			assert: func(t *testing.T, headers map[string]string, in, out error) {
				assert.Empty(t, headers)
				assert.Equal(t, in, out)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			w := &headerCapture{headers: map[string]string{}}
			out := answerAdminListThrottled(&Exchange{Writer: w}, tc.err)
			tc.assert(t, w.headers, tc.err, out)
		})
	}
}
