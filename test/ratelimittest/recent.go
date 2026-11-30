package ratelimittest

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/ratelimit"
)

// recentCases are the single-instance scenarios of the two answers every
// limiter gives about itself: the policy it was built with, and whether a key
// has a failure counted in its window, however far below the limit.
func recentCases() []testCase {
	return []testCase{
		{
			name: "policy is the limit and window it was built with", limit: 7, window: 90 * time.Second,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				limit, window := l.Policy()
				assert.Equal(t, 7, limit, "Policy limit")
				assert.Equal(t, 90*time.Second, window, "Policy window")
			},
		},
		{
			name: "no failures is no recent failure", limit: 3, window: time.Minute,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				requireRecent(t, l, "k", false)
			},
		},
		{
			name: "one failure below the limit is a recent failure", limit: 3, window: time.Minute,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				record(t, l, "k", 1)
				requireExceeded(t, l, "k", false)
				requireRecent(t, l, "k", true)
			},
		},
		{
			name: "another key's failure is no recent failure of this key", limit: 3, window: time.Minute,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				record(t, l, "a", 1)
				requireRecent(t, l, "b", false)
			},
		},
		{
			name: "a failure one window old is no recent failure", limit: 3, window: time.Minute,
			assert: func(t *testing.T, h Harness, l ratelimit.Limiter) {
				record(t, l, "k", 1)
				h.Advance(time.Minute - time.Microsecond)
				requireRecent(t, l, "k", true)
				h.Advance(time.Microsecond)
				requireRecent(t, l, "k", false)
			},
		},
		{
			name: "asking about recent failures records nothing", limit: 1, window: time.Minute,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				for range 3 {
					requireRecent(t, l, "k", false)
				}
				requireExceeded(t, l, "k", false)
			},
		},
		{
			name: "ended context: HasRecentFailures returns true and an error", limit: 3, window: time.Minute,
			assert: func(t *testing.T, _ Harness, l ratelimit.Limiter) {
				has, err := l.HasRecentFailures(endedContext(t), "k")
				require.Error(t, err)
				assert.True(t, has, "a key that could not be checked must read as having failures")
			},
		},
	}
}

// requireRecent asserts the limiter's recent-failure answer for key, without
// an error.
func requireRecent(t *testing.T, l ratelimit.Limiter, key string, want bool) {
	t.Helper()

	got, err := l.HasRecentFailures(t.Context(), key)
	require.NoError(t, err)
	require.Equal(t, want, got, "HasRecentFailures(%q)", key)
}
