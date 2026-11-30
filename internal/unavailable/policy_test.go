package unavailable_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/ratelimit"
)

// TestWrap_PolicyWhileBackendDown pins that the decorator reports the limit and
// window it was built with while its backend fails and its breaker is open, in
// every mode: the chain sizes an aggregate and a Retry-After from the answer, so
// an outage must not turn it into zeros or an error.
func TestWrap_PolicyWhileBackendDown(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		mode   ratelimit.UnavailableMode
		assert func(t *testing.T, limit int, window time.Duration)
	}

	builtWith := func(t *testing.T, limit int, window time.Duration) {
		t.Helper()
		assert.Equal(t, testLimit, limit, "the limit the decorator was built with")
		assert.Equal(t, testWindow, window, "the window the decorator was built with")
	}

	cases := []testCase{
		{name: "refuse mode", mode: ratelimit.UnavailableRefuse, assert: builtWith},
		{name: "fall-back mode", mode: ratelimit.UnavailableFallbackToLocal, assert: builtWith},
		{name: "allow mode", mode: ratelimit.UnavailableAllow, assert: builtWith},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, tc.mode)
			h.openBreaker(t)
			h.down()

			limit, window := h.limiter.Policy()
			tc.assert(t, limit, window)
		})
	}
}
