package httpsec_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/ratelimit"
)

// loginStartFrom is a GET starting a login with testOIDCProvider from source.
func loginStartFrom(ctx context.Context, source string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, httpsec.DefaultOIDCAuthorizePath+testOIDCProvider, nil)
	req.RemoteAddr = source + ":51000"

	return req
}

// startRefused asserts a login start was refused with the status given, setting
// no cookie and redirecting nowhere.
func startRefused(t *testing.T, out served, status int) {
	t.Helper()

	require.Error(t, out.err)
	assert.Equal(t, status, httpsec.StatusForError(out.err))
	assert.False(t, out.handlerRan)
	assert.Empty(t, out.rec.Header().Get("Location"))
	assert.Empty(t, out.rec.Header().Values("Set-Cookie"))
}

// TestOIDCLogin_OneSourceCannotFillTheDefaultFlowStore pins D2's default: one
// source starting logins as fast as it can, never completing them, gets 300
// starts a minute stored and every other start refused with 429 before a flow is
// stored, so it cannot fill the default memory flow store, and a login from
// another source still proceeds.
func TestOIDCLogin_OneSourceCannotFillTheDefaultFlowStore(t *testing.T) {
	t.Parallel()

	const (
		attacker = "198.51.100.7"
		starts   = oidc.DefaultMaxFlows
	)

	h := newOIDCHarness(t)
	h.chainOpts = append(h.chainOpts, httpsec.WithClock(clockwork.NewFakeClock()))
	c := h.chain(t)

	refused := 0
	for range starts {
		out := serve(t, c, loginStartFrom(t.Context(), attacker))
		if out.err == nil {
			require.Equal(t, http.StatusFound, out.rec.Code)

			continue
		}

		require.ErrorIs(t, out.err, httpsec.ErrOIDCThrottled)
		require.Equal(t, http.StatusTooManyRequests, httpsec.StatusForError(out.err))
		require.Empty(t, out.rec.Header().Values("Set-Cookie"), "a refused start sets no flow cookie")

		refused++
	}

	assert.GreaterOrEqual(t, refused, starts-300, "all but the first 300 starts in the minute are refused")

	other := serve(t, c, loginStartFrom(t.Context(), "203.0.113.50"))
	require.NoError(t, other.err, "another source's login proceeds")
	require.Equal(t, http.StatusFound, other.rec.Code)

	assert.Equal(t, starts-refused+1, h.liveFlows(t), "a refused start stores no flow")
}

// TestOIDCLogin_ConsumerLoginStartLimit pins D2's override and its failure
// modes: a consumer's limiter (WithOIDCLoginStartLimiter) replaces the default
// allowance, it guards the start whatever conveys the login, a limiter that
// cannot answer fails closed with 503, and a source that cannot be attributed is
// refused; none of them stores a flow.
func TestOIDCLogin_ConsumerLoginStartLimit(t *testing.T) {
	t.Parallel()

	const source = "198.51.100.9"

	perMinute := func(n int) func(t *testing.T) ratelimit.Limiter {
		return func(t *testing.T) ratelimit.Limiter {
			l, err := ratelimit.NewMemoryLimiter(n, time.Minute)
			require.NoError(t, err)

			return l
		}
	}

	type testCase struct {
		name    string
		limiter func(t *testing.T) ratelimit.Limiter

		// conveyed builds the chain with a consumer's CallbackSuccess, which
		// has no handoff, and so no redemption guard.
		conveyed bool

		assert func(t *testing.T, h *oidcHarness, c *httpsec.Chain)
	}

	// twentyThenRefused asserts a source gets 20 starts, and its 21st is refused
	// with 429, storing no flow.
	twentyThenRefused := func(t *testing.T, h *oidcHarness, c *httpsec.Chain) {
		t.Helper()

		for i := range 20 {
			out := serve(t, c, loginStartFrom(t.Context(), source))
			require.NoError(t, out.err, "start %d", i+1)
			require.Equal(t, http.StatusFound, out.rec.Code)
		}

		out := serve(t, c, loginStartFrom(t.Context(), source))
		require.ErrorIs(t, out.err, httpsec.ErrOIDCThrottled)
		startRefused(t, out, http.StatusTooManyRequests)
		assert.Equal(t, 20, h.liveFlows(t), "the refused start stored no flow")
	}

	cases := []testCase{
		{
			name:    "a consumer limit of 20 a minute refuses the 21st start",
			limiter: perMinute(20),
			assert:  twentyThenRefused,
		},
		{
			name:     "the guard holds when a consumer's CallbackSuccess conveys the login",
			limiter:  perMinute(20),
			conveyed: true,
			assert:   twentyThenRefused,
		},
		{
			name: "a limiter that cannot answer fails closed with 503 and stores no flow",
			limiter: func(t *testing.T) ratelimit.Limiter {
				l := newMockLimiter(gomock.NewController(t))
				l.EXPECT().Exceeded(gomock.Any(), gomock.Any()).
					Return(true, errors.New("oidc_login_start_test: the limiter is down")).AnyTimes()

				return l
			},
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain) {
				out := serve(t, c, loginStartFrom(t.Context(), source))
				require.ErrorIs(t, out.err, httpsec.ErrOIDCLoginStartUnavailable)
				startRefused(t, out, http.StatusServiceUnavailable)
				assert.Zero(t, h.liveFlows(t))
				assert.Contains(t, h.logs.String(), "flow=oidc.login-start")
			},
		},
		{
			name:    "a source that cannot be attributed is refused and stores no flow",
			limiter: perMinute(20),
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain) {
				req := loginStartFrom(t.Context(), source)
				req.RemoteAddr = "not-an-address"

				out := serve(t, c, req)
				require.ErrorIs(t, out.err, httpsec.ErrOIDCThrottled)
				startRefused(t, out, http.StatusTooManyRequests)
				assert.Zero(t, h.liveFlows(t))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newOIDCHarness(t)
			opts := []httpsec.OIDCOption{httpsec.WithOIDCLoginStartLimiter(tc.limiter(t))}

			var c *httpsec.Chain
			if tc.conveyed {
				c = h.conveyedChain(t, func(ex *httpsec.Exchange, _ oidc.CallbackResult, _ string) error {
					ex.Writer.WriteHeader(http.StatusNoContent)

					return nil
				}, opts...)
			} else {
				c = h.chain(t, opts...)
			}

			tc.assert(t, h, c)
		})
	}
}
