package httpsec_test

import (
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/ratelimit"
)

// namespaceKeyedFactory is a rate-limiter factory over storage the whole
// process shares, the way the PostgreSQL and Redis factories are: a limiter is
// identified by its namespace, so a second request for a namespace counts in
// the same place as the first. Its limiters count on clk.
func namespaceKeyedFactory(t *testing.T, clk clockwork.Clock) ratelimit.LimiterFactory {
	t.Helper()

	var (
		mu           sync.Mutex
		built        = map[string]ratelimit.Limiter{}
		backing      = ratelimit.MemoryLimiterFactory(ratelimit.WithMemoryLimiterLogger(slog.New(slog.DiscardHandler)), ratelimit.WithMemoryLimiterClock(clk))
		f            = NewMockLimiterFactory(gomock.NewController(t))
		anyNamespace = gomock.Any()
	)

	f.EXPECT().NewLimiter(anyNamespace, gomock.Any(), gomock.Any()).AnyTimes().
		DoAndReturn(func(namespace string, limit int, window time.Duration) (ratelimit.Limiter, error) {
			mu.Lock()
			defer mu.Unlock()

			if l, ok := built[namespace]; ok {
				return l, nil
			}

			l, err := backing.NewLimiter(namespace, limit, window)
			if err != nil {
				return nil, err
			}

			built[namespace] = l

			return l, nil
		})

	return f
}

// TestTwoChainsShareLimiterFactory settles the question design D12 leaves
// open: two chains built from one rate-limiter factory, as an application
// chain and an administration chain on an internal listener may be. Source A
// is throttled on the first chain after its allowance of failed API keys; the
// same source on the second chain is then either counted afresh (each chain
// has its own per-source counters) or throttled at once (the counters merge).
//
// The namespaces a chain asks its factory for are fixed ("api-key", ...), and
// the chain adds nothing of its own to tell two chains apart, so what a
// namespace means is the factory's: the in-memory factory builds a limiter of
// its own for every request, and a factory over shared storage hands out the
// storage's single counter.
func TestTwoChainsShareLimiterFactory(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		factory func(t *testing.T, clk clockwork.Clock) ratelimit.LimiterFactory

		// assert judges what the two chains did: whether the first throttled
		// the source after its allowance, and whether the second let the same
		// source's first attempt through to the key store.
		assert func(t *testing.T, firstThrottled, secondCounted bool)
	}

	cases := []testCase{
		{
			name: "the in-memory factory gives every chain counters of its own",
			factory: func(_ *testing.T, clk clockwork.Clock) ratelimit.LimiterFactory {
				return ratelimit.MemoryLimiterFactory(
					ratelimit.WithMemoryLimiterLogger(slog.New(slog.DiscardHandler)), ratelimit.WithMemoryLimiterClock(clk))
			},
			assert: func(t *testing.T, firstThrottled, secondCounted bool) {
				assert.True(t, firstThrottled, "the first chain throttles the 21st failure of the source")
				assert.True(t, secondCounted, "the second chain counts the source afresh")
			},
		},
		{
			// A one-off run against sqlstore.NewLimiterFactory agreed with this
			// row; the double models how that factory keys its namespaces, one
			// counter per namespace in storage the chains share.
			name:    "a factory over shared storage merges the counters of the chains",
			factory: namespaceKeyedFactory,
			assert: func(t *testing.T, firstThrottled, secondCounted bool) {
				assert.True(t, firstThrottled, "the first chain throttles the 21st failure of the source")
				assert.False(t, secondCounted, "the second chain meets the failures the first one counted")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAPIKeyHarness(t)

			// A clock that never moves keeps the 21 attempts in one window: a
			// minute boundary cannot fall between the first chain's failures
			// and the second chain's attempt.
			clk := clockwork.NewFakeClock()
			f := tc.factory(t, clk)

			build := func() *httpsec.Chain {
				c, err := httpsec.New(
					httpsec.WithClock(clk),
					httpsec.WithRateLimiterFactory(f),
					httpsec.WithLogger(slog.New(slog.DiscardHandler)),
					httpsec.EnableAPIKey(h.keys),
				)
				require.NoError(t, err)

				return c
			}

			first, second := build(), build()

			for range 20 {
				require.True(t, presentUnknownKey(t, h, first, apiKeySource),
					"the first chain allows 20 failures a minute from one source")
			}

			firstThrottled := !presentUnknownKey(t, h, first, apiKeySource)
			secondCounted := presentUnknownKey(t, h, second, apiKeySource)

			tc.assert(t, firstThrottled, secondCounted)
		})
	}
}
