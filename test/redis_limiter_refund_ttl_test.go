package test

import (
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/ratelimit/redisstore"
)

// TestRedisLimiter_RefundAcrossWindowsKeepsKeyLifetime: a shorter-window
// instance records, a longer-window one charges and refunds, so the refund
// removes the member carrying the longer window and the survivor is rewritten
// to carry it. The rewrite must never empty the sorted set, because Redis
// deletes an empty aggregate and the re-created key has no lifetime: it would
// then never expire.
func TestRedisLimiter_RefundAcrossWindowsKeepsKeyLifetime(t *testing.T) {
	t.Parallel()

	for _, image := range redisServerImages {
		t.Run(image, func(t *testing.T) {
			t.Parallel()

			const ns = "refund-lifetime"
			client := RunTestRedis(t, WithTestRedisImage(image)).Client
			clk := clockwork.NewFakeClockAt(time.Unix(1_700_000_000, 0))
			short := newTestRedisLimiter(t, client, ns, 3, time.Minute, redisstore.WithClock(clk))
			long := newTestRedisLimiter(t, client, ns, 3, 3*time.Minute, redisstore.WithClock(clk))

			require.NoError(t, short.RecordFailure(t.Context(), "k"))
			clk.Advance(time.Millisecond)
			receipt, exceeded, err := long.Charge(t.Context(), "k")
			require.NoError(t, err)
			require.False(t, exceeded)
			require.NoError(t, long.Refund(t.Context(), receipt))

			n, err := client.ZCard(t.Context(), storedKey(ns, "k")).Result()
			require.NoError(t, err)
			require.EqualValues(t, 1, n, "the refund did not leave exactly the shorter-window failure")
			ttl := client.PTTL(t.Context(), storedKey(ns, "k")).Val()
			assert.Greater(t, ttl, time.Duration(0), "the refund left the key without a lifetime (PTTL %v)", ttl)
		})
	}
}
