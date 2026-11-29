package redisstore_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/ratelimit"
	"github.com/kartaladev/scrty/ratelimit/redisstore"
)

func TestNewLimiter(t *testing.T) {
	t.Parallel()

	var nilClient *redis.Client
	var nilCluster *redis.ClusterClient
	var nilRing *redis.Ring
	var nilFake *clockwork.FakeClock

	type testCase struct {
		name      string
		client    func(t *testing.T) redis.UniversalClient // nil means a recording client
		namespace string
		limit     int
		window    time.Duration
		opts      []redisstore.Option
		assert    func(t *testing.T, l *redisstore.Limiter, err error)
	}

	refused := func(want string) func(t *testing.T, l *redisstore.Limiter, err error) {
		return func(t *testing.T, l *redisstore.Limiter, err error) {
			require.ErrorIs(t, err, ratelimit.ErrConfig)
			assert.Contains(t, err.Error(), want)
			assert.Nil(t, l)
		}
	}
	accepted := func(t *testing.T, l *redisstore.Limiter, err error) {
		require.NoError(t, err)
		assert.NotNil(t, l)
	}

	cases := []testCase{
		{name: "defaults accepted", namespace: "api-key", limit: 5, window: time.Minute, assert: accepted},
		{
			name: "a nil option among valid ones is skipped", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithKeyPrefix("app:rl:"), nil, redisstore.WithLogger(quietLogger())},
			assert: accepted,
		},
		{
			name: "every option accepted", namespace: "api-key", limit: 5, window: time.Minute,
			opts: []redisstore.Option{
				redisstore.WithKeyPrefix("app:rl:"),
				redisstore.WithClock(clockwork.NewFakeClock()),
				redisstore.WithOnUnavailable(ratelimit.UnavailableFallbackToLocal),
				redisstore.WithOperationTimeout(time.Second),
				redisstore.WithProbeInterval(5 * time.Second),
				redisstore.WithUnavailableLogInterval(10 * time.Second),
				redisstore.WithLogger(quietLogger()),
			},
			assert: accepted,
		},
		{
			name:      "cluster client reading from the primary accepted",
			client:    clusterClient(nil),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: accepted,
		},
		{
			// A lagging replica undercounts, so a limit read there is not
			// the limit.
			name:      "cluster client reading from replicas (ReadOnly)",
			client:    clusterClient(func(o *redis.ClusterOptions) { o.ReadOnly = true }),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("ReadOnly"),
		},
		{
			name:      "cluster client routing reads by latency (RouteByLatency)",
			client:    clusterClient(func(o *redis.ClusterOptions) { o.RouteByLatency = true }),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("RouteByLatency"),
		},
		{
			name:      "cluster client routing reads at random (RouteRandomly)",
			client:    clusterClient(func(o *redis.ClusterOptions) { o.RouteRandomly = true }),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("RouteRandomly"),
		},
		{
			name:      "ring client accepted",
			client:    ringClient(nil),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: accepted,
		},
		{
			// go-redis reads past a context's deadline without it, so
			// neither the operation timeout nor a caller's deadline would
			// bound a call to a server that hangs.
			name:      "client without ContextTimeoutEnabled",
			client:    plainClient(noClientContextTimeout),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("ContextTimeoutEnabled"),
		},
		{
			name:      "cluster client without ContextTimeoutEnabled",
			client:    clusterClient(noClusterContextTimeout),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("ContextTimeoutEnabled"),
		},
		{
			name:      "ring client without ContextTimeoutEnabled",
			client:    ringClient(noRingContextTimeout),
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("ContextTimeoutEnabled"),
		},
		{
			name:      "nil client",
			client:    func(*testing.T) redis.UniversalClient { return nil },
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("client"),
		},
		{
			name:      "typed nil client",
			client:    func(*testing.T) redis.UniversalClient { return nilClient },
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("client"),
		},
		{
			name:      "typed nil cluster client",
			client:    func(*testing.T) redis.UniversalClient { return nilCluster },
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("client"),
		},
		{
			name:      "typed nil ring client",
			client:    func(*testing.T) redis.UniversalClient { return nilRing },
			namespace: "api-key", limit: 5, window: time.Minute,
			assert: refused("client"),
		},
		{name: "empty namespace", namespace: "", limit: 5, window: time.Minute, assert: refused("namespace")},
		{
			// "a:b" with key "c" and "a" with key "b:c" would share one bucket.
			name: "namespace containing the separator", namespace: "api:key", limit: 5, window: time.Minute,
			assert: refused("namespace"),
		},
		{name: "zero limit", namespace: "api-key", limit: 0, window: time.Minute, assert: refused("limit")},
		{name: "negative limit", namespace: "api-key", limit: -1, window: time.Minute, assert: refused("limit")},
		{name: "zero window", namespace: "api-key", limit: 5, window: 0, assert: refused("window")},
		{name: "negative window", namespace: "api-key", limit: 5, window: -time.Second, assert: refused("window")},
		{
			name: "window below the stored microsecond", namespace: "api-key", limit: 5, window: 500 * time.Nanosecond,
			assert: refused("microsecond"),
		},
		{
			name: "empty prefix", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithKeyPrefix("")},
			assert: refused("prefix"),
		},
		{
			name: "nil clock", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithClock(nil)},
			assert: refused("clock"),
		},
		{
			name: "typed nil clock", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithClock(nilFake)},
			assert: refused("clock"),
		},
		{
			name: "unknown unavailable mode", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithOnUnavailable(ratelimit.UnavailableMode(99))},
			assert: refused("mode"),
		},
		{
			name: "zero operation timeout", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithOperationTimeout(0)},
			assert: refused("timeout"),
		},
		{
			name: "negative probe interval", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithProbeInterval(-time.Second)},
			assert: refused("probe interval"),
		},
		{
			name: "nil logger", namespace: "api-key", limit: 5, window: time.Minute,
			opts:   []redisstore.Option{redisstore.WithLogger(nil)},
			assert: refused("logger"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var client redis.UniversalClient
			var rec *recorder
			if tc.client != nil {
				client = tc.client(t)
			} else {
				client, rec = recordingClient(t, int64(0))
			}

			l, err := redisstore.NewLimiter(client, tc.namespace, tc.limit, tc.window, tc.opts...)
			tc.assert(t, l, err)

			if rec != nil {
				assert.Empty(t, rec.commands(), "construction sent a command")
				assert.Zero(t, rec.dialled(), "construction dialled the server")
			}
		})
	}
}

func TestStorageKey(t *testing.T) {
	t.Parallel()

	const prefix, ns = redisstore.DefaultKeyPrefix, "ns"

	type testCase struct {
		name   string
		key    string
		assert func(t *testing.T, stored string)
	}

	hashed := func(t *testing.T, stored string) {
		t.Helper()
		digest, ok := strings.CutPrefix(stored, prefix+ns+":sha256:")
		require.True(t, ok, "stored as %q, not hashed", stored)
		_, err := hex.DecodeString(digest)
		require.NoError(t, err)
		assert.Len(t, digest, 64)
	}

	cases := []testCase{
		{
			name: "short key stored as given",
			key:  "203.0.113.7",
			assert: func(t *testing.T, stored string) {
				assert.Equal(t, "scrty:ratelimit:ns:203.0.113.7", stored)
			},
		},
		{
			name: "key of exactly 512 bytes stored as given",
			key:  strings.Repeat("k", redisstore.MaxRawKeyLen),
			assert: func(t *testing.T, stored string) {
				assert.Equal(t, prefix+ns+":"+strings.Repeat("k", 512), stored)
			},
		},
		{name: "key of 513 bytes hashed", key: strings.Repeat("k", 513), assert: hashed},
		{
			name: "two different 600-byte keys do not collide",
			key:  strings.Repeat("a", 599) + "1",
			assert: func(t *testing.T, stored string) {
				hashed(t, stored)
				other := redisstore.StorageKey(prefix, ns, strings.Repeat("a", 599)+"2")
				hashed(t, other)
				assert.NotEqual(t, stored, other)
			},
		},
		{
			// A short key spelled like a hashed one must not land in the
			// bucket of the long key whose digest it spells.
			name: "a short key spelled like a hashed key does not collide with it",
			key:  strings.Repeat("y", 600),
			assert: func(t *testing.T, stored string) {
				hashed(t, stored)
				spelled := strings.TrimPrefix(stored, prefix+ns+":")
				assert.NotEqual(t, stored, redisstore.StorageKey(prefix, ns, spelled))
			},
		},
		{
			// The overlap WithKeyPrefix documents: a prefix nested inside
			// another shares buckets with it, which is why its godoc forbids
			// one prefix beginning with another.
			name: "a nested prefix shares a bucket with its parent",
			key:  "x",
			assert: func(t *testing.T, stored string) {
				assert.Equal(t, redisstore.StorageKey(prefix, "staging", "ns:x"),
					redisstore.StorageKey(prefix+"staging:", ns, "x"))
				assert.Equal(t, prefix+ns+":x", stored)
			},
		},
		{
			name: "a hashed key is the same on every call",
			key:  strings.Repeat("z", 600),
			assert: func(t *testing.T, stored string) {
				assert.Equal(t, stored, redisstore.StorageKey(prefix, ns, strings.Repeat("z", 600)))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, redisstore.StorageKey(prefix, ns, tc.key))
		})
	}
}

// TestLimiter_ScriptCalls pins what each call sends, without a server:
// one declared key, and the arguments the scripts read. In server-clock mode
// the "now" argument is empty, so the stamp comes from the server's TIME and
// no host clock is read: a replica whose host clock runs fast cannot write a
// stamp that others count for longer.
func TestLimiter_ScriptCalls(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_700_000_000, 123_456_000)

	type testCase struct {
		name   string
		reply  int64
		opts   []redisstore.Option
		call   func(t *testing.T, l *redisstore.Limiter) (exceeded bool, err error)
		assert func(t *testing.T, cmds [][]any, exceeded bool, err error)
	}

	record := func(t *testing.T, l *redisstore.Limiter) (bool, error) {
		require.NoError(t, l.RecordFailure(t.Context(), "k"))
		return false, l.RecordFailure(t.Context(), "k")
	}
	check := func(t *testing.T, l *redisstore.Limiter) (bool, error) {
		return l.Exceeded(t.Context(), "k")
	}
	// script returns the command name, the declared keys and the arguments.
	script := func(t *testing.T, cmds [][]any, i int) (string, []any, []any) {
		t.Helper()
		require.Greater(t, len(cmds), i, "command %d was never sent", i)
		cmd := cmds[i]
		require.GreaterOrEqual(t, len(cmd), 3)
		n, ok := cmd[2].(int)
		require.True(t, ok, "numkeys %v", cmd[2])
		return strings.ToLower(cmd[0].(string)), cmd[3 : 3+n], cmd[3+n:]
	}
	const key = "scrty:ratelimit:api-key:k"

	cases := []testCase{
		{
			name: "record, server clock", reply: 1, call: record,
			assert: func(t *testing.T, cmds [][]any, _ bool, err error) {
				require.NoError(t, err)
				require.Len(t, cmds, 2)
				name, keys, args := script(t, cmds, 0)
				assert.Equal(t, "evalsha", name)
				assert.Equal(t, []any{key}, keys)
				require.Len(t, args, 4)
				assert.Equal(t, "", args[0], "the host clock was sent instead of the server's TIME")
				assert.Equal(t, "60000000", args[1], "window in microseconds")
				assert.Equal(t, "3", args[2], "limit")
				_, _, again := script(t, cmds, 1)
				assert.Len(t, args[3], 16, "member suffix")
				assert.NotEqual(t, args[3], again[3], "two records shared one member suffix")
			},
		},
		{
			name: "record, application clock", reply: 1, call: record,
			opts: []redisstore.Option{redisstore.WithClock(clockwork.NewFakeClockAt(at))},
			assert: func(t *testing.T, cmds [][]any, _ bool, err error) {
				require.NoError(t, err)
				_, _, args := script(t, cmds, 0)
				assert.Equal(t, strconv.FormatInt(at.UnixMicro(), 10), args[0])
			},
		},
		{
			name: "check, server clock, read-only script", reply: 2, call: check,
			assert: func(t *testing.T, cmds [][]any, exceeded bool, err error) {
				require.NoError(t, err)
				assert.False(t, exceeded, "two of three is not exceeded")
				require.Len(t, cmds, 1)
				name, keys, args := script(t, cmds, 0)
				assert.Equal(t, "evalsha_ro", name)
				assert.Equal(t, []any{key}, keys)
				assert.Equal(t, []any{"", "60000000"}, args)
			},
		},
		{
			name: "check, application clock", reply: 3, call: check,
			opts: []redisstore.Option{redisstore.WithClock(clockwork.NewFakeClockAt(at))},
			assert: func(t *testing.T, cmds [][]any, exceeded bool, err error) {
				require.NoError(t, err)
				assert.True(t, exceeded, "three of three is exceeded")
				_, _, args := script(t, cmds, 0)
				assert.Equal(t, []any{strconv.FormatInt(at.UnixMicro(), 10), "60000000"}, args)
			},
		},
		{
			name: "check with a custom prefix", reply: 0, call: check,
			opts: []redisstore.Option{redisstore.WithKeyPrefix("app:")},
			assert: func(t *testing.T, cmds [][]any, _ bool, err error) {
				require.NoError(t, err)
				_, keys, _ := script(t, cmds, 0)
				assert.Equal(t, []any{"app:api-key:k"}, keys)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, rec := recordingClient(t, tc.reply)
			opts := append([]redisstore.Option{redisstore.WithLogger(quietLogger())}, tc.opts...)
			l, err := redisstore.NewLimiter(client, "api-key", 3, time.Minute, opts...)
			require.NoError(t, err)

			exceeded, err := tc.call(t, l)
			tc.assert(t, rec.commands(), exceeded, err)
		})
	}
}

// TestLimiter_HasRecentFailures pins what HasRecentFailures sends, and what it
// answers, without a server: the read-only window count Exceeded sends, where
// any failure in the window, however few, means true, and a server that cannot
// answer means true with an error.
func TestLimiter_HasRecentFailures(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_700_000_000, 123_456_000)

	type testCase struct {
		name   string
		reply  int64
		fail   error
		opts   []redisstore.Option
		ctx    func(ctx context.Context) context.Context // nil means identity
		assert func(t *testing.T, cmds [][]any, has bool, err error)
	}

	clean := func(t *testing.T, cmds [][]any, has bool, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.False(t, has)
		assert.Len(t, cmds, 1)
	}

	cases := []testCase{
		{name: "a clean key", reply: 0, assert: clean},
		{
			name: "one failure, below the limit", reply: 1,
			assert: func(t *testing.T, cmds [][]any, has bool, err error) {
				require.NoError(t, err)
				assert.True(t, has, "one failure in the window is a recent failure, however far below the limit")
				require.Len(t, cmds, 1)
			},
		},
		{
			name: "the read is the read-only window count, writing nothing", reply: 0,
			assert: func(t *testing.T, cmds [][]any, _ bool, err error) {
				require.NoError(t, err)
				require.Len(t, cmds, 1)
				assert.Equal(t, "evalsha_ro", strings.ToLower(cmds[0][0].(string)))
				assert.Equal(t, []any{"scrty:ratelimit:api-key:k"}, cmds[0][3:4])
				assert.Equal(t, []any{"", "60000000"}, cmds[0][4:])
			},
		},
		{
			name: "application clock", reply: 0,
			opts: []redisstore.Option{redisstore.WithClock(clockwork.NewFakeClockAt(at))},
			assert: func(t *testing.T, cmds [][]any, _ bool, err error) {
				require.NoError(t, err)
				require.Len(t, cmds, 1)
				assert.Equal(t, []any{strconv.FormatInt(at.UnixMicro(), 10), "60000000"}, cmds[0][4:])
			},
		},
		{
			name: "a server that fails the read answers true with an unavailable error", fail: errors.New("connection reset"),
			assert: func(t *testing.T, _ [][]any, has bool, err error) {
				require.ErrorIs(t, err, ratelimit.ErrBackendUnavailable)
				assert.True(t, has)
				assert.NotContains(t, err.Error(), "connection reset", "the server's text must not reach the caller")
			},
		},
		{
			name: "an ended context answers true with its error, sending nothing", reply: 0,
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()
				return cctx
			},
			assert: func(t *testing.T, cmds [][]any, has bool, err error) {
				require.ErrorIs(t, err, context.Canceled)
				assert.True(t, has)
				assert.Empty(t, cmds)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				client *redis.Client
				rec    *recorder
			)
			if tc.fail != nil {
				client, rec = failingClient(t, tc.fail)
			} else {
				client, rec = recordingClient(t, tc.reply)
			}
			opts := append([]redisstore.Option{redisstore.WithLogger(quietLogger())}, tc.opts...)
			l, err := redisstore.NewLimiter(client, "api-key", 3, time.Minute, opts...)
			require.NoError(t, err)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			var reporter ratelimit.Limiter = l

			has, err := reporter.HasRecentFailures(ctx, "k")
			tc.assert(t, rec.commands(), has, err)
		})
	}
}

// failingHook answers every command with err once the hooks it wraps have
// seen it, as a server that rejects the script would.
type failingHook struct{ err error }

func (failingHook) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h failingHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		_ = next(ctx, cmd)
		cmd.SetErr(h.err)

		return h.err
	}
}

func (failingHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// failingClient is recordingClient with every command failed with err. The
// failing hook is added first, which makes it the outermost: it runs the
// recorder, then replaces the answer.
func failingClient(t *testing.T, err error) (*redis.Client, *recorder) {
	t.Helper()

	rec := &recorder{}
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, ContextTimeoutEnabled: true})
	client.AddHook(failingHook{err: err})
	client.AddHook(rec)
	t.Cleanup(func() { _ = client.Close() })

	return client, rec
}

// TestLimiter_ChargeScripts pins what Charge and Refund send, without a
// server: one script call each, declaring the one key, with the arguments the
// scripts read, and the receipt Charge builds from the script's answer.
func TestLimiter_ChargeScripts(t *testing.T) {
	t.Parallel()

	at := time.Unix(1_700_000_000, 123_456_000)
	stampUS := at.UnixMicro()
	const key = "scrty:ratelimit:api-key:k"

	type outcome struct {
		receipt  ratelimit.Receipt
		exceeded bool
		err      error
	}

	errScript := errors.New("redis: the script failed")

	type testCase struct {
		name  string
		reply any
		// fail, when set, fails every command after the recorder has seen it.
		fail   error
		opts   []redisstore.Option
		call   func(t *testing.T, l *redisstore.Limiter, client *redis.Client) outcome
		assert func(t *testing.T, cmds [][]any, o outcome)
	}

	charge := func(t *testing.T, l *redisstore.Limiter, _ *redis.Client) outcome {
		r, exceeded, err := l.Charge(t.Context(), "k")
		return outcome{receipt: r, exceeded: exceeded, err: err}
	}
	refund := func(r ratelimit.Receipt) func(t *testing.T, l *redisstore.Limiter, client *redis.Client) outcome {
		return func(t *testing.T, l *redisstore.Limiter, _ *redis.Client) outcome {
			return outcome{err: l.Refund(t.Context(), r)}
		}
	}
	// script returns the command name, the declared keys and the arguments.
	script := func(t *testing.T, cmds [][]any) (string, []any, []any) {
		t.Helper()
		require.Len(t, cmds, 1)
		cmd := cmds[0]
		require.GreaterOrEqual(t, len(cmd), 3)
		n, ok := cmd[2].(int)
		require.True(t, ok, "numkeys %v", cmd[2])
		return strings.ToLower(cmd[0].(string)), cmd[3 : 3+n], cmd[3+n:]
	}

	cases := []testCase{
		{
			name: "charge, server clock: the script's stamp is the receipt's", reply: stampUS, call: charge,
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.NoError(t, o.err)
				assert.False(t, o.exceeded)
				assert.Equal(t, "k", o.receipt.Key())
				assert.True(t, time.UnixMicro(stampUS).Equal(o.receipt.Stamp()), "stamp %s", o.receipt.Stamp())
				name, keys, args := script(t, cmds)
				assert.Equal(t, "evalsha", name)
				assert.Equal(t, []any{key}, keys)
				require.Len(t, args, 4)
				assert.Equal(t, "", args[0], "the host clock was sent instead of the server's TIME")
				assert.Equal(t, "60000000", args[1], "window in microseconds")
				assert.Equal(t, "3", args[2], "limit")
				assert.Len(t, args[3], 16, "member suffix")
			},
		},
		{
			name: "charge, application clock", reply: stampUS, call: charge,
			opts: []redisstore.Option{redisstore.WithClock(clockwork.NewFakeClockAt(at))},
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.NoError(t, o.err)
				_, _, args := script(t, cmds)
				assert.Equal(t, strconv.FormatInt(stampUS, 10), args[0])
			},
		},
		{
			name: "a refused charge returns the zero receipt", reply: int64(-1), call: charge,
			assert: func(t *testing.T, _ [][]any, o outcome) {
				require.NoError(t, o.err)
				assert.True(t, o.exceeded)
				assert.Zero(t, o.receipt)
			},
		},
		{
			// The backend alone: the decorator refuses a failed charge on its own
			// account, so only this row sees the backend's own answer.
			name: "a charge whose script fails is refused and records nothing", fail: errScript,
			call: func(t *testing.T, _ *redisstore.Limiter, client *redis.Client) outcome {
				r, exceeded, err := redisstore.BackendCharge(t.Context(), client, "api-key", 3, time.Minute, "k")
				return outcome{receipt: r, exceeded: exceeded, err: err}
			},
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.ErrorIs(t, o.err, errScript)
				assert.True(t, o.exceeded, "a charge that could not be counted was accepted")
				assert.Zero(t, o.receipt)
				// The failed script is the only command sent: no retry, no fallback
				// and no other write could have added a member.
				name, keys, _ := script(t, cmds)
				assert.Equal(t, "evalsha", name)
				assert.Equal(t, []any{key}, keys)
			},
		},
		{
			name: "a limiter whose charge script fails refuses the charge as unavailable", fail: errScript, call: charge,
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.ErrorIs(t, o.err, ratelimit.ErrBackendUnavailable)
				assert.ErrorIs(t, o.err, errScript, "the cause is kept")
				assert.True(t, o.exceeded)
				assert.Zero(t, o.receipt)
				script(t, cmds) // exactly one command was sent
			},
		},
		{
			name: "refund, server clock: the receipt's stamp in microseconds", reply: int64(1),
			call: refund(ratelimit.NewReceipt("k", time.UnixMicro(stampUS))),
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.NoError(t, o.err)
				name, keys, args := script(t, cmds)
				assert.Equal(t, "evalsha", name)
				assert.Equal(t, []any{key}, keys)
				assert.Equal(t, []any{"", "60000000", strconv.FormatInt(stampUS, 10)}, args)
			},
		},
		{
			name: "refund, application clock", reply: int64(0),
			opts: []redisstore.Option{redisstore.WithClock(clockwork.NewFakeClockAt(at))},
			call: refund(ratelimit.NewReceipt("k", time.UnixMicro(stampUS))),
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.NoError(t, o.err, "a stamp no longer held is not an error")
				_, _, args := script(t, cmds)
				assert.Equal(t, strconv.FormatInt(stampUS, 10), args[0])
			},
		},
		{
			name: "refunding the zero receipt sends nothing", call: refund(ratelimit.Receipt{}),
			assert: func(t *testing.T, cmds [][]any, o outcome) {
				require.NoError(t, o.err)
				assert.Empty(t, cmds)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				client *redis.Client
				rec    *recorder
			)
			if tc.fail != nil {
				client, rec = failingClient(t, tc.fail)
			} else {
				client, rec = recordingClient(t, tc.reply)
			}
			opts := append([]redisstore.Option{redisstore.WithLogger(quietLogger())}, tc.opts...)
			l, err := redisstore.NewLimiter(client, "api-key", 3, time.Minute, opts...)
			require.NoError(t, err)

			o := tc.call(t, l, client)
			tc.assert(t, rec.commands(), o)
		})
	}
}

// TestLimiter_Policy pins the "Shared limiter" scenario: the limiter reports,
// through the optional contract, the limit and window it was built with, the
// window as the backend counts it. Construction does no I/O, so a client
// pointed at nothing is enough.
func TestLimiter_Policy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		window time.Duration
		assert func(t *testing.T, limit int, window time.Duration)
	}

	cases := []testCase{
		{
			name:   "limit and window as built",
			window: 15 * time.Minute,
			assert: func(t *testing.T, limit int, window time.Duration) {
				assert.Equal(t, 10, limit)
				assert.Equal(t, 15*time.Minute, window)
			},
		},
		{
			name:   "window finer than the backend counts is truncated",
			window: 15*time.Minute + 500*time.Nanosecond,
			assert: func(t *testing.T, limit int, window time.Duration) {
				assert.Equal(t, 10, limit)
				assert.Equal(t, 15*time.Minute, window)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client, _ := recordingClient(t, nil)
			l, err := redisstore.NewLimiter(client, "ns", 10, tc.window)
			require.NoError(t, err)

			var r ratelimit.Limiter = l
			limit, window := r.Policy()
			tc.assert(t, limit, window)
		})
	}
}

// TestLimiter_PolicyWhileBackendDown pins that the policy is fixed at
// construction: with the server unreachable, and an operation that has just
// failed against it, Policy still reports the limit and window the limiter was
// built with, and never zeros the chain would refuse.
func TestLimiter_PolicyWhileBackendDown(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		act    func(ctx context.Context, l *redisstore.Limiter) error
		assert func(t *testing.T, err error, limit int, window time.Duration)
	}

	down := func(t *testing.T, err error, limit int, window time.Duration) {
		t.Helper()
		require.Error(t, err, "the backend must really be down for this case to mean anything")
		assert.Equal(t, 10, limit)
		assert.Equal(t, 15*time.Minute, window)
	}

	cases := []testCase{
		{
			name:   "no operation attempted",
			act:    func(context.Context, *redisstore.Limiter) error { return errors.New("not attempted") },
			assert: down,
		},
		{
			name: "after a failed read",
			act: func(ctx context.Context, l *redisstore.Limiter) error {
				_, err := l.HasRecentFailures(ctx, "k")
				return err
			},
			assert: down,
		},
		{
			name: "after a failed write",
			act: func(ctx context.Context, l *redisstore.Limiter) error {
				return l.RecordFailure(ctx, "k")
			},
			assert: down,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, ContextTimeoutEnabled: true})
			t.Cleanup(func() { _ = client.Close() })
			l, err := redisstore.NewLimiter(client, "ns", 10, 15*time.Minute)
			require.NoError(t, err)

			actErr := tc.act(t.Context(), l)
			limit, window := l.Policy()
			tc.assert(t, actErr, limit, window)
		})
	}
}
