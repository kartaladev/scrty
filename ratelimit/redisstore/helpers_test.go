package redisstore_test

import (
	"context"
	"crypto/sha1" //nolint:gosec // SCRIPT LOAD digests are SHA-1 by protocol, not a security use.
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"

	"github.com/redis/go-redis/v9"
)

// recorder stands in for the network under a real go-redis client: it records
// every command the client would send, answers each script call with reply,
// and refuses to dial, so a test sees exactly what the limiter asks the
// server and proves when it asks nothing.
type recorder struct {
	mu    sync.Mutex
	cmds  [][]any
	dials int
	reply any
	// info is the reply to INFO; CONFIG GET answers noeviction, and SCRIPT
	// LOAD answers the SHA-1 of its source, so Verify can run against a
	// recorder.
	info string
	// configErr, when set, is the reply to CONFIG GET.
	configErr error
}

func (r *recorder) DialHook(redis.DialHook) redis.DialHook {
	return func(context.Context, string, string) (net.Conn, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.dials++
		return nil, errors.New("recorder: dial attempted")
	}
}

func (r *recorder) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(_ context.Context, cmd redis.Cmder) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.cmds = append(r.cmds, cmd.Args())
		switch c := cmd.(type) {
		case *redis.Cmd:
			c.SetVal(r.reply)
		case *redis.StringCmd:
			if src, ok := scriptLoadSource(cmd.Args()); ok {
				// Mirror a real server: SCRIPT LOAD replies with the
				// lowercase hex SHA-1 of the source, and go-redis
				// verifies it.
				sum := sha1.Sum([]byte(src)) //nolint:gosec // protocol-mandated digest.
				c.SetVal(hex.EncodeToString(sum[:]))
				return nil
			}
			c.SetVal(r.info) // INFO
		case *redis.MapStringStringCmd:
			if r.configErr != nil {
				c.SetErr(r.configErr)
				return nil
			}
			c.SetVal(map[string]string{"maxmemory-policy": "noeviction"})
		}
		return nil
	}
}

// scriptLoadSource returns the script source of a SCRIPT LOAD command, and
// false for any other command or malformed arguments.
func scriptLoadSource(args []any) (string, bool) {
	if len(args) < 3 {
		return "", false
	}
	name, ok := args[0].(string)
	if !ok || !strings.EqualFold(name, "script") {
		return "", false
	}
	sub, ok := args[1].(string)
	if !ok || !strings.EqualFold(sub, "load") {
		return "", false
	}
	src, ok := args[2].(string)
	return src, ok
}

func (r *recorder) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (r *recorder) commands() [][]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]any(nil), r.cmds...)
}

func (r *recorder) dialled() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dials
}

// recordingClient returns a client over a recorder, pointed at an address
// nothing listens on.
func recordingClient(t *testing.T, reply any) (*redis.Client, *recorder) {
	t.Helper()

	rec := &recorder{reply: reply}
	client := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, ContextTimeoutEnabled: true})
	client.AddHook(rec)
	t.Cleanup(func() { _ = client.Close() })
	return client, rec
}

func quietLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// clusterClient returns a NewLimiter client factory for a cluster client
// whose options, ContextTimeoutEnabled set, set changes, pointed at an
// address nothing listens on. Building one performs no I/O.
func clusterClient(set func(*redis.ClusterOptions)) func(t *testing.T) redis.UniversalClient {
	return func(t *testing.T) redis.UniversalClient {
		opts := &redis.ClusterOptions{Addrs: []string{"127.0.0.1:1"}, ContextTimeoutEnabled: true}
		if set != nil {
			set(opts)
		}
		c := redis.NewClusterClient(opts)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
}

// plainClient returns a NewLimiter client factory for a single-node client
// whose options, ContextTimeoutEnabled set, set changes, pointed at an
// address nothing listens on.
func plainClient(set func(*redis.Options)) func(t *testing.T) redis.UniversalClient {
	return func(t *testing.T) redis.UniversalClient {
		opts := &redis.Options{Addr: "127.0.0.1:1", ContextTimeoutEnabled: true}
		if set != nil {
			set(opts)
		}
		c := redis.NewClient(opts)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
}

// ringClient returns a NewLimiter client factory for a ring whose options,
// ContextTimeoutEnabled set, set changes, over one shard nothing listens on.
func ringClient(set func(*redis.RingOptions)) func(t *testing.T) redis.UniversalClient {
	return func(t *testing.T) redis.UniversalClient {
		opts := &redis.RingOptions{Addrs: map[string]string{"shard": "127.0.0.1:1"}, ContextTimeoutEnabled: true}
		if set != nil {
			set(opts)
		}
		c := redis.NewRing(opts)
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
}

// Setters that leave each client type's ContextTimeoutEnabled off.
var (
	noClientContextTimeout  = func(o *redis.Options) { o.ContextTimeoutEnabled = false }
	noClusterContextTimeout = func(o *redis.ClusterOptions) { o.ContextTimeoutEnabled = false }
	noRingContextTimeout    = func(o *redis.RingOptions) { o.ContextTimeoutEnabled = false }
)
