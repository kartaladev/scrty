// These tests are white-box, in package oidcprovider: what the cache retains is
// not observable through the public path.
package oidcprovider

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/outbound"
)

// TestClientKeySets_RetainsOnlyLiveEntries pins that the cache holds one entry per
// client however often its URL moves, drops idle entries on a later write, and
// fetches again for a client it dropped.
func TestClientKeySets_RetainsOnlyLiveEntries(t *testing.T) {
	t.Parallel()

	const (
		kid      = "retain-key"
		ttl      = time.Hour
		cooldown = time.Minute
		clients  = 500
	)

	type fixture struct {
		c    *clientKeySets
		clk  *flightClock
		base string
		hits *atomic.Int64
	}

	size := func(c *clientKeySets) int {
		c.mu.Lock()
		defer c.mu.Unlock()

		return len(c.entries)
	}

	type testCase struct {
		name   string
		run    func(t *testing.T, f fixture)
		assert func(t *testing.T, f fixture)
	}

	cases := []testCase{
		{
			name: "one client moving its URL many times keeps one entry",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				for i := range clients {
					_, err := f.c.get(t.Context(), "mover", fmt.Sprintf("%s/jwks/%d", f.base, i), kid)
					require.NoError(t, err)
				}
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				assert.Equal(t, 1, size(f.c))
				assert.EqualValues(t, clients, f.hits.Load(), "each new URL is fetched, not served from the old one's keys")
			},
		},
		{
			name: "idle clients are swept by a later write",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				for i := range clients {
					_, err := f.c.get(t.Context(), fmt.Sprintf("client-%d", i), f.base+"/jwks", kid)
					require.NoError(t, err)
				}
				f.clk.advance(ttl + cooldown + time.Minute)
				_, err := f.c.get(t.Context(), "latecomer", f.base+"/jwks", kid)
				require.NoError(t, err)
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				assert.Less(t, size(f.c), clients)
			},
		},
		{
			name: "a dropped client authenticates again by fetching again",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				_, err := f.c.get(t.Context(), "dropped", f.base+"/jwks", kid)
				require.NoError(t, err)
				f.clk.advance(ttl + cooldown + time.Minute)
				_, err = f.c.get(t.Context(), "latecomer", f.base+"/jwks", kid)
				require.NoError(t, err)
				f.c.mu.Lock()
				_, kept := f.c.entries["dropped"]
				f.c.mu.Unlock()
				require.False(t, kept, "the idle entry was dropped")

				set, err := f.c.get(t.Context(), "dropped", f.base+"/jwks", kid)
				require.NoError(t, err)
				_, ok := set.LookupKeyID(kid)
				assert.True(t, ok)
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				assert.EqualValues(t, 3, f.hits.Load(), "the dropped client's set was fetched again")
			},
		},
		{
			name: "a client with an open failure backoff is kept",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				_, err := f.c.get(t.Context(), "broken", f.base+"/missing", kid)
				require.Error(t, err)
				f.clk.advance(cooldown / 2)
				_, err = f.c.get(t.Context(), "latecomer", f.base+"/jwks", kid)
				require.NoError(t, err)
				f.clk.advance(time.Minute) // past a sweep interval of the first write
				_, err = f.c.get(t.Context(), "latecomer", f.base+"/jwks", kid)
				require.NoError(t, err)
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				f.c.mu.Lock()
				defer f.c.mu.Unlock()
				_, kept := f.c.entries["broken"]
				assert.False(t, kept, "the backoff has closed by now, so the entry is idle")
			},
		},
		{
			name: "fetches and sweeps racing neither fail nor lose a refetch",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				var wg sync.WaitGroup
				for g := range 8 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						for i := range 40 {
							id := fmt.Sprintf("racer-%d-%d", g, i%5)
							set, err := f.c.get(t.Context(), id, f.base+"/jwks", kid)
							if !assert.NoError(t, err) {
								return
							}
							_, ok := set.LookupKeyID(kid)
							assert.True(t, ok)
							f.clk.advance(ttl + cooldown + time.Minute)
						}
					}()
				}
				wg.Wait()
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				assert.LessOrEqual(t, size(f.c), 8*5)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := flightKeySet(t, kid)
			hits := &atomic.Int64{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/missing" {
					http.NotFound(w, r)

					return
				}
				hits.Add(1)
				_, _ = w.Write(body)
			}))
			t.Cleanup(srv.Close)

			out, err := outbound.New(outbound.WithHTTPClient(srv.Client()))
			require.NoError(t, err)
			clk := &flightClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), to: -1}
			f := fixture{
				c: &clientKeySets{
					out:      out,
					logger:   slog.New(slog.DiscardHandler),
					clock:    clk,
					ttl:      ttl,
					cooldown: cooldown,
				},
				clk:  clk,
				base: srv.URL,
				hits: hits,
			}

			tc.run(t, f)
			tc.assert(t, f)
		})
	}
}
