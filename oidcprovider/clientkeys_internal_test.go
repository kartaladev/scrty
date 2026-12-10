// These tests are white-box, in package oidcprovider: what the cache retains is
// not observable through the public path.
package oidcprovider

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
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
		// missing counts the fetches of the document that answers 404.
		missing *atomic.Int64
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
			name: "an entry whose backoff has closed is swept",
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
			name: "an open failure window survives a sweep",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				f.c.cooldown = 5 * time.Minute
				_, err := f.c.get(t.Context(), "broken", f.base+"/missing", kid)
				require.Error(t, err)
				f.clk.advance(2 * time.Minute) // the window is open and a sweep is due
				_, err = f.c.get(t.Context(), "other", f.base+"/jwks", kid)
				require.NoError(t, err)
				_, err = f.c.get(t.Context(), "broken", f.base+"/missing", kid)
				require.Error(t, err)
			},
			assert: func(t *testing.T, f fixture) {
				t.Helper()
				assert.EqualValues(t, 1, f.missing.Load(), "the failure was answered from the open window, not fetched")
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
				assert.Greater(t, f.hits.Load(), int64(8*5), "clients were fetched again after the clock moved past their lifetime")
				before := size(f.c)
				f.clk.advance(2 * time.Hour)
				_, err := f.c.get(t.Context(), "latecomer", f.base+"/jwks", kid)
				require.NoError(t, err)
				assert.Less(t, size(f.c), before+1, "an idle write sweeps the cache")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := flightKeySet(t, kid)
			hits := &atomic.Int64{}
			missing := &atomic.Int64{}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/missing" {
					missing.Add(1)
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
				hits: hits, missing: missing,
			}

			tc.run(t, f)
			tc.assert(t, f)
		})
	}
}

// TestClientKeySets_SweepDuringFlight pins that a sweep dropping an entry while its
// refetch is in flight loses neither the failure window that refetch opens nor leaves
// an empty entry behind for a client that never asks again.
func TestClientKeySets_SweepDuringFlight(t *testing.T) {
	t.Parallel()

	const (
		kid      = "flight-sweep-key"
		ttl      = time.Hour
		cooldown = 5 * time.Minute
	)

	type fixture struct {
		c       *clientKeySets
		clk     *flightClock
		base    string
		hits    *atomic.Int64
		fail    *atomic.Bool
		arrived chan struct{}
		release chan struct{}
	}

	// staleAndRefetching leaves client "a" with a stale set and a refetch parked at the
	// server, after a sweep ran on another client's write. It returns the first caller's
	// result channel.
	staleAndRefetching := func(t *testing.T, f fixture, path string) chan error {
		t.Helper()
		_, err := f.c.get(t.Context(), "a", f.base+path, kid)
		require.NoError(t, err)
		f.clk.advance(ttl - 30*time.Second)
		_, err = f.c.get(t.Context(), "c", f.base+"/c", kid) // sweeps while a is fresh
		require.NoError(t, err)
		f.clk.advance(40 * time.Second) // a is stale, no sweep is due
		f.fail.Store(true)

		first := make(chan error, 1)
		go func() {
			_, err := f.c.get(t.Context(), "a", f.base+path, kid)
			first <- err
		}()
		<-f.arrived
		f.clk.advance(30 * time.Second) // a sweep is due
		_, err = f.c.get(t.Context(), "b", f.base+"/b", kid)
		require.NoError(t, err)

		return first
	}

	type testCase struct {
		name string
		run  func(t *testing.T, f fixture)
	}

	cases := []testCase{
		{
			name: "the failure window the swept refetch opens is kept",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				first := staleAndRefetching(t, f, "/a")
				close(f.release)
				require.Error(t, <-first)

				before := f.hits.Load()
				f.fail.Store(false) // a fetch now would succeed, and must not be made
				_, err := f.c.get(t.Context(), "a", f.base+"/a", kid)
				require.Error(t, err, "inside the window the failure is answered")
				assert.Equal(t, before, f.hits.Load(), "no fetch inside the failure window")
			},
		},
		{
			name: "a newer entry of another URI is not replaced by the flight settling",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				first := staleAndRefetching(t, f, "/a1") // a's refetch of /a1 is parked
				_, err := f.c.get(t.Context(), "a", f.base+"/a2", kid)
				require.NoError(t, err, "the client moved, and its new document is fetched")
				close(f.release)
				require.Error(t, <-first)

				f.c.mu.Lock()
				got := f.c.entries["a"]
				f.c.mu.Unlock()
				require.NotNil(t, got)
				assert.Equal(t, f.base+"/a2", got.uri, "the old document's flight did not take the entry back")

				before := f.hits.Load()
				_, err = f.c.get(t.Context(), "a", f.base+"/a2", kid)
				require.NoError(t, err)
				assert.Equal(t, before, f.hits.Load(), "the new document's set is still held")
			},
		},
		{
			name: "the failure window a panicking flight opens survives the sweep",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				first := staleAndRefetching(t, f, "/a")
				f.clk.mu.Lock()
				f.clk.from, f.clk.to = 1, 1<<30 // the flight's clock reads panic from here
				f.clk.mu.Unlock()
				close(f.release)
				require.ErrorIs(t, <-first, ErrDependency)
				f.clk.disarm()

				before := f.hits.Load()
				f.fail.Store(false) // a fetch now would succeed, and must not be made
				_, err := f.c.get(t.Context(), "a", f.base+"/a", kid)
				require.ErrorIs(t, err, ErrDependency, "inside the window the failure is answered")
				assert.Equal(t, before, f.hits.Load(), "no fetch inside the failure window")
			},
		},
		{
			name: "an empty entry made beside the flight is dropped once idle",
			run: func(t *testing.T, f fixture) {
				t.Helper()
				first := staleAndRefetching(t, f, "/a")
				f.fail.Store(false)
				second := make(chan error, 1)
				go func() {
					_, err := f.c.get(t.Context(), "a", f.base+"/a", kid) // a new entry, joins the flight
					second <- err
				}()
				require.Eventually(t, func() bool {
					f.c.mu.Lock()
					defer f.c.mu.Unlock()

					return f.c.entries["a"] != nil
				}, 5*time.Second, time.Millisecond)
				close(f.release)
				assert.Error(t, <-first, "the parked fetch failed")
				assert.Error(t, <-second, "the joiner shares its answer")

				// "a" is deleted and never asks again; later writes sweep.
				for range 3 {
					f.clk.advance(24 * time.Hour)
					_, err := f.c.get(t.Context(), "b", f.base+"/b", kid)
					require.NoError(t, err)
				}
				f.c.mu.Lock()
				_, kept := f.c.entries["a"]
				f.c.mu.Unlock()
				assert.False(t, kept, "an idle entry for a client that never asks again is dropped")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			body := flightKeySet(t, kid)
			f := fixture{
				hits:    &atomic.Int64{},
				fail:    &atomic.Bool{},
				arrived: make(chan struct{}, 4),
				release: make(chan struct{}),
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/a") {
					f.hits.Add(1)
					if f.fail.Load() && r.URL.Path != "/a2" {
						f.arrived <- struct{}{}
						<-f.release
						http.Error(w, "down", http.StatusInternalServerError)

						return
					}
				}
				_, _ = w.Write(body)
			}))
			t.Cleanup(srv.Close)

			out, err := outbound.New(outbound.WithHTTPClient(srv.Client()))
			require.NoError(t, err)
			f.clk = &flightClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), to: -1}
			f.c = &clientKeySets{
				out:      out,
				logger:   slog.New(slog.DiscardHandler),
				clock:    f.clk,
				ttl:      ttl,
				cooldown: cooldown,
			}
			f.base = srv.URL

			tc.run(t, f)
		})
	}
}
