package oidcprovider_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/oidcprovider"
	"github.com/kartaladev/scrty/outbound"
)

// testServerName is a name the httptest certificate is issued for, so that a server reached as
// localhost verifies too.
const testServerName = "example.com"

// trustingClient trusts srv's certificate, as a consumer's client would, and sets no dial function and
// no proxy, so that a dial policy can guard it. srv.Client() sets its own dial function, which no policy
// can guard.
func trustingClient(srv *httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	return &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: testServerName, MinVersion: tls.VersionTLS12},
	}}
}

// allowLoopback is a consumer's dial policy that lets a test reach its own servers on loopback, and judges
// every other address as the built-in policy does.
func allowLoopback(ctx context.Context, network string, addr netip.AddrPort) error {
	if addr.Addr().Unmap().IsLoopback() {
		return nil
	}

	return outbound.PublicDestinationsOnly()(ctx, network, addr)
}

// reachingLoopback is what an outbound client needs to reach srv on loopback with a dial policy still
// judging every connection.
func reachingLoopback(srv *httptest.Server) []outbound.Option {
	return []outbound.Option{outbound.WithHTTPClient(trustingClient(srv)), outbound.WithDialPolicy(allowLoopback)}
}

// atLocalhost is srv's URL with its host written as localhost, a name that resolves to loopback.
func atLocalhost(t *testing.T, srv *httptest.Server) string {
	t.Helper()

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	return "https://localhost:" + u.Port()
}

// portOf is the port srv listens on.
func portOf(t *testing.T, srv *httptest.Server) uint16 {
	t.Helper()

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	require.NoError(t, err)

	return uint16(port)
}

// TestLogoutDelivery_RefusesPrivateDestinationByDefault pins that the default delivery never connects to a
// non-public address unless the consumer opts out, and that a refusal is reported like any failed post,
// without the address it was refused at.
//
// It is not parallel itself, because a row sets the environment, which a parallel test cannot; the rows
// that do not run in parallel with each other.
func TestLogoutDelivery_RefusesPrivateDestinationByDefault(t *testing.T) {

	// scene is what a row delivers to: two relying parties on loopback, and the requests a consumer's own
	// round tripper carried.
	type scene struct {
		rp, other *relyingParty
		carried   atomic.Int64
	}

	refusedAt := func(t *testing.T, x *ending, client string) {
		t.Helper()
		require.Len(t, x.failed(), 1, "the delivery is reported failed")
		failure := x.failed()[0]
		assert.Equal(t, client, failure.ClientID)
		assert.Equal(t, "refused", failure.Reason, "a policy refusal has a reason of its own")
		require.ErrorIs(t, failure.Err, outbound.ErrDestinationRefused)
		assert.ErrorIs(t, failure.Err, outbound.ErrRefused)
		assert.NotContains(t, failure.Err.Error(), "127.0.0.1", "the cause never names the address")
		assert.NotContains(t, failure.Err.Error(), "::1")
		logged := x.logs.String()
		assert.Contains(t, logged, client, "the failure is logged, naming its client")
		assert.NotContains(t, logged, "127.0.0.1", "and the log never names the address")
	}

	type testCase struct {
		name string
		// env is set before the provider is built. A row with env cannot run in parallel.
		env     map[string]string
		clients func(t *testing.T, s *scene) []oidcprovider.Client
		opts    func(t *testing.T, s *scene) []oidcprovider.Option
		assert  func(t *testing.T, s *scene, x *ending)
	}

	billingAtLocalhost := func(t *testing.T, s *scene) []oidcprovider.Client {
		t.Helper()

		return []oidcprovider.Client{listeningClient("billing-web", atLocalhost(t, s.rp.srv)+"/logout")}
	}

	cases := []testCase{
		{
			name:    "by default, a logout URI on loopback is never connected to, and the delivery is reported failed",
			clients: billingAtLocalhost,
			assert: func(t *testing.T, s *scene, x *ending) {
				t.Helper()
				assert.Zero(t, s.rp.conns.Load(), "no connection arrives")
				refusedAt(t, x, "billing-web")
				assert.True(t, x.p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			// This pins the delivery transport's Proxy field, not an end-to-end proxy bypass: Go never proxies
			// localhost, and caches the proxy environment once per process.
			name:    "with HTTPS_PROXY set, the delivery transport's Proxy field is nil, and the URI is still refused",
			env:     map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", "https_proxy": "http://proxy.example.com:3128"},
			clients: billingAtLocalhost,
			assert: func(t *testing.T, s *scene, x *ending) {
				t.Helper()
				assert.Nil(t, oidcprovider.LogoutTransportForTest().Proxy, "proxy environment variables are not followed")
				assert.Zero(t, s.rp.conns.Load())
				refusedAt(t, x, "billing-web")
			},
		},
		{
			name:    "opted out, a logout URI on loopback is delivered to",
			clients: billingAtLocalhost,
			opts: func(_ *testing.T, s *scene) []oidcprovider.Option {
				return []oidcprovider.Option{
					oidcprovider.WithPrivateClientDestinations(),
					oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(trustingClient(s.rp.srv))),
				}
			},
			assert: func(t *testing.T, s *scene, x *ending) {
				t.Helper()
				require.Len(t, s.rp.received(), 1)
				assert.Empty(t, x.failed())
				assert.False(t, x.p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name:    "opted out, the consumer's delivery options apply as given, with no policy added",
			clients: billingAtLocalhost,
			opts: func(_ *testing.T, s *scene) []oidcprovider.Option {
				carrying := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					s.carried.Add(1)

					return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
				})

				return []oidcprovider.Option{
					oidcprovider.WithPrivateClientDestinations(),
					oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(&http.Client{Transport: carrying})),
				}
			},
			assert: func(t *testing.T, s *scene, x *ending) {
				t.Helper()
				assert.EqualValues(t, 1, s.carried.Load(), "the consumer's round tripper, which no policy could guard, carried it")
				assert.Empty(t, x.failed())
				assert.False(t, x.p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name: "one client refused among several fails alone",
			clients: func(t *testing.T, s *scene) []oidcprovider.Client {
				t.Helper()

				return []oidcprovider.Client{
					listeningClient("billing-web", s.rp.srv.URL+"/logout"),
					listeningClient("week-web", atLocalhost(t, s.other.srv)+"/logout"),
					listeningClient("hr-web", s.rp.srv.URL+"/hr"),
				}
			},
			opts: func(t *testing.T, s *scene) []oidcprovider.Option {
				t.Helper()
				allowed := portOf(t, s.rp.srv)
				// Loopback is allowed at the first relying party's port only; everything else, the other
				// relying party included, is judged by the built-in policy.
				policy := func(ctx context.Context, network string, addr netip.AddrPort) error {
					if addr.Addr().Unmap().IsLoopback() && addr.Port() == allowed {
						return nil
					}

					return outbound.PublicDestinationsOnly()(ctx, network, addr)
				}

				return []oidcprovider.Option{oidcprovider.WithLogoutOutbound(
					outbound.WithHTTPClient(trustingClient(s.rp.srv)), outbound.WithDialPolicy(policy))}
			},
			assert: func(t *testing.T, s *scene, x *ending) {
				t.Helper()
				assert.Len(t, s.rp.received(), 2, "the other clients are delivered to")
				assert.Zero(t, s.other.conns.Load(), "and the refused one is never connected to")
				refusedAt(t, x, "week-web")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.env) == 0 {
				t.Parallel()
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}

			ok := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }
			s := &scene{rp: newRelyingParty(t, ok), other: newRelyingParty(t, ok)}
			clients := tc.clients(t, s)
			var opts []oidcprovider.Option
			if tc.opts != nil {
				opts = tc.opts(t, s)
			}
			x := newEnding(t, clients, nil, opts...)

			ids := make([]string, 0, len(clients))
			for _, c := range clients {
				ids = append(ids, c.ID)
			}
			x.end(t.Context(), t, ids...)
			drained(t, x.p)

			tc.assert(t, s, x)
		})
	}
}

// TestProvider_ConsumerOutboundNeedsDialPolicy pins that a client the consumer supplies for a
// client-registered destination must carry a dial policy, unless the consumer opted out, and that the
// mistake fails at New.
func TestProvider_ConsumerOutboundNeedsDialPolicy(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)

	mustOutbound := func(t *testing.T, opts ...outbound.Option) *outbound.Client {
		t.Helper()
		out, err := outbound.New(opts...)
		require.NoError(t, err)

		return out
	}
	proxied := func() *http.Client {
		proxy, _ := url.Parse("http://proxy.example.com:3128")

		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	}
	carrying := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	})
	refused := func(setting string) func(*testing.T, *oidcprovider.Provider, error) {
		return func(t *testing.T, p *oidcprovider.Provider, err error) {
			t.Helper()
			assert.Nil(t, p)
			require.ErrorIs(t, err, oidcprovider.ErrConfig)
			assert.ErrorContains(t, err, setting+": ")
		}
	}
	built := func(t *testing.T, p *oidcprovider.Provider, err error) {
		t.Helper()
		require.NoError(t, err)
		require.NotNil(t, p)
	}

	type testCase struct {
		name   string
		opts   func(t *testing.T) []oidcprovider.Option
		assert func(t *testing.T, p *oidcprovider.Provider, err error)
	}

	cases := []testCase{
		{
			name: "WithOutbound given a client with no policy",
			opts: func(t *testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithOutbound(mustOutbound(t))}
			},
			assert: refused("WithOutbound"),
		},
		{
			name: "and with a consumer's delivery, which does not excuse the key-set fetches",
			opts: func(t *testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithOutbound(mustOutbound(t)), oidcprovider.WithLogoutDelivery(&logoutRecorder{})}
			},
			assert: refused("WithOutbound"),
		},
		{
			name: "WithOutbound given a client with a policy",
			opts: func(t *testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithOutbound(mustOutbound(t, outbound.WithDialPolicy(outbound.PublicDestinationsOnly())))}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.True(t, p.KeyFetchGuardedForTest())
				assert.True(t, p.LogoutDeliveryGuardedForTest(), "it carries delivery too")
			},
		},
		{
			name: "WithOutbound given a client with no policy, opted out",
			opts: func(t *testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithOutbound(mustOutbound(t)), oidcprovider.WithPrivateClientDestinations()}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.KeyFetchGuardedForTest())
			},
		},
		{
			name: "WithOutbound given a proxied client with no policy, opted out",
			opts: func(t *testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{
					oidcprovider.WithOutbound(mustOutbound(t, outbound.WithHTTPClient(proxied()))),
					oidcprovider.WithPrivateClientDestinations(),
				}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.KeyFetchGuardedForTest())
			},
		},
		{
			name: "WithLogoutOutbound given a client with a proxy",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(proxied()))}
			},
			assert: refused("WithLogoutOutbound"),
		},
		{
			name: "WithLogoutOutbound given an httptest client, which dials for itself",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(srv.Client()))}
			},
			assert: refused("WithLogoutOutbound"),
		},
		{
			name: "WithLogoutOutbound given a round tripper of the consumer's own",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(&http.Client{Transport: carrying}))}
			},
			assert: refused("WithLogoutOutbound"),
		},
		{
			name: "WithLogoutOutbound options that can be guarded keep the policy",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(trustingClient(srv)))}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.True(t, p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name: "WithLogoutOutbound given a client with a proxy, opted out: the consumer's options apply, and no policy is added",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{
					oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(proxied())),
					oidcprovider.WithPrivateClientDestinations(),
				}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name: "and so with a round tripper of the consumer's own",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{
					oidcprovider.WithPrivateClientDestinations(),
					oidcprovider.WithLogoutOutbound(outbound.WithHTTPClient(&http.Client{Transport: carrying})),
				}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name: "a consumer's delivery is the consumer's code, and is not guarded",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithLogoutDelivery(&logoutRecorder{})}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.LogoutDeliveryGuardedForTest())
				assert.True(t, p.KeyFetchGuardedForTest())
			},
		},
		{
			name: "by default, both of the provider's own clients are guarded",
			opts: func(*testing.T) []oidcprovider.Option { return nil },
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.True(t, p.KeyFetchGuardedForTest())
				assert.True(t, p.LogoutDeliveryGuardedForTest())
			},
		},
		{
			name: "opted out, neither is",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithPrivateClientDestinations()}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, err error) {
				t.Helper()
				built(t, p, err)
				assert.False(t, p.KeyFetchGuardedForTest())
				assert.False(t, p.LogoutDeliveryGuardedForTest())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, err := oidcprovider.New(validDeps(t), tc.opts(t)...)
			tc.assert(t, p, err)
		})
	}
}

// TestClientKeys_RefusesPrivateDestinationByDefault pins that a client's key set is never fetched from a
// non-public address unless the consumer opts out, and that the refusal is an outage, no verdict on the
// client.
func TestClientKeys_RefusesPrivateDestinationByDefault(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   func(t *testing.T, srv *httptest.Server) []oidcprovider.Option
		assert func(t *testing.T, p *oidcprovider.Provider, conns int64, rc *oidcprovider.RegisteredClient, err error)
	}

	cases := []testCase{
		{
			name: "by default, a key set on loopback is never fetched, and authentication fails as for an unreachable one",
			assert: func(t *testing.T, p *oidcprovider.Provider, conns int64, rc *oidcprovider.RegisteredClient, err error) {
				t.Helper()
				assert.Nil(t, rc)
				require.ErrorIs(t, err, oidcprovider.ErrDependency)
				require.ErrorIs(t, err, outbound.ErrDestinationRefused)
				var refusal *oidcprovider.Error
				assert.NotErrorAs(t, err, &refusal, "a fetch failure is no refusal of the client")
				assert.NotContains(t, err.Error(), "127.0.0.1", "the cause never names the address")
				assert.Zero(t, conns, "no connection arrives")
				assert.True(t, p.KeyFetchGuardedForTest())
			},
		},
		{
			name: "opted out, it is fetched",
			opts: func(t *testing.T, srv *httptest.Server) []oidcprovider.Option {
				t.Helper()
				out, err := outbound.New(outbound.WithHTTPClient(trustingClient(srv)))
				require.NoError(t, err)

				return []oidcprovider.Option{oidcprovider.WithPrivateClientDestinations(), oidcprovider.WithOutbound(out)}
			},
			assert: func(t *testing.T, p *oidcprovider.Provider, conns int64, rc *oidcprovider.RegisteredClient, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.Equal(t, keyClientID, rc.ID)
				assert.EqualValues(t, 1, conns)
				assert.False(t, p.KeyFetchGuardedForTest())
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var conns atomic.Int64
			body := publicSet(t, publicKey{raw: testECKey().Public(), kid: esKid})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(body)
			}))
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					conns.Add(1)
				}
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			c := keyClient(keyClientID, nil)
			c.JWKSURI = atLocalhost(t, srv) + "/jwks"
			d := validDeps(t)
			d.Clients = []oidcprovider.Client{c}
			opts := []oidcprovider.Option{oidcprovider.WithClock(clockwork.NewFakeClockAt(authNow))}
			if tc.opts != nil {
				opts = append(opts, tc.opts(t, srv)...)
			}
			p, err := oidcprovider.New(d, opts...)
			require.NoError(t, err)

			claims := claimsFor(keyClientID)
			tok := signed(t, "ES256", testECKey(), map[string]any{"kid": esKid}, claims)
			rc, err := p.AuthenticateClient(t.Context(), presenting(tok))
			tc.assert(t, p, conns.Load(), rc, err)
		})
	}
}

// TestKeyFetchClient_NeverFollowsProxyEnvironment pins that the default key-set fetch client, under
// WithPrivateClientDestinations, is built on a transport that follows no proxy environment variable, and
// that a consumer's client is left as it is. Under the destination policy outbound removes the proxy itself.
func TestKeyFetchClient_NeverFollowsProxyEnvironment(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   func(t *testing.T) []oidcprovider.Option
		assert func(t *testing.T, tr *http.Transport)
	}

	cases := []testCase{
		{
			name: "opted out, the default client has no proxy",
			opts: func(*testing.T) []oidcprovider.Option {
				return []oidcprovider.Option{oidcprovider.WithPrivateClientDestinations()}
			},
			assert: func(t *testing.T, tr *http.Transport) {
				t.Helper()
				require.NotNil(t, tr)
				assert.Nil(t, tr.Proxy)
				assert.NotSame(t, http.DefaultTransport, tr, "http.DefaultTransport is left as it is")
			},
		},
		{
			name: "opted out with a consumer client, the consumer's client is untouched",
			opts: func(t *testing.T) []oidcprovider.Option {
				t.Helper()
				out, err := outbound.New()
				require.NoError(t, err)

				return []oidcprovider.Option{oidcprovider.WithPrivateClientDestinations(), oidcprovider.WithOutbound(out)}
			},
			assert: func(t *testing.T, tr *http.Transport) {
				t.Helper()
				assert.Nil(t, tr)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p, err := oidcprovider.New(validDeps(t), tc.opts(t)...)
			require.NoError(t, err)
			tc.assert(t, oidcprovider.KeyFetchTransportForTest(p))
		})
	}
}

// TestKeyFetchClient_ReplacedDefaultTransportKeepsStdlibTimeouts pins that, when the application replaced
// http.DefaultTransport with something that is no *http.Transport, the default key-set fetch client is built
// on a transport with net/http's documented timeouts and no proxy, not on a bare one that never times out.
//
// It is not parallel, because it replaces the process-wide http.DefaultTransport.
func TestKeyFetchClient_ReplacedDefaultTransportKeepsStdlibTimeouts(t *testing.T) {
	original := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = original })
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Request: r}, nil
	})

	p, err := oidcprovider.New(validDeps(t), oidcprovider.WithPrivateClientDestinations())
	require.NoError(t, err)

	tr := oidcprovider.KeyFetchTransportForTest(p)
	require.NotNil(t, tr)
	assert.Nil(t, tr.Proxy)
	assert.NotZero(t, tr.TLSHandshakeTimeout)
	assert.NotZero(t, tr.IdleConnTimeout)
}
