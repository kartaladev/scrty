// The dial-policy tests are in the package because two things they need are
// not public: the resolver seam, which makes a name resolve to chosen loopback
// addresses without touching the system resolver, and the installed transport,
// whose proxy setting is a default with no observable behaviour from outside.
package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/ctxlog"
)

// testServerName is a name the httptest certificate is issued for. A test that
// reaches a server as localhost, or through the fake resolver, verifies the
// certificate against this name, so TLS stays fully checked.
const testServerName = "example.com"

// judgements records every address a policy was asked about.
type judgements struct {
	mu   sync.Mutex
	seen []netip.AddrPort
}

func (j *judgements) record(addr netip.AddrPort) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seen = append(j.seen, addr)
}

func (j *judgements) count(addr string) int {
	j.mu.Lock()
	defer j.mu.Unlock()

	n := 0
	for _, a := range j.seen {
		if a.Addr().String() == addr {
			n++
		}
	}

	return n
}

// lockedBuffer is a log destination written from a dial goroutine and read by
// the test.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// policyTransport trusts srv's certificate under testServerName, and has no
// dial function or proxy of its own, so a policy can be installed on it.
func policyTransport(srv *httptest.Server) *http.Transport {
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	return &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: testServerName, MinVersion: tls.VersionTLS12},
	}
}

// startCountingTLS starts srv over TLS, counting every connection it accepts.
func startCountingTLS(t *testing.T, srv *httptest.Server) *atomic.Int64 {
	t.Helper()

	var conns atomic.Int64
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return &conns
}

func serverPort(t *testing.T, srv *httptest.Server) string {
	t.Helper()

	addr, err := netip.ParseAddrPort(srv.Listener.Addr().String())
	require.NoError(t, err)

	return strconv.Itoa(int(addr.Port()))
}

// allowLoopback is a consumer policy that allows loopback and nothing else,
// recording every address it is asked about.
func allowLoopback(j *judgements) DialPolicy {
	return func(_ context.Context, _ string, addr netip.AddrPort) error {
		j.record(addr)
		if addr.Addr().IsLoopback() {
			return nil
		}

		return errors.New("not loopback")
	}
}

// dialFixture is what one TestClient_DialPolicy row runs against: an HTTPS
// server on 127.0.0.1 that answers with the protocol it was spoken to in.
type dialFixture struct {
	srv    *httptest.Server
	port   string
	conns  *atomic.Int64
	judged *judgements
	logs   *lockedBuffer
	// policyEntered and policyReturned are set by a row whose policy blocks:
	// the first closes when the policy is called, the second when it returns.
	policyEntered, policyReturned chan struct{}
	// releaseDials cancels the dials net/http still has in flight with no
	// request waiting on them, as the transport does on CloseIdleConnections.
	releaseDials func()
}

func TestClient_DialPolicy(t *testing.T) {
	t.Parallel()

	type result struct {
		res *Response
		err error
	}

	type testCase struct {
		name string
		// requests is how many requests are sent at once; zero means one.
		requests int
		setup    func(t *testing.T, f *dialFixture) (c *Client, target string)
		ctx      func(f *dialFixture, ctx context.Context) context.Context
		assert   func(t *testing.T, f *dialFixture, results []result)
	}

	// refusedUnconnected asserts the one request was refused by the policy and
	// the server saw no connection at all.
	refusedUnconnected := func(t *testing.T, f *dialFixture, results []result) {
		t.Helper()
		require.Len(t, results, 1)
		require.ErrorIs(t, results[0].err, ErrDestinationRefused)
		require.ErrorIs(t, results[0].err, ErrRefused)
		assert.Nil(t, results[0].res)
		assert.Zero(t, f.conns.Load(), "a refused destination must never be connected to")
	}

	builtIn := func(t *testing.T, f *dialFixture) []Option {
		t.Helper()

		return []Option{
			WithDialPolicy(PublicDestinationsOnly()),
			WithHTTPClient(&http.Client{Transport: policyTransport(f.srv)}),
		}
	}

	cases := []testCase{
		{
			name: "the built-in policy refuses localhost, and the error never names the address",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(builtIn(t, f)...)
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				refusedUnconnected(t, f, results)
				msg := results[0].err.Error()
				assert.NotContains(t, msg, "127.0.0.1")
				assert.NotContains(t, msg, "::1")
				assert.Contains(t, msg, "https://localhost:"+f.port+"/", "the URL the caller gave is kept")
			},
		},
		{
			name: "the built-in policy refuses a literal loopback URL",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(builtIn(t, f)...)
				require.NoError(t, err)

				return c, "https://127.0.0.1:" + f.port + "/"
			},
			assert: refusedUnconnected,
		},
		{
			name: "the built-in policy refuses the metadata address",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(builtIn(t, f)...)
				require.NoError(t, err)

				return c, "https://169.254.169.254/latest/meta-data/"
			},
			assert: refusedUnconnected,
		},
		{
			name: "the built-in policy refuses a zoned IPv6 literal URL",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(builtIn(t, f)...)
				require.NoError(t, err)

				return c, "https://[fe80::1%25eth0]:" + f.port + "/"
			},
			assert: refusedUnconnected,
		},
		{
			name: "a consumer policy allowing loopback completes, over HTTP/2 for a transport that forces it",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				tr := policyTransport(f.srv)
				tr.ForceAttemptHTTP2 = true

				c, err := New(
					WithDialPolicy(allowLoopback(f.judged)),
					WithHTTPClient(&http.Client{Transport: tr}),
				)
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "2", string(results[0].res.Body), "the HTTP major version the server was spoken to in")
				assert.Equal(t, 1, f.judged.count("127.0.0.1"), "the connection made was judged first")
				assert.Equal(t, int64(1), f.conns.Load())
			},
		},
		{
			name: "a consumer transport with its own TLSClientConfig and no ForceAttemptHTTP2 stays on HTTP/1",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(
					WithDialPolicy(allowLoopback(f.judged)),
					WithHTTPClient(&http.Client{Transport: policyTransport(f.srv)}),
				)
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "1", string(results[0].res.Body), "net/http would not have negotiated HTTP/2 for this transport")
				assert.Equal(t, 1, f.judged.count("127.0.0.1"))
			},
		},
		{
			name: "a consumer transport that turned HTTP/2 off keeps it off",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				tr := policyTransport(f.srv)
				tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}

				c, err := New(WithDialPolicy(allowLoopback(f.judged)), WithHTTPClient(&http.Client{Transport: tr}))
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "1", string(results[0].res.Body), "the HTTP major version the server was spoken to in")
				assert.Equal(t, 1, f.judged.count("127.0.0.1"))
			},
		},
		{
			name: "a consumer transport the application already used over HTTP/2 keeps HTTP/2",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				// Default fields, so net/http enables HTTP/2 for it on first use and
				// fills in TLSNextProto and TLSClientConfig as it does.
				tr := &http.Transport{}
				_, err := appGet(t, tr, "https://127.0.0.1:"+f.port+"/")
				require.Error(t, err, "the test certificate is not trusted yet")
				require.NotNil(t, tr.TLSClientConfig, "net/http's HTTP/2 setup filled it in")
				// Trusting the test certificate stands in for the system roots a
				// real application relies on; it is not a setting the consumer chose.
				pool := x509.NewCertPool()
				pool.AddCert(f.srv.Certificate())
				tr.TLSClientConfig.RootCAs = pool
				major, err := appGet(t, tr, "https://127.0.0.1:"+f.port+"/")
				require.NoError(t, err)
				require.Equal(t, "2", major, "the application's own requests speak HTTP/2")

				c, err := New(WithDialPolicy(allowLoopback(f.judged)), WithHTTPClient(&http.Client{Transport: tr}))
				require.NoError(t, err)

				return c, "https://127.0.0.1:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "2", string(results[0].res.Body), "the HTTP major version the server was spoken to in")
				assert.Equal(t, 1, f.judged.count("127.0.0.1"), "the policy client's own connection was judged")
				assert.Equal(t, int64(3), f.conns.Load(),
					"two connections for the application, the untrusted one and the HTTP/2 one, and one for the policy client")
			},
		},
		{
			name: "a consumer transport that turned HTTP/2 off keeps it off after the application used it",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				tr := policyTransport(f.srv)
				tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
				major, err := appGet(t, tr, "https://localhost:"+f.port+"/")
				require.NoError(t, err)
				require.Equal(t, "1", major)

				c, err := New(WithDialPolicy(allowLoopback(f.judged)), WithHTTPClient(&http.Client{Transport: tr}))
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "1", string(results[0].res.Body), "the HTTP major version the server was spoken to in")
				assert.Equal(t, 1, f.judged.count("127.0.0.1"))
			},
		},
		{
			name: "a consumer's own h2 entry never carries a request, so no connection goes unjudged, and HTTP/2 is kept",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				// The entry hands requests to a transport the policy is not on,
				// as an HTTP/2 transport bound to the consumer's original
				// transport and its connection pool would.
				elsewhere := policyTransport(f.srv)
				elsewhere.ForceAttemptHTTP2 = true
				t.Cleanup(elsewhere.CloseIdleConnections)

				tr := policyTransport(f.srv)
				tr.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
				tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{
					"h2": func(string, *tls.Conn) http.RoundTripper { return elsewhere },
				}

				c, err := New(WithDialPolicy(allowLoopback(f.judged)), WithHTTPClient(&http.Client{Transport: tr}))
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.NoError(t, results[0].err)
				assert.Equal(t, "2", string(results[0].res.Body), "the consumer's transport had HTTP/2")
				assert.Equal(t, int(f.conns.Load()), f.judged.count("127.0.0.1"),
					"every connection the server saw was judged before it was made")
			},
		},
		{
			name: "a policy that panics refuses, and one ERROR record says so without the address",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				panicking := func(context.Context, string, netip.AddrPort) error {
					panic("policy exploded")
				}
				c, err := New(
					WithDialPolicy(panicking),
					WithHTTPClient(&http.Client{Transport: policyTransport(f.srv)}),
				)
				require.NoError(t, err)

				// A literal address, so exactly one dial is judged.
				return c, "https://127.0.0.1:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				refusedUnconnected(t, f, results)

				logs := f.logs.String()
				assert.Equal(t, 1, strings.Count(logs, `"level":"ERROR"`), logs)
				assert.NotContains(t, logs, "127.0.0.1")
				assert.NotContains(t, logs, "policy exploded", "a panic value may carry the address")
			},
		},
		{
			name: "a cancelled context fails with the context's error",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				c, err := New(
					WithDialPolicy(allowLoopback(f.judged)),
					WithHTTPClient(&http.Client{Transport: policyTransport(f.srv)}),
				)
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			ctx: func(_ *dialFixture, ctx context.Context) context.Context {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()

				return cancelled
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.ErrorIs(t, results[0].err, context.Canceled)
				assert.NotErrorIs(t, results[0].err, ErrDestinationRefused)
				assert.Zero(t, f.conns.Load())
			},
		},
		{
			name: "a cancel while the policy runs fails with the context's error, and cancelling the dial releases the policy",
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				entered := make(chan struct{})
				returned := make(chan struct{})
				blocking := func(ctx context.Context, _ string, _ netip.AddrPort) error {
					defer close(returned)
					close(entered)
					<-ctx.Done()

					return ctx.Err()
				}
				c, err := New(
					WithDialPolicy(blocking),
					WithHTTPClient(&http.Client{Transport: policyTransport(f.srv)}),
				)
				require.NoError(t, err)

				f.policyEntered, f.policyReturned = entered, returned
				f.releaseDials = installedTransport(t, c).CloseIdleConnections

				// A literal address, so exactly one dial is judged.
				return c, "https://127.0.0.1:" + f.port + "/"
			},
			ctx: func(f *dialFixture, ctx context.Context) context.Context {
				cancelled, cancel := context.WithCancel(ctx)
				go func() {
					select {
					case <-f.policyEntered:
					case <-ctx.Done():
					}
					cancel()
				}()

				return cancelled
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 1)
				require.ErrorIs(t, results[0].err, context.Canceled)
				assert.NotErrorIs(t, results[0].err, ErrDestinationRefused)
				assert.Zero(t, f.conns.Load())

				// net/http detaches a dial from the request that started it, so
				// the request has returned while the policy still waits. Cancelling
				// the dial, which is what CloseIdleConnections does to a dial no
				// request waits on, must reach the policy through the context it
				// was given.
				f.releaseDials()

				select {
				case <-f.policyReturned:
				case <-time.After(5 * time.Second):
					t.Fatal("the policy was still blocked after the request returned")
				}
			},
		},
		{
			name:     "concurrent requests each have their connection judged",
			requests: 16,
			setup: func(t *testing.T, f *dialFixture) (*Client, string) {
				tr := policyTransport(f.srv)
				tr.DisableKeepAlives = true // every request dials, so every request is judged

				c, err := New(WithDialPolicy(allowLoopback(f.judged)), WithHTTPClient(&http.Client{Transport: tr}))
				require.NoError(t, err)

				return c, "https://localhost:" + f.port + "/"
			},
			assert: func(t *testing.T, f *dialFixture, results []result) {
				require.Len(t, results, 16)
				for _, r := range results {
					require.NoError(t, r.err)
				}
				// Racing dials may open more connections than requests; what
				// matters is that each one was judged before it was made.
				assert.Positive(t, f.conns.Load())
				assert.Equal(t, int(f.conns.Load()), f.judged.count("127.0.0.1"),
					"every connection was judged before it was made")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, strconv.Itoa(r.ProtoMajor))
			}))
			srv.EnableHTTP2 = true
			conns := startCountingTLS(t, srv)

			f := &dialFixture{
				srv:    srv,
				port:   serverPort(t, srv),
				conns:  conns,
				judged: &judgements{},
				logs:   &lockedBuffer{},
			}

			c, target := tc.setup(t, f)

			ctx := ctxlog.With(t.Context(), slog.New(slog.NewJSONHandler(f.logs, nil)))
			if tc.ctx != nil {
				ctx = tc.ctx(f, ctx)
			}

			n := max(tc.requests, 1)
			results := make([]result, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Go(func() {
					res, err := c.Get(ctx, target, nil)
					results[i] = result{res: res, err: err}
				})
			}
			wg.Wait()

			tc.assert(t, f, results)
		})
	}
}

// TestNew_DialPolicyWhileTheApplicationUsesTheTransport builds a policy client
// from a transport the application is sending with at the same moment. net/http
// fills in the transport's HTTP/2 fields on its first use, so whichever of the
// two gets there first, the client must read them only under net/http's own
// synchronisation (the race detector checks that), and judge HTTP/2 the same.
func TestNew_DialPolicyWhileTheApplicationUsesTheTransport(t *testing.T) {
	t.Parallel()

	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	for i := range 20 {
		// Default fields, so net/http enables HTTP/2 for it.
		tr := &http.Transport{}
		t.Cleanup(tr.CloseIdleConnections)

		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				<-start
				// The test certificate is not trusted, so this fails; it still
				// runs net/http's first-use setup on tr.
				_, _ = appGet(t, tr, srv.URL)
			})
		}

		close(start)
		// Yielding a varying number of times, which orders nothing, lets the
		// application's requests reach net/http's setup first in some rounds and
		// the policy client in others.
		for range i * 50 {
			runtime.Gosched()
		}
		c, err := New(WithDialPolicy(PublicDestinationsOnly()), WithHTTPClient(&http.Client{Transport: tr}))
		wg.Wait()

		require.NoError(t, err)
		built := assertGuarded(t, c)
		assert.True(t, built.ForceAttemptHTTP2, "net/http enabled HTTP/2 for the application's transport")
		assert.Nil(t, built.TLSNextProto, "HTTP/2 is set up for the policy client's transport alone")
	}
}

// appGet is a request the application makes with its own transport, outside
// any policy. It returns the HTTP major version the dialFixture server reports.
func appGet(t *testing.T, tr *http.Transport, target string) (string, error) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, http.NoBody)
	require.NoError(t, err)

	res, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return "", err
	}
	t.Cleanup(tr.CloseIdleConnections)

	return string(body), nil
}

// loopbackPair is two loopback addresses listening on one port: one a test
// server is on, and one only a counting listener is on. A name the fake
// resolver answers with both reaches either, depending on the policy.
type loopbackPair struct {
	allowed, refused netip.Addr
	server           net.Listener
	refusedAccepts   *atomic.Int64
	port             string
}

// listenLoopbackPair prefers 127.0.0.1 refused and 127.0.0.2 allowed, which
// works where the whole of 127/8 is on the loopback interface. Where only
// 127.0.0.1 is (macOS), it uses ::1 refused and 127.0.0.1 allowed: the
// resolver sorts ::1 first, so the refused address is still tried first.
func listenLoopbackPair(t *testing.T) *loopbackPair {
	t.Helper()

	candidates := []struct{ allowed, refused string }{
		{allowed: "127.0.0.2", refused: "127.0.0.1"},
		{allowed: "127.0.0.1", refused: "::1"},
	}

	var lc net.ListenConfig
	for _, cand := range candidates {
		for range 10 { // the refused side may find the port taken; try another
			server, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort(cand.allowed, "0"))
			if err != nil {
				break // this pair is not available here
			}
			_, port, err := net.SplitHostPort(server.Addr().String())
			require.NoError(t, err)

			refused, err := lc.Listen(t.Context(), "tcp", net.JoinHostPort(cand.refused, port))
			if err != nil {
				require.NoError(t, server.Close())

				continue
			}

			var accepts atomic.Int64
			go func() {
				for {
					conn, err := refused.Accept()
					if err != nil {
						return
					}
					accepts.Add(1)
					_ = conn.Close()
				}
			}()
			t.Cleanup(func() { _ = refused.Close() })

			return &loopbackPair{
				allowed:        netip.MustParseAddr(cand.allowed),
				refused:        netip.MustParseAddr(cand.refused),
				server:         server,
				refusedAccepts: &accepts,
				port:           port,
			}
		}
	}

	t.Fatal("no pair of loopback addresses could listen on one port")

	return nil
}

// fakeResolver answers every lookup from answer, given the query type and how
// many queries of that type came before it. It speaks just enough DNS over a
// stream connection for the Go resolver.
func fakeResolver(answer func(qtype uint16, nth int) []netip.Addr) *net.Resolver {
	var mu sync.Mutex
	asked := map[uint16]int{}

	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			client, server := net.Pipe()
			go serveDNS(server, func(qtype uint16) []netip.Addr {
				mu.Lock()
				nth := asked[qtype]
				asked[qtype]++
				mu.Unlock()

				return answer(qtype, nth)
			})

			return client, nil
		},
	}
}

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
)

func serveDNS(conn net.Conn, answer func(qtype uint16) []netip.Addr) {
	defer func() { _ = conn.Close() }()

	for {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}

		reply, ok := dnsReply(query, answer)
		if !ok {
			return
		}
		if len(reply) > math.MaxUint16 {
			return
		}
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(reply))) //nolint:gosec // Bounded just above.
		if _, err := conn.Write(append(framed, reply...)); err != nil {
			return
		}
	}
}

// dnsReply answers a one-question query authoritatively with answer's
// addresses of the queried type.
func dnsReply(query []byte, answer func(qtype uint16) []netip.Addr) ([]byte, bool) {
	const header = 12
	if len(query) < header {
		return nil, false
	}

	end := header
	for {
		if end >= len(query) {
			return nil, false
		}
		label := int(query[end])
		end++
		if label == 0 {
			break
		}
		end += label
	}
	if end+4 > len(query) {
		return nil, false
	}
	qtype := binary.BigEndian.Uint16(query[end:])
	end += 4

	var addrs []netip.Addr
	for _, a := range answer(qtype) {
		if (qtype == dnsTypeA && a.Is4()) || (qtype == dnsTypeAAAA && a.Is6()) {
			addrs = append(addrs, a)
		}
	}

	// A reply this test builds holds a handful of addresses; more than fit the
	// answer count is not a reply it can send.
	if len(addrs) > math.MaxUint8 {
		return nil, false
	}

	reply := append([]byte{}, query[0], query[1]) // the query's ID
	reply = append(reply, 0x85, 0x80)             // response, authoritative, recursion desired and available
	reply = binary.BigEndian.AppendUint16(reply, 1)
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(addrs))) //nolint:gosec // Bounded above.
	reply = binary.BigEndian.AppendUint16(reply, 0)
	reply = binary.BigEndian.AppendUint16(reply, 0)
	reply = append(reply, query[header:end]...)
	for _, a := range addrs {
		reply = append(reply, 0xc0, header) // the name, by pointer to the question
		reply = binary.BigEndian.AppendUint16(reply, qtype)
		reply = binary.BigEndian.AppendUint16(reply, 1) // class IN
		reply = binary.BigEndian.AppendUint32(reply, 0) // TTL
		raw := a.AsSlice()
		reply = binary.BigEndian.AppendUint16(reply, uint16(len(raw))) //nolint:gosec // 4 or 16 bytes.
		reply = append(reply, raw...)
	}

	return reply, true
}

func TestClient_DialPolicyJudgesEachResolvedAddress(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// resolve answers the nth query of a type, given the pair.
		resolve func(p *loopbackPair, qtype uint16, nth int) []netip.Addr
		// path is what the request asks for; the server redirects "/hop" to "/".
		path   string
		assert func(t *testing.T, p *loopbackPair, j *judgements, served *atomic.Int64, res *Response, err error)
	}

	cases := []testCase{
		{
			name: "a name resolving to a refused and an allowed address connects only to the allowed one",
			resolve: func(p *loopbackPair, _ uint16, _ int) []netip.Addr {
				return []netip.Addr{p.refused, p.allowed}
			},
			path: "/",
			assert: func(t *testing.T, p *loopbackPair, j *judgements, served *atomic.Int64, res *Response, err error) {
				require.NoError(t, err)
				assert.Equal(t, http.StatusOK, res.Status)
				assert.Equal(t, 1, j.count(p.refused.String()), "the refused candidate was judged")
				assert.Equal(t, 1, j.count(p.allowed.String()), "the allowed candidate was judged")
				assert.Zero(t, p.refusedAccepts.Load(), "the refused candidate was never connected to")
				assert.Equal(t, int64(1), served.Load())
			},
		},
		{
			name: "a redirect whose host now resolves to a refused address is refused at its own connect",
			resolve: func(p *loopbackPair, _ uint16, nth int) []netip.Addr {
				if nth == 0 {
					return []netip.Addr{p.allowed}
				}

				return []netip.Addr{p.refused}
			},
			path: "/hop",
			assert: func(t *testing.T, p *loopbackPair, j *judgements, served *atomic.Int64, res *Response, err error) {
				require.ErrorIs(t, err, ErrDestinationRefused)
				assert.Nil(t, res)
				assert.NotContains(t, err.Error(), p.refused.String())
				assert.Equal(t, 1, j.count(p.refused.String()), "the redirect's connect was judged")
				assert.Zero(t, p.refusedAccepts.Load(), "the refused address was never connected to")
				assert.Equal(t, int64(1), served.Load(), "only the first request reached the server")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pair := listenLoopbackPair(t)

			var served atomic.Int64
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				served.Add(1)
				if r.URL.Path == "/hop" {
					http.Redirect(w, r, "/", http.StatusFound)

					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			require.NoError(t, srv.Listener.Close())
			srv.Listener = pair.server
			srv.StartTLS()
			t.Cleanup(srv.Close)

			judged := &judgements{}
			allowOnly := func(_ context.Context, _ string, addr netip.AddrPort) error {
				judged.record(addr)
				if addr.Addr() == pair.allowed {
					return nil
				}

				return fmt.Errorf("not %s", pair.allowed)
			}

			tr := policyTransport(srv)
			tr.DisableKeepAlives = true // a redirect dials again, rather than reusing the first connection

			resolver := fakeResolver(func(qtype uint16, nth int) []netip.Addr {
				return tc.resolve(pair, qtype, nth)
			})

			c, err := New(
				WithDialPolicy(allowOnly),
				WithHTTPClient(&http.Client{Transport: tr}),
				withResolver(resolver),
			)
			require.NoError(t, err)

			res, err := c.Get(t.Context(), "https://"+testServerName+":"+pair.port+tc.path, nil)
			tc.assert(t, pair, judged, &served, res, err)
		})
	}
}

// installedTransport is the transport the client sends with.
func installedTransport(t *testing.T, c *Client) *http.Transport {
	t.Helper()

	require.NotNil(t, c)
	require.NotNil(t, c.hc)
	tr, ok := c.hc.Transport.(*http.Transport)
	require.True(t, ok, "the installed transport is a %T", c.hc.Transport)

	return tr
}

// assertGuarded asserts the client judges its dials on a transport of its own,
// with no proxy and no dial hook that could bypass the policy.
func assertGuarded(t *testing.T, c *Client) *http.Transport {
	t.Helper()

	tr := installedTransport(t, c)
	assert.True(t, c.HasDialPolicy())
	assert.Nil(t, tr.Proxy, "a guarded transport never sends through a proxy")
	assert.NotNil(t, tr.DialContext)
	assert.Nil(t, tr.Dial)    //nolint:staticcheck // The deprecated hook must stay unset.
	assert.Nil(t, tr.DialTLS) //nolint:staticcheck // The deprecated hook must stay unset.
	assert.Nil(t, tr.DialTLSContext)

	return tr
}

// roundTripperFunc is a RoundTripper the policy cannot see inside.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestNew_DialPolicyRefusesUnguardableTransport is not parallel at the top: a
// row that sets the environment cannot have a parallel ancestor. Its other rows
// run in parallel with each other.
func TestNew_DialPolicyRefusesUnguardableTransport(t *testing.T) {
	type testCase struct {
		name string
		// env is set for the row with t.Setenv, so such a row is not parallel.
		env    map[string]string
		setup  func(t *testing.T) (opts []Option, consumer *http.Client)
		assert func(t *testing.T, c *Client, consumer *http.Client, err error)
	}

	policy := WithDialPolicy(PublicDestinationsOnly())

	withTransport := func(rt http.RoundTripper) func(t *testing.T) ([]Option, *http.Client) {
		return func(*testing.T) ([]Option, *http.Client) {
			consumer := &http.Client{Transport: rt}

			return []Option{policy, WithHTTPClient(consumer)}, consumer
		}
	}

	refusedNaming := func(words ...string) func(t *testing.T, c *Client, _ *http.Client, err error) {
		return func(t *testing.T, c *Client, _ *http.Client, err error) {
			require.ErrorIs(t, err, ErrConfig)
			assert.Nil(t, c)
			for _, w := range words {
				assert.Contains(t, err.Error(), w)
			}
		}
	}

	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }

	cases := []testCase{
		{
			name: "a transport with a proxy",
			setup: withTransport(&http.Transport{
				Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "proxy.example.com:3128"}),
			}),
			assert: refusedNaming("WithDialPolicy", "Proxy", "proxy"),
		},
		{
			name: "a round tripper that is not an *http.Transport",
			setup: withTransport(roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("unused")
			})),
			assert: refusedNaming("WithDialPolicy", "roundTripperFunc"),
		},
		{
			name:   "a nil *http.Transport",
			setup:  withTransport((*http.Transport)(nil)),
			assert: refusedNaming("WithDialPolicy", "nil"),
		},
		{
			name: "a transport with its own Dial",
			setup: withTransport(&http.Transport{
				Dial: func(string, string) (net.Conn, error) { return nil, errors.New("unused") }, //nolint:staticcheck // The deprecated hook is what is refused.
			}),
			assert: refusedNaming("WithDialPolicy", "Dial"),
		},
		{
			name:   "a transport with its own DialContext",
			setup:  withTransport(&http.Transport{DialContext: dial}),
			assert: refusedNaming("WithDialPolicy", "DialContext"),
		},
		{
			name: "a transport with its own DialTLS",
			setup: withTransport(&http.Transport{
				DialTLS: func(string, string) (net.Conn, error) { return nil, errors.New("unused") }, //nolint:staticcheck // The deprecated hook is what is refused.
			}),
			assert: refusedNaming("WithDialPolicy", "DialTLS"),
		},
		{
			name:   "a transport with its own DialTLSContext",
			setup:  withTransport(&http.Transport{DialTLSContext: dial}),
			assert: refusedNaming("WithDialPolicy", "DialTLSContext"),
		},
		{
			name: "an httptest server's own client, which dials for itself",
			setup: func(t *testing.T) ([]Option, *http.Client) {
				srv := httptest.NewTLSServer(http.NotFoundHandler())
				t.Cleanup(srv.Close)

				return []Option{policy, WithHTTPClient(srv.Client())}, srv.Client()
			},
			assert: refusedNaming("WithDialPolicy"),
		},
		{
			name: "no policy at all",
			setup: func(*testing.T) ([]Option, *http.Client) {
				return []Option{WithDialPolicy(nil)}, nil
			},
			assert: refusedNaming("WithDialPolicy"),
		},
		{
			name:  "a consumer client with a nil Transport builds on a guarded clone of the default",
			setup: withTransport(nil),
			assert: func(t *testing.T, c *Client, consumer *http.Client, err error) {
				require.NoError(t, err)
				tr := assertGuarded(t, c)
				assert.NotSame(t, http.DefaultTransport, tr)
				assert.True(t, tr.ForceAttemptHTTP2, "the library-built transport keeps HTTP/2")
				assert.Nil(t, consumer.Transport, "the consumer's client is not mutated")
			},
		},
		{
			name: "a consumer transport is cloned and guarded, and left as it was",
			setup: withTransport(&http.Transport{
				TLSClientConfig: &tls.Config{ServerName: testServerName, MinVersion: tls.VersionTLS12},
			}),
			assert: func(t *testing.T, c *Client, consumer *http.Client, err error) {
				require.NoError(t, err)
				tr := assertGuarded(t, c)
				assert.Equal(t, testServerName, tr.TLSClientConfig.ServerName, "the clone keeps the consumer's settings")
				assert.False(t, tr.ForceAttemptHTTP2, "net/http would not have negotiated HTTP/2 for this transport")

				own, ok := consumer.Transport.(*http.Transport)
				require.True(t, ok)
				assert.NotSame(t, own, tr)
				assert.Nil(t, own.DialContext, "the consumer's transport is not mutated")
				assert.False(t, own.ForceAttemptHTTP2, "the consumer's transport is not mutated")
			},
		},
		{
			name:  "a bare consumer transport keeps the HTTP/2 net/http would have negotiated for it",
			setup: withTransport(&http.Transport{}),
			assert: func(t *testing.T, c *Client, consumer *http.Client, err error) {
				require.NoError(t, err)
				tr := assertGuarded(t, c)
				assert.True(t, tr.ForceAttemptHTTP2, "net/http would have negotiated HTTP/2 for this transport")

				own, ok := consumer.Transport.(*http.Transport)
				require.True(t, ok)
				assert.False(t, own.ForceAttemptHTTP2, "the consumer's transport is not mutated")
			},
		},
		{
			name: "no client while HTTPS_PROXY is set builds a transport that ignores it",
			env:  map[string]string{"HTTPS_PROXY": "http://proxy.example.com:3128", "HTTP_PROXY": "http://proxy.example.com:3128"},
			setup: func(*testing.T) ([]Option, *http.Client) {
				return []Option{policy}, nil
			},
			assert: func(t *testing.T, c *Client, _ *http.Client, err error) {
				require.NoError(t, err)
				assertGuarded(t, c)
			},
		},
		{
			name: "without a policy the client is as it always was",
			setup: func(*testing.T) ([]Option, *http.Client) {
				return nil, nil
			},
			assert: func(t *testing.T, c *Client, _ *http.Client, err error) {
				require.NoError(t, err)
				assert.False(t, c.HasDialPolicy())
				assert.Nil(t, c.hc.Transport, "no transport is installed, so http.DefaultTransport is used")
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

			opts, consumer := tc.setup(t)
			c, err := New(opts...)
			tc.assert(t, c, consumer, err)
		})
	}
}

// TestNew_DialPolicyWhenDefaultTransportIsReplaced replaces
// http.DefaultTransport, a process-wide variable, so it is not parallel and
// restores it before any parallel test resumes.
func TestNew_DialPolicyWhenDefaultTransportIsReplaced(t *testing.T) {
	type testCase struct {
		name     string
		replaced http.RoundTripper
		assert   func(t *testing.T, c *Client, err error)
	}

	unused := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unused") }

	// keepsHTTP2 asserts the library-built transport negotiates HTTP/2 with
	// net/http's own support, built on that transport alone.
	keepsHTTP2 := func(t *testing.T, c *Client, err error) {
		t.Helper()
		require.NoError(t, err)
		tr := assertGuarded(t, c)
		assert.True(t, tr.ForceAttemptHTTP2, "the library-built transport keeps HTTP/2")
		assert.Nil(t, tr.TLSNextProto, "HTTP/2 is net/http's own, set up for this transport")
	}

	cases := []testCase{
		{
			name: "an application replaced the default with a transport with its own TLSClientConfig",
			replaced: &http.Transport{
				TLSClientConfig: &tls.Config{ServerName: testServerName, MinVersion: tls.VersionTLS12},
			},
			assert: keepsHTTP2,
		},
		{
			name: "an application replaced the default with a transport that turned HTTP/2 off",
			replaced: &http.Transport{
				TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
			},
			assert: keepsHTTP2,
		},
		{
			name: "an application replaced the default with a transport with its own h2 entry",
			replaced: &http.Transport{
				TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{
					"h2": func(string, *tls.Conn) http.RoundTripper {
						return roundTripperFunc(func(*http.Request) (*http.Response, error) {
							return nil, errors.New("unused")
						})
					},
				},
			},
			assert: keepsHTTP2,
		},
		{
			name: "an application wrapped the default transport in its own round tripper",
			replaced: roundTripperFunc(func(*http.Request) (*http.Response, error) {
				return nil, errors.New("unused")
			}),
			assert: func(t *testing.T, c *Client, err error) {
				require.NoError(t, err)
				assertGuarded(t, c)
			},
		},
		{
			name:     "an application gave the default transport a TLS dial of its own",
			replaced: &http.Transport{DialTLSContext: unused},
			assert: func(t *testing.T, c *Client, err error) {
				require.NoError(t, err)
				assertGuarded(t, c)
			},
		},
		{
			name:     "an application gave the default transport a dial of its own",
			replaced: &http.Transport{DialContext: unused},
			assert: func(t *testing.T, c *Client, err error) {
				require.NoError(t, err)
				tr := assertGuarded(t, c)
				assert.NotNil(t, tr.DialContext)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			original := http.DefaultTransport
			http.DefaultTransport = tc.replaced
			t.Cleanup(func() { http.DefaultTransport = original })

			c, err := New(WithDialPolicy(PublicDestinationsOnly()))
			tc.assert(t, c, err)
		})
	}
}
