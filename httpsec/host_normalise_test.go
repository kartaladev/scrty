package httpsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// routedRun is what one request through the chain and the router produced.
type routedRun struct {
	status int

	// route is the router's handler that ran, empty when none did;
	// handlerHost the Host that handler read.
	route       string
	handlerHost string

	// callerHost and callerURLHost are the Host and URL.Host of the request
	// value handed to the chain's middleware, read after the chain returned.
	callerHost    string
	callerURLHost string
}

// routedTransport sends one GET / with the given host to a server serving h and
// returns what the server's wrapper recorded.
type routedTransport struct {
	name string
	send func(t *testing.T, h http.Handler, host string, signedIn bool) routedRun
}

// TestHostRule_AgreesWithACaseSensitiveRouter pins that the chain's host rules
// and a router that compares hosts exactly (net/http's ServeMux) judge the same
// host. The chain hands its rules and the handler a request whose host is ASCII
// lower-cased with every trailing dot removed, so a permit rule for docs.example
// cannot let "DOCS.example" or "docs.example." reach the private catch-all
// anonymously, a rule protecting admin.example still protects
// "ADMIN.example:8443", and the request value the caller passed in is left as
// it was sent. Every row runs over HTTP/1.1 and over HTTP/2 with TLS, except the
// non-ASCII row: net/http's client rewrites such a host into punycode, so it is
// sent as raw cleartext HTTP/2 frames.
func TestHostRule_AgreesWithACaseSensitiveRouter(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// rules are the chain's authorization rules; host the request's;
		// signedIn whether a consumer first factor authenticates it.
		rules      []authorize.Rule[httpsec.Request]
		host       string
		signedIn   bool
		transports []routedTransport
		assert     func(t *testing.T, run routedRun)
	}

	publicDocs := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithHost("docs.example"), Require: authorize.PermitAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.Authenticated()},
	}

	protectedAdmin := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithHost("admin.example"), Require: authorize.Authenticated()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	both := []routedTransport{http1Transport(), http2TLSTransport()}

	reachesPublic := func(t *testing.T, run routedRun) {
		t.Helper()
		assert.Equal(t, http.StatusOK, run.status)
		assert.Equal(t, "public", run.route, "the router must route the host the permit rule matched")
		assert.Equal(t, "docs.example", run.handlerHost)
	}

	cases := []testCase{
		{
			name:       "an upper-case host reaches the public route",
			rules:      publicDocs,
			host:       "DOCS.example",
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				reachesPublic(t, run)
				assert.Equal(t, "DOCS.example", run.callerHost, "the caller's request value is not mutated")
			},
		},
		{
			name:       "a trailing-dot host reaches the public route",
			rules:      publicDocs,
			host:       "docs.example.",
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				reachesPublic(t, run)
				assert.Equal(t, "docs.example.", run.callerHost, "the caller's request value is not mutated")
			},
		},
		{
			name:       "an upper-case protected host with a port is refused anonymously",
			rules:      protectedAdmin,
			host:       "ADMIN.example:8443",
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				assert.Equal(t, http.StatusUnauthorized, run.status)
				assert.Empty(t, run.route, "no handler may run for an anonymous request to a protected host")
			},
		},
		{
			name:       "the handler reached after sign-in reads the normalised host, port kept",
			rules:      protectedAdmin,
			host:       "ADMIN.example:8443",
			signedIn:   true,
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				assert.Equal(t, http.StatusOK, run.status)
				assert.Equal(t, "private", run.route)
				assert.Equal(t, "admin.example:8443", run.handlerHost)
				assert.Equal(t, "ADMIN.example:8443", run.callerHost, "the caller's request value is not mutated")
			},
		},
		{
			name:       "a host with two trailing dots reaches the public route",
			rules:      publicDocs,
			host:       "docs.example..",
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				// Every trailing dot is removed, so the rules and the router
				// both see "docs.example".
				reachesPublic(t, run)
				assert.Equal(t, "docs.example..", run.callerHost, "the caller's request value is not mutated")
			},
		},
		{
			name:       "a protected host with three trailing dots and a port is refused anonymously",
			rules:      protectedAdmin,
			host:       "ADMIN.example...:8443",
			transports: both,
			assert: func(t *testing.T, run routedRun) {
				assert.Equal(t, http.StatusUnauthorized, run.status)
				assert.Empty(t, run.route, "no handler may run for an anonymous request to a protected host")
			},
		},
		{
			name:       "a non-ASCII host is left unchanged and matches no permit rule",
			rules:      publicDocs,
			host:       "docſ.example",
			transports: []routedTransport{h2cRawTransport()},
			assert: func(t *testing.T, run routedRun) {
				assert.Equal(t, http.StatusUnauthorized, run.status)
				assert.Empty(t, run.route)
				assert.Equal(t, "docſ.example", run.callerHost)
			},
		},
	}

	for _, tc := range cases {
		for _, tr := range tc.transports {
			t.Run(tc.name+"/"+tr.name, func(t *testing.T) {
				t.Parallel()

				h := hostChainHandler(t, tc.rules)
				tc.assert(t, tr.send(t, h, tc.host, tc.signedIn))
			})
		}
	}
}

// TestMiddleware_LeavesTheCallersRequestUnchanged pins, without a server, that
// the request value handed to the middleware keeps its Host and its URL's host,
// including on an absolute-form request whose URL carries the host: the chain
// works on its own copy, and that copy does not share the caller's URL.
func TestMiddleware_LeavesTheCallersRequestUnchanged(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target string
		host   string
		assert func(t *testing.T, caller, handler *http.Request)
	}

	cases := []testCase{
		{
			name:   "origin-form request",
			target: "/page",
			host:   "DOCS.example.",
			assert: func(t *testing.T, caller, handler *http.Request) {
				assert.Equal(t, "DOCS.example.", caller.Host)
				assert.Empty(t, caller.URL.Host)
				assert.Equal(t, "docs.example", handler.Host)
				assert.Empty(t, handler.URL.Host, "an empty URL host stays empty")
			},
		},
		{
			name:   "absolute-form request",
			target: "http://DOCS.example.:8080/page",
			assert: func(t *testing.T, caller, handler *http.Request) {
				assert.Equal(t, "DOCS.example.:8080", caller.Host)
				assert.Equal(t, "DOCS.example.:8080", caller.URL.Host)
				assert.Equal(t, "docs.example:8080", handler.Host)
				assert.Equal(t, "docs.example:8080", handler.URL.Host)
				assert.NotSame(t, caller.URL, handler.URL, "the copy must not share the caller's URL")
			},
		},
		{
			name:   "already normal host",
			target: "/page",
			host:   "docs.example",
			assert: func(t *testing.T, caller, handler *http.Request) {
				assert.Equal(t, "docs.example", caller.Host)
				assert.Equal(t, "docs.example", handler.Host)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New()
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)
			if tc.host != "" {
				req.Host = tc.host
			}

			var handler *http.Request

			chain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler = r
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(httptest.NewRecorder(), req)

			require.NotNil(t, handler, "the handler must run")
			tc.assert(t, req, handler)
		})
	}
}

// TestMiddleware_NestedChainsSeeTheSameHost pins that a chain mounted inside
// another normalises an already normal host to itself, so the inner rules and
// the handler see the host the outer rules judged, however many trailing dots
// the request carried.
func TestMiddleware_NestedChainsSeeTheSameHost(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		host   string
		assert func(t *testing.T, outer, inner, handler string)
	}

	same := func(want string) func(t *testing.T, outer, inner, handler string) {
		return func(t *testing.T, outer, inner, handler string) {
			t.Helper()
			assert.Equal(t, want, outer)
			assert.Equal(t, want, inner)
			assert.Equal(t, want, handler)
		}
	}

	cases := []testCase{
		{name: "upper case and a trailing dot", host: "DOCS.Example.:8443", assert: same("docs.example:8443")},
		{name: "already normal", host: "docs.example", assert: same("docs.example")},
		{name: "a lone dot", host: ".", assert: same(".")},
		{name: "two trailing dots", host: "admin.example..", assert: same("admin.example")},
		{name: "upper case, three trailing dots and a port", host: "ADMIN.example...:8443", assert: same("admin.example:8443")},
		{name: "a name of two dots", host: "..", assert: same("..")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var outer, inner, handler string

			seeHost := func(into *string) httpsec.Option {
				return httpsec.RegisterInterceptor(httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					*into = ex.Request.Host()

					return next(ex)
				}), httpsec.OrderBearerToken)
			}

			outerChain, err := httpsec.New(seeHost(&outer))
			require.NoError(t, err)
			innerChain, err := httpsec.New(seeHost(&inner))
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Host = tc.host

			outerChain.Middleware()(innerChain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler = r.Host
				w.WriteHeader(http.StatusOK)
			}))).ServeHTTP(httptest.NewRecorder(), req)

			tc.assert(t, outer, inner, handler)
		})
	}
}

// TestMiddleware_NestedChainsProtectTheHostTheInnerRouterSees pins the spec
// scenario "Several trailing dots through nested chains": an outer chain
// protects admin.example, an inner chain with no host rule is mounted under it,
// and the inner ServeMux routes "admin.example/" to the admin handler. A request
// whose host carries several trailing dots must be judged by the outer rule as
// the host the inner router routes, so it is refused anonymously and reaches
// the admin handler, reading the normalised host, only once signed in.
func TestMiddleware_NestedChainsProtectTheHostTheInnerRouterSees(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		host     string
		signedIn bool
		assert   func(t *testing.T, status int, route, handlerHost string)
	}

	refusedAnonymously := func(t *testing.T, status int, route, _ string) {
		t.Helper()
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.Empty(t, route, "no handler may run for an anonymous request to a protected host")
	}

	cases := []testCase{
		{name: "two trailing dots", host: "admin.example..", assert: refusedAnonymously},
		{name: "upper case, three trailing dots and a port", host: "ADMIN.example...:8443", assert: refusedAnonymously},
		{name: "one trailing dot", host: "admin.example.", assert: refusedAnonymously},
		{
			name:     "signed in, the admin handler reads the normalised host",
			host:     "ADMIN.example..:8443",
			signedIn: true,
			assert: func(t *testing.T, status int, route, handlerHost string) {
				assert.Equal(t, http.StatusOK, status)
				assert.Equal(t, "admin", route)
				assert.Equal(t, "admin.example:8443", handlerHost)
			},
		},
		{
			name: "another host passes the outer chain and is routed elsewhere",
			host: "docs.example..",
			assert: func(t *testing.T, status int, route, handlerHost string) {
				assert.Equal(t, http.StatusOK, status)
				assert.Equal(t, "other", route)
				assert.Equal(t, "docs.example", handlerHost)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			firstFactor := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				if ex.Request.Header(signedInHeader) != "" {
					ex.SetContext(httpsec.WithCaller(ex.Context(), &authenticate.Authentication{
						Principal: testPrincipal(),
						Time:      time.Now(),
					}))
				}

				return next(ex)
			})

			outer, err := httpsec.New(
				httpsec.RegisterInterceptor(firstFactor, httpsec.OrderBearerToken),
				httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)),
					authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithHost("admin.example"), Require: authorize.Authenticated()},
					authorize.Rule[httpsec.Request]{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
				),
			)
			require.NoError(t, err)

			inner, err := httpsec.New()
			require.NoError(t, err)

			var route, handlerHost string

			record := func(name string) http.HandlerFunc {
				return func(w http.ResponseWriter, r *http.Request) {
					route, handlerHost = name, r.Host
					w.WriteHeader(http.StatusOK)
				}
			}

			mux := http.NewServeMux()
			mux.HandleFunc("admin.example/", record("admin"))
			mux.HandleFunc("/", record("other"))

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Host = tc.host
			if tc.signedIn {
				req.Header.Set(signedInHeader, "yes")
			}

			rec := httptest.NewRecorder()
			outer.Middleware()(inner.Middleware()(mux)).ServeHTTP(rec, req)

			tc.assert(t, rec.Code, route, handlerHost)
			assert.Equal(t, tc.host, req.Host, "the caller's request value is not mutated")
		})
	}
}

// signedInHeader marks a request the test's first factor authenticates.
const signedInHeader = "X-Test-Signed-In"

// hostChainHandler returns a chain with rules in front of a ServeMux that
// routes "docs.example/" to a public handler and "/" to a private one. Each
// handler records its route and the Host it read on the request's context, so
// the transport's wrapper can report them. A request carrying signedInHeader
// is authenticated by a consumer first factor.
func hostChainHandler(t *testing.T, rules []authorize.Rule[httpsec.Request]) http.Handler {
	t.Helper()

	firstFactor := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		if ex.Request.Header(signedInHeader) != "" {
			ex.SetContext(httpsec.WithCaller(ex.Context(), &authenticate.Authentication{
				Principal: testPrincipal(),
				Time:      time.Now(),
			}))
		}

		return next(ex)
	})

	chain, err := httpsec.New(
		httpsec.RegisterInterceptor(firstFactor, httpsec.OrderBearerToken),
		httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), rules...),
	)
	require.NoError(t, err)

	// The router compares hosts exactly, as net/http's ServeMux does.
	mux := http.NewServeMux()
	mux.HandleFunc("docs.example/", routeRecorder("public"))
	mux.HandleFunc("/", routeRecorder("private"))

	return chain.Middleware()(mux)
}

// routeKey carries the *routedRun a router handler records into.
type routeKey struct{}

func routeRecorder(route string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if run, ok := r.Context().Value(routeKey{}).(*routedRun); ok {
			run.route = route
			run.handlerHost = r.Host
		}

		w.WriteHeader(http.StatusOK)
	}
}

// recordingServer wraps h: it records the status, the route and the caller's
// request after h returns, and sends the record on done.
func recordingServer(h http.Handler, done chan<- routedRun) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		run := &routedRun{}
		rec := &statusRecorder{ResponseWriter: w}

		in := r.WithContext(context.WithValue(r.Context(), routeKey{}, run))
		h.ServeHTTP(rec, in)

		run.status = rec.status
		run.callerHost = in.Host
		run.callerURLHost = in.URL.Host
		done <- *run
	})
}

func awaitRun(t *testing.T, done <-chan routedRun) routedRun {
	t.Helper()

	select {
	case run := <-done:
		return run
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the server never served the request")

		return routedRun{}
	}
}

func http1Transport() routedTransport {
	return routedTransport{name: "HTTP/1.1", send: func(t *testing.T, h http.Handler, host string, signedIn bool) routedRun {
		t.Helper()

		done := make(chan routedRun, 1)
		srv := httptest.NewServer(recordingServer(h, done))
		t.Cleanup(srv.Close)

		return clientGet(t, srv, host, signedIn, 1, done)
	}}
}

func http2TLSTransport() routedTransport {
	return routedTransport{name: "HTTP/2", send: func(t *testing.T, h http.Handler, host string, signedIn bool) routedRun {
		t.Helper()

		done := make(chan routedRun, 1)
		srv := httptest.NewUnstartedServer(recordingServer(h, done))
		srv.EnableHTTP2 = true
		srv.StartTLS()
		t.Cleanup(srv.Close)

		return clientGet(t, srv, host, signedIn, 2, done)
	}}
}

func clientGet(t *testing.T, srv *httptest.Server, host string, signedIn bool, proto int, done <-chan routedRun) routedRun {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/", nil)
	require.NoError(t, err)

	req.Host = host
	if signedIn {
		req.Header.Set(signedInHeader, "yes")
	}

	resp, err := srv.Client().Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	require.Equal(t, proto, resp.ProtoMajor, "the request must travel over HTTP/%d", proto)

	return awaitRun(t, done)
}

func h2cRawTransport() routedTransport {
	return routedTransport{name: "HTTP/2 raw frames", send: func(t *testing.T, h http.Handler, host string, signedIn bool) routedRun {
		t.Helper()
		require.False(t, signedIn, "the raw HTTP/2 sender sends no extra header")

		done := make(chan routedRun, 1)
		srv := httptest.NewUnstartedServer(recordingServer(h, done))

		var protocols http.Protocols
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		srv.Config.Protocols = &protocols
		srv.Start()
		t.Cleanup(srv.Close)

		sendHTTP2Get(t, srv.Listener.Addr().String(), host)

		return awaitRun(t, done)
	}}
}
