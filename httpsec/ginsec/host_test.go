package ginsec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// hostSignedInHeader marks a request the test's first factor authenticates.
const hostSignedInHeader = "X-Test-Signed-In"

// hostRun is what serving one request through the host fixture produced.
type hostRun struct {
	status int

	// route is the route the consumer's host router picked, empty when no
	// gin handler ran.
	route string

	// ruleHost is the host the outer chain's interceptors read, innerHost the
	// one a nested chain's read, empty when there is none.
	ruleHost, innerHost string

	// handler is the request the gin handler read through c.Request, nil when
	// none ran; caller is the request value passed to the engine.
	handler, caller *http.Request
}

// TestGin_RulesAndHandlersSeeTheNormalisedHost pins that the gin chain hands
// its rules and the gin handlers behind it a request whose host is ASCII
// lower-cased with every trailing dot removed, port kept, so a permit or a
// protecting host rule judges the host a case-sensitive host router in a gin
// handler routes. The caller's request value, and its URL, are not modified.
func TestGin_RulesAndHandlersSeeTheNormalisedHost(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		rules    []authorize.Rule[httpsec.Request]
		target   string
		host     string // empty keeps the host httptest derives from target
		signedIn bool
		nested   bool // a second chain mounted on the route's group
		assert   func(t *testing.T, run hostRun)
	}

	publicDocs := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithHost("docs.example"), Require: authorize.PermitAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.Authenticated()},
	}

	protectedAdmin := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithHost("admin.example"), Require: authorize.Authenticated()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	permitAll := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	reachesPublic := func(caller string) func(t *testing.T, run hostRun) {
		return func(t *testing.T, run hostRun) {
			t.Helper()
			assert.Equal(t, http.StatusOK, run.status)
			assert.Equal(t, "public", run.route, "the router must route the host the permit rule matched")
			assert.Equal(t, "docs.example", run.ruleHost)
			require.NotNil(t, run.handler)
			assert.Equal(t, "docs.example", run.handler.Host)
			assert.Equal(t, caller, run.caller.Host, "the caller's request value is not mutated")
		}
	}

	refusedAnonymously := func(t *testing.T, run hostRun) {
		t.Helper()
		assert.Equal(t, http.StatusUnauthorized, run.status)
		assert.Empty(t, run.route, "no handler may run for an anonymous request to a protected host")
	}

	handlerHost := func(want, caller string) func(t *testing.T, run hostRun) {
		return func(t *testing.T, run hostRun) {
			t.Helper()
			assert.Equal(t, http.StatusOK, run.status)
			assert.Equal(t, want, run.ruleHost, "the rules read the normalised host")
			require.NotNil(t, run.handler)
			assert.Equal(t, want, run.handler.Host)
			assert.Equal(t, caller, run.caller.Host, "the caller's request value is not mutated")
		}
	}

	cases := []testCase{
		{
			name: "an upper-case host reaches the public route", rules: publicDocs,
			target: "/page", host: "DOCS.example",
			assert: reachesPublic("DOCS.example"),
		},
		{
			name: "a trailing-dot host reaches the public route", rules: publicDocs,
			target: "/page", host: "docs.example.",
			assert: reachesPublic("docs.example."),
		},
		{
			name: "a host with two trailing dots reaches the public route", rules: publicDocs,
			target: "/page", host: "docs.example..",
			assert: reachesPublic("docs.example.."),
		},
		{
			name: "an upper-case protected host is refused anonymously", rules: protectedAdmin,
			target: "/page", host: "ADMIN.example",
			assert: refusedAnonymously,
		},
		{
			name: "an upper-case protected host with a port is refused anonymously", rules: protectedAdmin,
			target: "/page", host: "ADMIN.example:8443",
			assert: refusedAnonymously,
		},
		{
			name: "the handler reached after sign-in reads the normalised host, port kept", rules: protectedAdmin,
			target: "/page", host: "ADMIN.example.:8443", signedIn: true,
			assert: func(t *testing.T, run hostRun) {
				assert.Equal(t, http.StatusOK, run.status)
				assert.Equal(t, "private", run.route)
				require.NotNil(t, run.handler)
				assert.Equal(t, "admin.example:8443", run.handler.Host)
				assert.Equal(t, "ADMIN.example.:8443", run.caller.Host, "the caller's request value is not mutated")
			},
		},
		{
			name: "a non-ASCII host is left unchanged and matches no permit rule", rules: publicDocs,
			target: "/page", host: "docſ.example",
			assert: func(t *testing.T, run hostRun) {
				refusedAnonymously(t, run)
				assert.Equal(t, "docſ.example", run.ruleHost, "a non-ASCII host reaches the rules as sent")
				assert.Equal(t, "docſ.example", run.caller.Host)
			},
		},
		{
			name: "an absolute-form request: the URL's host too, on a URL of its own", rules: permitAll,
			target: "http://DOCS.example.:8080/page",
			assert: func(t *testing.T, run hostRun) {
				handlerHost("docs.example:8080", "DOCS.example.:8080")(t, run)
				assert.Equal(t, "docs.example:8080", run.handler.URL.Host)
				assert.Equal(t, "DOCS.example.:8080", run.caller.URL.Host, "the caller's URL is not mutated")
				assert.NotSame(t, run.caller.URL, run.handler.URL, "the copy must not share the caller's URL")
			},
		},
		{
			name: "an origin-form request keeps an empty URL host", rules: permitAll,
			target: "/page", host: "DOCS.example",
			assert: func(t *testing.T, run hostRun) {
				handlerHost("docs.example", "DOCS.example")(t, run)
				assert.Empty(t, run.handler.URL.Host)
			},
		},
		{
			name: "an IPv6 literal with a port is folded, port kept", rules: permitAll,
			target: "/page", host: "[FE80::1]:8443",
			assert: handlerHost("[fe80::1]:8443", "[FE80::1]:8443"),
		},
		{
			name: "an already normal host is handed on as it is", rules: permitAll,
			target: "/page", host: "docs.example",
			assert: handlerHost("docs.example", "docs.example"),
		},
		{
			name: "an empty host stays empty", rules: permitAll,
			target: "/page", host: "",
			assert: func(t *testing.T, run hostRun) {
				handlerHost("", "")(t, run)
			},
		},
		{
			name: "nested chains see the same host", rules: permitAll,
			target: "/page", host: "ADMIN.example...:8443", nested: true,
			assert: func(t *testing.T, run hostRun) {
				handlerHost("admin.example:8443", "ADMIN.example...:8443")(t, run)
				assert.Equal(t, "admin.example:8443", run.innerHost, "the nested chain reads the host the outer one judged")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var run hostRun

			seeHost := func(into *string) httpsec.Interceptor {
				return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					*into = ex.Request.Host()

					if ex.Request.Header(hostSignedInHeader) != "" {
						ex.SetContext(httpsec.WithCaller(ex.Context(), &authenticate.Authentication{
							Principal: testPrincipal(),
							Time:      time.Now(),
						}))
					}

					return next(ex)
				})
			}

			outer := newChain(t,
				httpsec.RegisterInterceptor(seeHost(&run.ruleHost), httpsec.OrderBearerToken),
				httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), tc.rules...),
			)

			eng := gin.New()
			eng.Use(ginsec.Middleware(outer))

			g := eng.Group("/")
			if tc.nested {
				inner := newChain(t, httpsec.RegisterInterceptor(seeHost(&run.innerHost), httpsec.OrderBearerToken))
				g.Use(ginsec.Middleware(inner))
			}

			// The consumer's host router compares the host exactly, as
			// net/http's ServeMux does.
			g.GET("/page", func(gc *gin.Context) {
				run.handler = gc.Request
				if gc.Request.Host == "docs.example" {
					run.route = "public"
				} else {
					run.route = "private"
				}

				gc.Status(http.StatusOK)
			})

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, tc.target, nil)
			if tc.host != "" || tc.target[0] == '/' {
				req.Host = tc.host
			}

			if tc.signedIn {
				req.Header.Set(hostSignedInHeader, "yes")
			}

			run.caller = req
			run.status = serve(eng, req).Code

			tc.assert(t, run)
		})
	}
}
