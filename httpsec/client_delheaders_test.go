package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// removalProbe is what a chain with the trusted-proxy stage recorded around an
// interceptor that removed X-Probe: whether the request offered DelHeaders to
// it, and what an inner interceptor then read.
type removalProbe struct {
	canRemove bool
	header    string
	lines     []string
	other     string
	forwarded string
	cookie    string
	cookieOK  bool
}

// noopRemoverRequest can remove headers, but its DelHeaders changes nothing, so
// a header it still returns is hidden only if the chain's wrapper hides it.
type noopRemoverRequest struct{ stubRequest }

func (noopRemoverRequest) DelHeaders(func(name string) bool) {}

func TestTrustedProxies_InterceptorCanRemoveHeader(t *testing.T) {
	t.Parallel()

	tp := httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
	}

	type testCase struct {
		name string
		// remove names the headers the first interceptor removes, one
		// DelHeaders call each, in order.
		remove []string
		// nilFirst makes it call DelHeaders(nil) before those.
		nilFirst bool
		// request builds the adapter request and, when it is a net/http
		// request, the one a route behind the chain reads.
		request func() (httpsec.Request, *http.Request)
		assert  func(t *testing.T, p removalProbe, routeSees string)
	}

	httpReq := func() (httpsec.Request, *http.Request) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = "127.0.0.1:4321"
		req.Header.Set("X-Probe", "secret")
		req.Header.Set("X-Other", "kept")
		req.Header.Set("Cookie", "sid=abc")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")

		return httpsec.NewHTTPRequest(req), req
	}

	cases := []testCase{
		{
			name:    "route and inner interceptor no longer see the header",
			remove:  []string{"X-Probe"},
			request: httpReq,
			assert: func(t *testing.T, p removalProbe, routeSees string) {
				assert.True(t, p.canRemove, "the wrapper must offer DelHeaders")
				assert.Empty(t, routeSees)
				assert.Empty(t, p.header)
				assert.Empty(t, p.lines)
			},
		},
		{
			name:    "another header is left alone",
			remove:  []string{"X-Probe"},
			request: httpReq,
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.Equal(t, "kept", p.other)
			},
		},
		{
			name:    "removal matches the name case-insensitively",
			remove:  []string{"x-probe"},
			request: httpReq,
			assert: func(t *testing.T, p removalProbe, routeSees string) {
				assert.Empty(t, p.header)
				assert.Empty(t, routeSees)
			},
		},
		{
			name:    "a removed Cookie header hides the cookies",
			remove:  []string{"Cookie"},
			request: httpReq,
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.False(t, p.cookieOK)
				assert.Empty(t, p.cookie)
			},
		},
		{
			name:    "another header's removal leaves cookies readable",
			remove:  []string{"X-Probe"},
			request: httpReq,
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.True(t, p.cookieOK)
				assert.Equal(t, "abc", p.cookie)
			},
		},
		{
			name:     "a nil match does not panic and removes nothing",
			remove:   []string{"X-Probe"},
			nilFirst: true,
			request:  httpReq,
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.Empty(t, p.header, "the later non-nil removal still applies")
			},
		},
		{
			name:     "a nil match alone leaves the header readable",
			nilFirst: true,
			request:  httpReq,
			assert: func(t *testing.T, p removalProbe, routeSees string) {
				assert.True(t, p.canRemove)
				assert.Equal(t, "secret", p.header)
				assert.Equal(t, "secret", routeSees)
			},
		},
		{
			name:   "a hidden forwarded header and a removed header are both hidden",
			remove: []string{"X-Probe"},
			request: func() (httpsec.Request, *http.Request) {
				return noopRemoverRequest{stubRequest{
					clientIP: "127.0.0.1",
					headers: map[string]string{
						"X-Probe": "secret", "X-Other": "kept", "X-Forwarded-For": "203.0.113.9",
					},
				}}, nil
			},
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.Empty(t, p.forwarded, "the consumed forwarded header stays hidden")
				assert.Empty(t, p.header, "the removed header is hidden too")
				assert.Equal(t, "kept", p.other)
			},
		},
		{
			name:   "two sequential removals each hide their own header",
			remove: []string{"X-Probe", "X-Other"},
			request: func() (httpsec.Request, *http.Request) {
				return noopRemoverRequest{stubRequest{
					clientIP: "127.0.0.1",
					headers: map[string]string{
						"X-Probe": "secret", "X-Other": "kept", "X-Forwarded-For": "203.0.113.9",
					},
				}}, nil
			},
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.Empty(t, p.header)
				assert.Empty(t, p.other)
			},
		},
		{
			// The wrapper offers DelHeaders only when the wrapped request can
			// remove headers, so an interceptor never gets a false promise.
			name:   "wrapped request that cannot remove offers no DelHeaders and keeps the header readable",
			remove: []string{"X-Probe"},
			request: func() (httpsec.Request, *http.Request) {
				return stubRequest{
					clientIP: "127.0.0.1",
					headers:  map[string]string{"X-Probe": "secret", "X-Other": "kept"},
					cookies:  map[string]string{"sid": "abc"},
				}, nil
			},
			assert: func(t *testing.T, p removalProbe, _ string) {
				assert.False(t, p.canRemove, "the wrapper must not offer DelHeaders")
				assert.Equal(t, "secret", p.header)
				assert.Equal(t, []string{"secret"}, p.lines)
				assert.Equal(t, "kept", p.other)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var p removalProbe

			remover := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				dh, ok := ex.Request.(interface{ DelHeaders(func(string) bool) })
				p.canRemove = ok

				if ok && tc.nilFirst {
					dh.DelHeaders(nil)
				}

				if ok {
					for _, name := range tc.remove {
						dh.DelHeaders(func(h string) bool { return strings.EqualFold(h, name) })
					}
				}

				return next(ex)
			})

			inner := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				p.header = ex.Request.Header("X-Probe")
				p.lines = ex.Request.HeaderValues("X-Probe")
				p.other = ex.Request.Header("X-Other")
				p.forwarded = ex.Request.Header("X-Forwarded-For")
				p.cookie, p.cookieOK = ex.Request.Cookie("sid")

				return next(ex)
			})

			chain, err := httpsec.New(
				httpsec.EnableTrustedProxies(tp),
				httpsec.RegisterInterceptor(remover, httpsec.OrderBearerToken),
				httpsec.RegisterInterceptor(inner, httpsec.After(httpsec.OrderBearerToken)),
			)
			require.NoError(t, err)

			adapter, raw := tc.request()

			var routeSees string

			run := chain.Assemble(func(*httpsec.Exchange) error {
				if raw != nil {
					routeSees = raw.Header.Get("X-Probe")
				}

				return nil
			})
			require.NoError(t, run(httpsec.NewExchange(t.Context(), adapter, httpsec.NewHTTPResponseWriter(httptest.NewRecorder()))))

			tc.assert(t, p, routeSees)
		})
	}
}
