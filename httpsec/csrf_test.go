package httpsec_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// csrfTarget is the application route the CSRF tests post to.
const csrfTarget = "https://app.example.com/settings"

// csrfRequest is a request for target carrying headers, with a URL-encoded
// body when body is not "".
func csrfRequest(ctx context.Context, method, target string, headers map[string]string, body string) *http.Request {
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}

	req := httptest.NewRequestWithContext(ctx, method, target, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}

	for name, value := range headers {
		req.Header.Set(name, value)
	}

	return req
}

// refusedCrossSite asserts the request was refused as cross-site and never
// reached the handler.
func refusedCrossSite(t *testing.T, s served) {
	t.Helper()

	require.ErrorIs(t, s.err, httpsec.ErrCrossSiteRequest)
	assert.False(t, s.handlerRan, "a refused request never reaches the handler")
}

// passedCSRF asserts the request reached the handler.
func passedCSRF(t *testing.T, s served) {
	t.Helper()

	require.NoError(t, s.err)
	assert.True(t, s.handlerRan)
}

func TestCSRF_FetchMetadata(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		options func(t *testing.T) []httpsec.Option
		request func(ctx context.Context) *http.Request

		// oracle runs the request through net/http.CrossOriginProtection too
		// and requires the same verdict. It is false only where scrty departs
		// from it on purpose: the request's scheme and default port count, and
		// the request's own origin is the one the chain resolved.
		oracle bool
		assert func(t *testing.T, s served)
	}

	post := func(headers map[string]string) func(ctx context.Context) *http.Request {
		return func(ctx context.Context) *http.Request {
			return csrfRequest(ctx, http.MethodPost, csrfTarget, headers, "")
		}
	}

	with := func(method string, headers map[string]string) func(ctx context.Context) *http.Request {
		return func(ctx context.Context) *http.Request {
			return csrfRequest(ctx, method, csrfTarget, headers, "")
		}
	}

	site := func(v string) map[string]string { return map[string]string{"Sec-Fetch-Site": v} }
	origin := func(v string) map[string]string { return map[string]string{"Origin": v} }

	cases := []testCase{
		{name: "cross-site form post", request: post(site("cross-site")), oracle: true, assert: refusedCrossSite},
		{name: "same-origin passes", request: post(site("same-origin")), oracle: true, assert: passedCSRF},
		{name: "none (user-initiated) passes", request: post(site("none")), oracle: true, assert: passedCSRF},
		{
			name:    "same-site from an untrusted origin",
			request: post(map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://blog.example.com"}),
			oracle:  true, assert: refusedCrossSite,
		},
		{name: "an unknown Sec-Fetch-Site value", request: post(site("other")), oracle: true, assert: refusedCrossSite},
		{
			name:    "cross-site even with the request's own Origin",
			request: post(map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://app.example.com"}),
			oracle:  true, assert: refusedCrossSite,
		},
		{name: "older browser from another origin", request: post(origin("https://evil.example")), oracle: true, assert: refusedCrossSite},
		{name: "older browser from the request's own origin", request: post(origin("https://app.example.com")), oracle: true, assert: passedCSRF},
		{name: "Origin null", request: post(origin("null")), oracle: true, assert: refusedCrossSite},
		{name: "a port that differs", request: post(origin("https://app.example.com:8443")), oracle: true, assert: refusedCrossSite},
		{
			name: "a non-default port that matches",
			request: func(ctx context.Context) *http.Request {
				return csrfRequest(ctx, http.MethodPost, "https://app.example.com:8443/settings",
					origin("https://app.example.com:8443"), "")
			},
			oracle: true, assert: passedCSRF,
		},
		{name: "a non-browser client with neither header", request: post(nil), oracle: true, assert: passedCSRF},
		{name: "a cross-site GET", request: with(http.MethodGet, site("cross-site")), oracle: true, assert: passedCSRF},
		{name: "a cross-site HEAD", request: with(http.MethodHead, site("cross-site")), oracle: true, assert: passedCSRF},
		{name: "a cross-site OPTIONS", request: with(http.MethodOptions, site("cross-site")), oracle: true, assert: passedCSRF},
		{name: "a lower-case get is unsafe", request: with("get", site("cross-site")), oracle: true, assert: refusedCrossSite},
		{name: "PROPFIND is unsafe", request: with("PROPFIND", site("cross-site")), oracle: true, assert: refusedCrossSite},
		{name: "a cross-site PUT", request: with(http.MethodPut, site("cross-site")), oracle: true, assert: refusedCrossSite},
		{name: "a cross-site PATCH", request: with(http.MethodPatch, site("cross-site")), oracle: true, assert: refusedCrossSite},
		{name: "a cross-site DELETE", request: with(http.MethodDelete, site("cross-site")), oracle: true, assert: refusedCrossSite},
		{
			// net/http compares the Origin's host and port with Host as they
			// are written, so it refuses this; scrty normalises the default
			// port away as CORS does.
			name:    "an Origin naming the default port matches the host without it",
			request: post(origin("https://app.example.com:443")),
			assert:  passedCSRF,
		},
		{
			// net/http ignores the scheme and fails open here; scrty compares
			// it with the scheme the chain resolved.
			name:    "an http Origin against an https request",
			request: post(origin("http://app.example.com")),
			assert:  refusedCrossSite,
		},
		{
			name: "behind a trusted proxy, the Origin is compared with the forwarded scheme and host",
			options: func(*testing.T) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
					Prefixes: proxyNet,
					Headers: httpsec.XForwarded(httpsec.ForwardedFor, httpsec.ForwardedProto,
						httpsec.ForwardedHost("app.example.com")),
				})}
			},
			request: proxiedPost,
			assert:  passedCSRF,
		},
		{
			name:    "the same request without trusted proxies is compared with the request as received",
			request: proxiedPost,
			assert:  refusedCrossSite,
		},
		{
			name: "login CSRF: no credential is checked and no session is created",
			options: func(t *testing.T) []httpsec.Option {
				// No expectation is set on the harness's mocks, so checking a
				// credential or storing a session fails the test.
				h := newAuthHarness(t)

				return []httpsec.Option{httpsec.EnableFormLogin(h.formLoginDeps())}
			},
			request: func(ctx context.Context) *http.Request {
				return csrfRequest(ctx, http.MethodPost, "https://app.example.com"+httpsec.DefaultLoginPath,
					site("cross-site"), "username=ada&password=attacker")
			},
			oracle: true, assert: refusedCrossSite,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			opts := []httpsec.Option{httpsec.EnableCSRFProtection()}
			if tc.options != nil {
				opts = append(opts, tc.options(t)...)
			}

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			req := tc.request(t.Context())

			if tc.oracle {
				oracleErr := http.NewCrossOriginProtection().Check(req)
				ours := serve(t, chain, req)
				assert.Equal(t, oracleErr == nil, ours.err == nil,
					"net/http.CrossOriginProtection and the chain disagree (oracle: %v, chain: %v)", oracleErr, ours.err)
				tc.assert(t, ours)

				return
			}

			tc.assert(t, serve(t, chain, req))
		})
	}
}

// proxiedPost is a POST that reached the application over plain HTTP for
// 10.20.1.5:8080 from a proxy in proxyNet, which forwarded https and
// app.example.com, from a browser page on https://app.example.com without
// Fetch Metadata.
func proxiedPost(ctx context.Context) *http.Request {
	req := csrfRequest(ctx, http.MethodPost, "http://10.20.1.5:8080/settings", map[string]string{
		"Origin":            "https://app.example.com",
		"X-Forwarded-For":   "203.0.113.7",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "app.example.com",
	}, "")
	req.RemoteAddr = "10.20.0.2:41000"

	return req
}

func TestCSRF_TrustedOrigins(t *testing.T) {
	t.Parallel()

	const api = "https://api.example.com/orders"

	type testCase struct {
		name    string
		opts    []httpsec.Option
		headers map[string]string

		// assert receives New's error, and the request's outcome when New
		// built the chain.
		assert func(t *testing.T, s served, err error)
	}

	cors := func(origins ...string) httpsec.Option {
		return httpsec.EnableCORS(httpsec.CORSPolicy{AllowedOrigins: origins})
	}

	sameSite := func(origin string) map[string]string {
		return map[string]string{"Sec-Fetch-Site": "same-site", "Origin": origin}
	}

	passes := func(t *testing.T, s served, err error) {
		require.NoError(t, err)
		passedCSRF(t, s)
	}

	refused := func(t *testing.T, s served, err error) {
		require.NoError(t, err)
		refusedCrossSite(t, s)
	}

	misconfigured := func(names ...string) func(t *testing.T, _ served, err error) {
		return func(t *testing.T, _ served, err error) {
			require.ErrorIs(t, err, httpsec.ErrConfig)

			for _, n := range names {
				assert.ErrorContains(t, err, n)
			}
		}
	}

	cases := []testCase{
		{
			name:    "a sibling frontend CORS allows passes on same-site",
			opts:    []httpsec.Option{cors("https://app.example.com"), httpsec.EnableCSRFProtection()},
			headers: sameSite("https://app.example.com"),
			assert:  passes,
		},
		{
			name:    "CORS origins are trusted whatever the order of the options",
			opts:    []httpsec.Option{httpsec.EnableCSRFProtection(), cors("https://app.example.com")},
			headers: sameSite("https://app.example.com"),
			assert:  passes,
		},
		{
			name: "the consumer stops CORS origins being trusted",
			opts: []httpsec.Option{
				cors("https://app.example.com"),
				httpsec.EnableCSRFProtection(httpsec.WithoutCORSOriginsTrustedForCSRF()),
			},
			headers: sameSite("https://app.example.com"),
			assert:  refused,
		},
		{
			name:    "an unlisted same-site sibling is refused",
			opts:    []httpsec.Option{cors("https://app.example.com"), httpsec.EnableCSRFProtection()},
			headers: sameSite("https://blog.example.com"),
			assert:  refused,
		},
		{
			name:    "CORS * trusts nothing",
			opts:    []httpsec.Option{cors("*"), httpsec.EnableCSRFProtection()},
			headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"},
			assert:  refused,
		},
		{
			name: "an origin a CORS pattern matches is trusted",
			opts: []httpsec.Option{
				httpsec.EnableCORS(httpsec.CORSPolicy{}, httpsec.WithOriginPattern("https://*.example.com")),
				httpsec.EnableCSRFProtection(),
			},
			headers: sameSite("https://shop.example.com"),
			assert:  passes,
		},
		{
			name: "a pattern still matches one label only",
			opts: []httpsec.Option{
				httpsec.EnableCORS(httpsec.CORSPolicy{}, httpsec.WithOriginPattern("https://*.example.com")),
				httpsec.EnableCSRFProtection(),
			},
			headers: sameSite("https://a.shop.example.com"),
			assert:  refused,
		},
		{
			name:    "an added origin is trusted, normalised",
			opts:    []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("HTTPS://Partner.Example:443"))},
			headers: map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://partner.example"},
			assert:  passes,
		},
		{
			name:    "an added origin is trusted without Fetch Metadata",
			opts:    []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("https://partner.example"))},
			headers: map[string]string{"Origin": "https://partner.example"},
			assert:  passes,
		},
		{
			name: "an added origin stays trusted when CORS origins are not",
			opts: []httpsec.Option{
				cors("https://app.example.com"),
				httpsec.EnableCSRFProtection(
					httpsec.WithoutCORSOriginsTrustedForCSRF(),
					httpsec.WithCSRFTrustedOrigins("https://partner.example"),
				),
			},
			headers: sameSite("https://partner.example"),
			assert:  passes,
		},
		{
			name:    "an untrusted origin without Fetch Metadata is refused",
			opts:    []httpsec.Option{cors("https://app.example.com"), httpsec.EnableCSRFProtection()},
			headers: map[string]string{"Origin": "https://evil.example"},
			assert:  refused,
		},
		{
			name:   "the null origin cannot be trusted",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("null"))},
			assert: misconfigured("WithCSRFTrustedOrigins", `"null"`),
		},
		{
			name:   "* cannot be trusted",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("*"))},
			assert: misconfigured("WithCSRFTrustedOrigins", `"*"`),
		},
		{
			name:   "a pattern cannot be trusted",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("https://*.example.com"))},
			assert: misconfigured("WithCSRFTrustedOrigins", `"https://*.example.com"`),
		},
		{
			name:   "an origin with a path cannot be trusted",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("https://partner.example/"))},
			assert: misconfigured("WithCSRFTrustedOrigins", `"https://partner.example/"`),
		},
		{
			name:   "no origin at all",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins())},
			assert: misconfigured("WithCSRFTrustedOrigins"),
		},
		{
			name:   "CSRF protection enabled twice",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(), httpsec.EnableCSRFProtection()},
			assert: misconfigured("EnableCSRFProtection"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(tc.opts...)
			if err != nil {
				tc.assert(t, served{}, err)

				return
			}

			tc.assert(t, serve(t, chain, csrfRequest(t.Context(), http.MethodPost, api, tc.headers, "")), nil)
		})
	}
}

func TestCSRF_RefusesCleartextTrustedOrigin(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   []httpsec.Option
		assert func(t *testing.T, chain *httpsec.Chain, err error)
	}

	cors := func(o ...string) httpsec.Option {
		return httpsec.EnableCORS(httpsec.CORSPolicy{AllowedOrigins: o})
	}

	// inherited is the refusal of a cleartext origin CSRF protection took from
	// CORS: it names the origin and both ways out.
	inherited := func(origin string) func(t *testing.T, _ *httpsec.Chain, err error) {
		return func(t *testing.T, _ *httpsec.Chain, err error) {
			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, `"`+origin+`"`)
			assert.ErrorContains(t, err, "cleartext")
			assert.ErrorContains(t, err, "WithCleartextOrigins")
			assert.ErrorContains(t, err, "WithoutCORSOriginsTrustedForCSRF")
		}
	}

	// listed is the refusal of a cleartext origin the consumer listed, for
	// which turning inheritance off would not help, so it is not named.
	listed := func(origin string) func(t *testing.T, _ *httpsec.Chain, err error) {
		return func(t *testing.T, _ *httpsec.Chain, err error) {
			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.ErrorContains(t, err, `"`+origin+`"`)
			assert.ErrorContains(t, err, "cleartext")
			assert.ErrorContains(t, err, "WithCleartextOrigins")
			assert.NotContains(t, err.Error(), "WithoutCORSOriginsTrustedForCSRF")
		}
	}

	post := func(t *testing.T, chain *httpsec.Chain, fetchSite, origin string) served {
		t.Helper()

		return serve(t, chain, csrfRequest(t.Context(), http.MethodPost, csrfTarget,
			map[string]string{"Sec-Fetch-Site": fetchSite, "Origin": origin}, ""))
	}

	// trusted builds, and a same-site POST from origin passes.
	trusted := func(origin string) func(t *testing.T, chain *httpsec.Chain, err error) {
		return func(t *testing.T, chain *httpsec.Chain, err error) {
			require.NoError(t, err)
			passedCSRF(t, post(t, chain, "same-site", origin))
		}
	}

	// untrusted builds, and a cross-site POST from origin is refused.
	untrusted := func(origin string) func(t *testing.T, chain *httpsec.Chain, err error) {
		return func(t *testing.T, chain *httpsec.Chain, err error) {
			require.NoError(t, err)
			refusedCrossSite(t, post(t, chain, "cross-site", origin))
		}
	}

	cases := []testCase{
		{
			name:   "a cleartext origin inherited from CORS",
			opts:   []httpsec.Option{cors("http://app.example.com"), httpsec.EnableCSRFProtection()},
			assert: inherited("http://app.example.com"),
		},
		{
			name:   "a cleartext origin inherited from CORS enabled after CSRF protection",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(), cors("HTTP://App.Example.com:8080")},
			assert: inherited("http://app.example.com:8080"),
		},
		{
			name: "a cleartext pattern inherited from CORS",
			opts: []httpsec.Option{
				httpsec.EnableCORS(httpsec.CORSPolicy{}, httpsec.WithOriginPattern("http://*.example.com")),
				httpsec.EnableCSRFProtection(),
			},
			assert: inherited("http://*.example.com"),
		},
		{
			name:   "a cleartext origin listed",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://intranet.example"))},
			assert: listed("http://intranet.example"),
		},
		{
			name:   "a cleartext origin listed in upper case with a port",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("HTTP://Intranet.Example:8080"))},
			assert: listed("http://intranet.example:8080"),
		},
		{
			name:   "a look-alike loopback origin listed",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://localhost.example.com"))},
			assert: listed("http://localhost.example.com"),
		},
		{
			name: "a cleartext origin both listed and inherited is reported as listed",
			opts: []httpsec.Option{
				cors("http://app.example.com"),
				httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://app.example.com")),
			},
			assert: listed("http://app.example.com"),
		},
		{
			name: "CORS opted in to a credentialed cleartext origin",
			opts: []httpsec.Option{
				httpsec.EnableCORS(httpsec.CORSPolicy{AllowedOrigins: []string{"http://app.example.com"}, AllowCredentials: true}),
				httpsec.WithCleartextOrigins(),
				httpsec.EnableCSRFProtection(),
			},
			assert: trusted("http://app.example.com"),
		},
		{
			name: "inheritance turned off",
			opts: []httpsec.Option{
				cors("http://app.example.com"),
				httpsec.EnableCSRFProtection(httpsec.WithoutCORSOriginsTrustedForCSRF()),
			},
			assert: untrusted("http://app.example.com"),
		},
		{
			name:   "localhost listed",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://localhost:3000"))},
			assert: trusted("http://localhost:3000"),
		},
		{
			name:   "an IPv6 loopback origin listed",
			opts:   []httpsec.Option{httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://[::1]:8080"))},
			assert: trusted("http://[::1]:8080"),
		},
		{
			name:   "a loopback address inherited from CORS",
			opts:   []httpsec.Option{cors("http://127.0.0.1:5173"), httpsec.EnableCSRFProtection()},
			assert: trusted("http://127.0.0.1:5173"),
		},
		{
			name:   "a secure origin inherited from CORS",
			opts:   []httpsec.Option{cors(allowedOrigin), httpsec.EnableCSRFProtection()},
			assert: trusted(allowedOrigin),
		},
		{
			name:   "the CORS wildcard trusts nothing and is not refused",
			opts:   []httpsec.Option{cors("*"), httpsec.EnableCSRFProtection()},
			assert: untrusted("http://evil.example"),
		},
		{
			name: "a cleartext origin listed and opted in",
			opts: []httpsec.Option{
				httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://intranet.example")),
				httpsec.WithCleartextOrigins(),
			},
			assert: trusted("http://intranet.example"),
		},
		{
			name: "opted in before CSRF protection",
			opts: []httpsec.Option{
				httpsec.WithCleartextOrigins(),
				httpsec.EnableCSRFProtection(httpsec.WithCSRFTrustedOrigins("http://intranet.example")),
			},
			assert: trusted("http://intranet.example"),
		},
		{
			name: "a cleartext pattern inherited and opted in",
			opts: []httpsec.Option{
				httpsec.EnableCORS(httpsec.CORSPolicy{}, httpsec.WithOriginPattern("http://*.example.com")),
				httpsec.EnableCSRFProtection(),
				httpsec.WithCleartextOrigins(),
			},
			assert: trusted("http://a.example.com"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(tc.opts...)
			tc.assert(t, chain, err)
		})
	}
}

// TestCSRF_SameOriginAfterHostNormalisation pins the spec scenario "Same-origin
// check after normalisation": a browser without Fetch Metadata that posts from
// a page on a trailing-dot or upper-case host to that same host passes, because
// the Origin's host and the request's host are compared with both normalised
// as the chain normalises the request (ASCII case, every trailing dot). The
// normalisation must not open a cross-origin pass: another host, port or
// scheme, and a host that only Unicode case folding would equate, are still
// refused. Rows run through Middleware, which normalises the request's host,
// unless direct is set, where the request is adapted by NewHTTPRequest alone
// and its host is compared as sent.
func TestCSRF_SameOriginAfterHostNormalisation(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		host   string // the request's Host; the request is https
		origin string
		direct bool
		assert func(t *testing.T, status int, handlerRan bool)
	}

	passes := func(t *testing.T, status int, handlerRan bool) {
		t.Helper()
		assert.Equal(t, http.StatusOK, status)
		assert.True(t, handlerRan, "a same-origin post reaches the handler")
	}
	refused := func(t *testing.T, status int, handlerRan bool) {
		t.Helper()
		assert.Equal(t, http.StatusForbidden, status)
		assert.False(t, handlerRan, "a cross-origin post never reaches the handler")
	}

	cases := []testCase{
		{name: "trailing-dot page posting to its own trailing-dot host", host: "docs.example.", origin: "https://docs.example.", assert: passes},
		{name: "trailing-dot page posting to the host without the dot", host: "docs.example", origin: "https://docs.example.", assert: passes},
		{name: "page without the dot posting to a trailing-dot host", host: "docs.example.", origin: "https://docs.example", assert: passes},
		{name: "upper-case trailing-dot host", host: "DOCS.Example.", origin: "https://docs.example.", assert: passes},
		{name: "several trailing dots with the default port", host: "docs.example..:443", origin: "https://DOCS.example..", assert: passes},
		{name: "a trailing-dot host compared as sent, without Middleware", host: "docs.example.", origin: "https://docs.example", direct: true, assert: passes},
		{name: "the same host still passes", host: "docs.example", origin: "https://docs.example", assert: passes},
		{name: "another host with a trailing dot", host: "docs.example.", origin: "https://evil.example.", assert: refused},
		{name: "a suffix of the host", host: "docs.example.", origin: "https://example.", assert: refused},
		{name: "another host in upper case", host: "docs.example", origin: "https://EVIL.example", assert: refused},
		{name: "a port that differs", host: "docs.example.", origin: "https://docs.example.:8443", assert: refused},
		{name: "an http page against an https request", host: "docs.example.", origin: "http://docs.example.", assert: refused},
		{name: "long s is not s", host: "docs.example", origin: "https://docſ.example", assert: refused},
		{name: "the Kelvin sign is not k", host: "key.example", origin: "https://Key.example", assert: refused},
		{name: "the Kelvin sign is not k, without Middleware", host: "key.example", origin: "https://Key.example", direct: true, assert: refused},
		{name: "a non-ASCII request host matches no ASCII origin", host: "docſ.example", origin: "https://docs.example", assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(httpsec.EnableCSRFProtection())
			require.NoError(t, err)

			req := csrfRequest(t.Context(), http.MethodPost, "https://docs.example/settings",
				map[string]string{"Origin": tc.origin}, "")
			req.Host = tc.host

			if tc.direct {
				out := serve(t, chain, req)
				status := http.StatusOK
				if out.err != nil {
					status = httpsec.StatusForError(out.err)
				}
				tc.assert(t, status, out.handlerRan)

				return
			}

			ran := false
			rec := httptest.NewRecorder()
			chain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				ran = true
				w.WriteHeader(http.StatusOK)
			})).ServeHTTP(rec, req)

			tc.assert(t, rec.Code, ran)
		})
	}
}
