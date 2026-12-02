package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

func TestNew_CookieChainNeedsFramingProtection(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		opts   func(f *csrfFixture) []httpsec.Option
		assert func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error)
	}

	const framingOnly = "frame-ancestors 'none'"

	session := func(f *csrfFixture) httpsec.Option {
		return httpsec.RegisterInterceptor(httpsec.NewTestCookieAuthenticator(f.sessions, csrfCookie), httpsec.OrderBearerToken)
	}

	consumer := func(f *csrfFixture) httpsec.Option {
		return httpsec.RegisterInterceptor(consumerCookieAuthenticator{sessions: f.sessions}, httpsec.OrderBearerToken)
	}

	csp := func(value string) httpsec.Option {
		return httpsec.EnableSecurityHeaders(httpsec.WithHeader("Content-Security-Policy", value))
	}

	builds := func(t *testing.T, _ *csrfFixture, chain *httpsec.Chain, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.NotNil(t, chain)
	}

	refusedFraming := func(t *testing.T, _ *csrfFixture, chain *httpsec.Chain, err error) {
		t.Helper()

		require.ErrorIs(t, err, httpsec.ErrConfig)
		assert.Nil(t, chain)
		assert.ErrorContains(t, err, "frame-ancestors")
		assert.ErrorContains(t, err, `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`)
		assert.ErrorContains(t, err, "WithoutSecurityHeaders")
	}

	cases := []testCase{
		{
			name: "session cookie and CSRF with neither option",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection()}
			},
			assert: refusedFraming,
		},
		{
			name: "a consumer's cookie authenticator with neither option",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{consumer(f), httpsec.EnableCSRFProtection()}
			},
			assert: refusedFraming,
		},
		{
			name: "the layer with its defaults builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.EnableSecurityHeaders()}
			},
			assert: builds,
		},
		{
			name: "the framing-only policy builds and a document response carries it",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp(framingOnly)}
			},
			assert: func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
				builds(t, f, chain, err)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example.com/page", nil)
				s := serve(t, chain, req)
				require.NoError(t, s.err)
				assert.Equal(t, framingOnly, s.rec.Header().Get("Content-Security-Policy"))
			},
		},
		{
			name: "named https origins and 'self' build",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors 'self' https://partner.example")}
			},
			assert: builds,
		},
		{
			name: "an http origin is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors http://partner.example")}
			},
			assert: refusedFraming,
		},
		{
			name: "the layer with the CSP removed is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(httpsec.WithoutHeader("Content-Security-Policy"))}
			},
			assert: refusedFraming,
		},
		{
			name: "the layer with a report-only CSP is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(httpsec.WithCSPReportOnly())}
			},
			assert: refusedFraming,
		},
		{
			name: "a CSP without frame-ancestors is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("default-src 'self'")}
			},
			assert: refusedFraming,
		},
		{
			name: "a wildcard frame-ancestors is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors *")}
			},
			assert: refusedFraming,
		},
		{
			name: "framing forbidden only in a route-matched profile is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				profile := httpsec.NewHeaderProfile(httpsec.WithHeader("Content-Security-Policy", framingOnly))

				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(
						httpsec.WithoutHeader("Content-Security-Policy"),
						httpsec.WithHeaderProfile(profile, func(httpsec.Request) bool { return true }),
					)}
			},
			assert: refusedFraming,
		},
		{
			name: "the opt-out builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.WithoutSecurityHeaders()}
			},
			assert: builds,
		},
		{
			name: "the opt-out given before the cookie option builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.WithoutSecurityHeaders(), httpsec.EnableCSRFProtection(), session(f)}
			},
			assert: builds,
		},
		{
			name: "the opt-out leaves the response without security headers",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.WithoutSecurityHeaders()}
			},
			assert: func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
				builds(t, f, chain, err)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example.com/page", nil)
				s := serve(t, chain, req)
				require.NoError(t, s.err)
				assert.Empty(t, s.rec.Header().Get("Content-Security-Policy"))
				assert.Empty(t, s.rec.Header().Get("X-Content-Type-Options"))
			},
		},
		{
			name: "the layer and the opt-out together contradict each other",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(), httpsec.WithoutSecurityHeaders()}
			},
			assert: func(t *testing.T, _ *csrfFixture, chain *httpsec.Chain, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.Nil(t, chain)
				assert.ErrorContains(t, err, "give one or the other")
			},
		},
		{
			name: "the layer and the opt-out together contradict each other on a chain without cookies",
			opts: func(*csrfFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.EnableSecurityHeaders(), httpsec.WithoutSecurityHeaders()}
			},
			assert: func(t *testing.T, _ *csrfFixture, _ *httpsec.Chain, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.ErrorContains(t, err, "give one or the other")
			},
		},
		{
			name:   "a chain authenticating by no cookie needs neither",
			opts:   func(*csrfFixture) []httpsec.Option { return nil },
			assert: builds,
		},
		{
			name: "a chain authenticating by no cookie may give the opt-out",
			opts: func(*csrfFixture) []httpsec.Option {
				return []httpsec.Option{httpsec.WithoutSecurityHeaders()}
			},
			assert: builds,
		},
		{
			name: "no CSRF decision and no framing protection reports the CSRF error",
			opts: func(f *csrfFixture) []httpsec.Option { return []httpsec.Option{session(f)} },
			assert: func(t *testing.T, _ *csrfFixture, _ *httpsec.Chain, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.ErrorContains(t, err, "CSRF protection")
				assert.NotContains(t, err.Error(), "frame-ancestors")
			},
		},
		{
			name: "a cookie chain that opted out of CSRF is still refused for framing",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.WithoutCSRFProtection()}
			},
			assert: refusedFraming,
		},
		{
			name: "enabling the layer twice keeps its own error",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					httpsec.EnableSecurityHeaders(), httpsec.EnableSecurityHeaders()}
			},
			assert: func(t *testing.T, _ *csrfFixture, _ *httpsec.Chain, err error) {
				require.ErrorIs(t, err, httpsec.ErrConfig)
				assert.ErrorContains(t, err, "was given twice")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newCSRFFixture(t)
			chain, err := httpsec.New(tc.opts(f)...)
			tc.assert(t, f, chain, err)
		})
	}
}

func TestOIDCProvider_CookieChainOptOutNeedsItsOwnFramingWaiver(t *testing.T) {
	t.Parallel()

	f := newOPFixture(t)
	c := newCSRFFixture(t)
	p := f.provider(t)

	chain, err := httpsec.New(
		f.bearer(t, reporting(t, p)),
		httpsec.EnableJWKSEndpoint(f.keys),
		httpsec.EnableCSRFProtection(),
		httpsec.RegisterInterceptor(consumerCookieAuthenticator{sessions: c.sessions}, httpsec.OrderBearerToken+1),
		httpsec.WithoutSecurityHeaders(),
		httpsec.EnableOIDCProvider(p),
	)

	require.ErrorIs(t, err, httpsec.ErrConfig)
	assert.Nil(t, chain)
	assert.ErrorContains(t, err, "EnableOIDCProvider")
	assert.ErrorContains(t, err, "WithOIDCPagesCarryFrameAncestors")
}
