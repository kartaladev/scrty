package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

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

	// sessionCookie is the library's own cookie authenticator, beside the test
	// one, so the rule is pinned on the option consumers actually use.
	sessionCookie := func(f *csrfFixture) httpsec.Option {
		return httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{
			Sessions: f.sessions,
			Users:    NewMockUserLoader(gomock.NewController(t)),
		})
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

	servePage := func(t *testing.T, chain *httpsec.Chain) served {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://app.example.com/page", nil)
		s := serve(t, chain, req)
		require.NoError(t, s.err)

		return s
	}

	refusedFraming := func(t *testing.T, _ *csrfFixture, chain *httpsec.Chain, err error) {
		t.Helper()

		require.ErrorIs(t, err, httpsec.ErrConfig)
		assert.Nil(t, chain)
		assert.ErrorContains(t, err, "frame-ancestors")
		assert.ErrorContains(t, err, `EnableSecurityHeaders(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`)
		assert.ErrorContains(t, err, "WithoutSecurityHeaders")
	}

	// refusedNonASCII is refusedFraming for a policy whose only frame-ancestors
	// a browser drops for holding a non-ASCII character: the error points at
	// the punycode form.
	refusedNonASCII := func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
		t.Helper()

		refusedFraming(t, f, chain, err)
		assert.ErrorContains(t, err, "punycode")
	}

	// refusedWithoutPunycodeHint is refusedFraming for a policy refused for a
	// reason unrelated to a non-ASCII character elsewhere in it: the error
	// must not point at the punycode form.
	refusedWithoutPunycodeHint := func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
		t.Helper()

		refusedFraming(t, f, chain, err)
		assert.NotContains(t, err.Error(), "punycode")
	}

	// routed enables the layer with its default document profile and one route
	// profile per entry, each selecting requests under /api.
	routed := func(profiles ...httpsec.HeaderProfile) httpsec.Option {
		opts := make([]httpsec.HeaderOption, 0, len(profiles))
		for _, p := range profiles {
			opts = append(opts, httpsec.WithHeaderProfile(p, httpsec.RequestWithPathPrefix("/api")))
		}

		return httpsec.EnableSecurityHeaders(opts...)
	}

	// refusedProfile is refusedFraming naming the route profile at position n,
	// counted from 1 in the order WithHeaderProfile was given.
	refusedProfile := func(n string) func(*testing.T, *csrfFixture, *httpsec.Chain, error) {
		return func(t *testing.T, _ *csrfFixture, chain *httpsec.Chain, err error) {
			t.Helper()

			require.ErrorIs(t, err, httpsec.ErrConfig)
			assert.Nil(t, chain)
			assert.ErrorContains(t, err, "WithHeaderProfile #"+n)
			assert.ErrorContains(t, err, "frame-ancestors")
			assert.ErrorContains(t, err, `NewHeaderProfile(WithHeader("Content-Security-Policy", "frame-ancestors 'none'"))`)
			assert.ErrorContains(t, err, "WithoutSecurityHeaders")
		}
	}

	profileCSP := func(value string) httpsec.HeaderProfile {
		return httpsec.NewHeaderProfile(httpsec.WithHeader("Content-Security-Policy", value))
	}

	cases := []testCase{
		{
			name: "EnableSessionCookie with neither option",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{sessionCookie(f), httpsec.EnableCSRFProtection()}
			},
			assert: refusedFraming,
		},
		{
			name: "EnableSessionCookie with the layer's defaults builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{sessionCookie(f), httpsec.EnableCSRFProtection(), httpsec.EnableSecurityHeaders()}
			},
			assert: builds,
		},
		{
			name: "EnableSessionCookie with a CSP lacking frame-ancestors is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{sessionCookie(f), httpsec.EnableCSRFProtection(), csp("default-src 'self'")}
			},
			assert: refusedFraming,
		},
		{
			name: "EnableSessionCookie with the opt-out builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{sessionCookie(f), httpsec.EnableCSRFProtection(), httpsec.WithoutSecurityHeaders()}
			},
			assert: builds,
		},
		{
			name: "EnableSessionCookie with a route profile sending no CSP is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{sessionCookie(f), httpsec.EnableCSRFProtection(), routed(httpsec.NewHeaderProfile())}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "a route profile with its CSP removed is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					routed(httpsec.APIHeaders(httpsec.WithoutHeader("Content-Security-Policy")))}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "a route profile without frame-ancestors is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), routed(profileCSP("default-src 'none'"))}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "a route profile whose policy is only reported is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					routed(httpsec.NewHeaderProfile(httpsec.WithHeader("Content-Security-Policy-Report-Only", framingOnly)))}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "a route profile with a wildcard frame-ancestors is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), routed(profileCSP("frame-ancestors *"))}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "the second route profile is named when only it allows framing",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					routed(httpsec.APIHeaders(), profileCSP("frame-ancestors https:"))}
			},
			assert: refusedProfile("2"),
		},
		{
			name: "the built-in API profile builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), routed(httpsec.APIHeaders())}
			},
			assert: builds,
		},
		{
			name: "a consumer profile with the strict policy builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					routed(httpsec.NewHeaderProfile(httpsec.WithCSP(httpsec.StrictCSP())), profileCSP(framingOnly))}
			},
			assert: builds,
		},
		{
			name: "a route profile allowing framing on a chain without cookies builds",
			opts: func(*csrfFixture) []httpsec.Option {
				return []httpsec.Option{routed(httpsec.NewHeaderProfile())}
			},
			assert: builds,
		},
		{
			name: "frame-ancestors joined to its source by a non-breaking space is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors\u00a0'none'")}
			},
			assert: refusedFraming,
		},
		{
			name: "a source followed by a non-breaking space is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors 'none'\u00a0")}
			},
			assert: refusedFraming,
		},
		{
			name: "a directive name that matches only under Unicode case folding is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ance\u017ftors 'none'")}
			},
			assert: refusedFraming,
		},
		{
			name: "a route profile separated by a non-breaking space is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), routed(profileCSP("frame-ancestors\u00a0'none'"))}
			},
			assert: refusedProfile("1"),
		},
		{
			name: "a typed directive name that matches only under Unicode case folding is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.EnableSecurityHeaders(
					httpsec.WithCSP(httpsec.CSPPolicy{}.With(httpsec.CSPDirective("frame-ance\u017ftors", "'none'"))))}
			},
			assert: refusedFraming,
		},
		{
			name: "a typed source holding a space that hides an http origin is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.EnableSecurityHeaders(
					httpsec.WithCSP(httpsec.StrictCSP(
						httpsec.CSPDirective("frame-ancestors", "https://partner.example http://evil.example"))))}
			},
			assert: refusedFraming,
		},
		{
			name: "a frame-ancestors holding a non-ASCII origin is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors https://b\u00fccher.example")}
			},
			assert: refusedNonASCII,
		},
		{
			name: "'none' beside a non-ASCII origin is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors 'none' https://b\u00fccher.example")}
			},
			assert: refusedNonASCII,
		},
		{
			name: "a non-ASCII frame-ancestors followed by a wildcard one is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors https://b\u00fccher.example; frame-ancestors *")}
			},
			assert: refusedNonASCII,
		},
		{
			name: "a wildcard frame-ancestors beside a non-ASCII report-uri is refused without the punycode hint",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors *; report-uri https://b\u00fccher.example/r")}
			},
			assert: refusedWithoutPunycodeHint,
		},
		{
			name: "a wildcard frame-ancestors beside a non-ASCII script-src is refused without the punycode hint",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("script-src https://b\u00fccher.example; frame-ancestors *")}
			},
			assert: refusedWithoutPunycodeHint,
		},
		{
			name: "a typed frame-ancestors holding a non-ASCII origin is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), httpsec.EnableSecurityHeaders(
					httpsec.WithCSP(httpsec.StrictCSP(httpsec.CSPDirective("frame-ancestors", "https://b\u00fccher.example"))))}
			},
			assert: refusedNonASCII,
		},
		{
			name: "a frame-ancestors holding the punycode form of an origin builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors https://xn--bcher-kva.example")}
			},
			assert: builds,
		},
		{
			name: "a non-ASCII frame-ancestors followed by frame-ancestors 'none' builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("frame-ancestors https://b\u00fccher.example; frame-ancestors 'none'")}
			},
			assert: builds,
		},
		{
			name: "directive and keyword in mixed case build",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("Frame-Ancestors 'NONE'")}
			},
			assert: builds,
		},
		{
			name: "a double space between directive and source builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors  'none'")}
			},
			assert: builds,
		},
		{
			name: "'none' beside a wildcard is refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors 'none' *")}
			},
			assert: refusedFraming,
		},
		{
			name: "comma-joined policies where the first forbids framing build",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("frame-ancestors 'none', script-src 'self'")}
			},
			assert: builds,
		},
		{
			name: "comma-joined policies where the second forbids framing build",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp("script-src 'self', frame-ancestors 'self'")}
			},
			assert: builds,
		},
		{
			name: "comma-joined policies of which none forbids framing are refused",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					csp("script-src 'self', frame-ancestors *, default-src 'none'")}
			},
			assert: refusedFraming,
		},
		{
			name: "a comma-joined route profile where the second policy forbids framing builds",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(),
					routed(profileCSP("default-src 'none', frame-ancestors 'none'"))}
			},
			assert: builds,
		},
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
			assert: func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
				builds(t, f, chain, err)

				h := servePage(t, chain).rec.Header()
				assert.Contains(t, h.Get("Content-Security-Policy"), "frame-ancestors 'none'")
				assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
				assert.True(t, strings.HasPrefix(h.Get("Strict-Transport-Security"), "max-age="),
					"a secure response carries HSTS, got %q", h.Get("Strict-Transport-Security"))
			},
		},
		{
			name: "the framing-only policy builds and a document response carries it",
			opts: func(f *csrfFixture) []httpsec.Option {
				return []httpsec.Option{session(f), httpsec.EnableCSRFProtection(), csp(framingOnly)}
			},
			assert: func(t *testing.T, f *csrfFixture, chain *httpsec.Chain, err error) {
				builds(t, f, chain, err)

				s := servePage(t, chain)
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

				s := servePage(t, chain)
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

func TestOIDCProvider_FramingCheckReadsThePolicyAsABrowserDoes(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		csp    string
		assert func(t *testing.T, chain *httpsec.Chain, err error)
	}

	refused := func(t *testing.T, chain *httpsec.Chain, err error) {
		t.Helper()

		require.ErrorIs(t, err, httpsec.ErrConfig)
		assert.Nil(t, chain)
		assert.ErrorContains(t, err, "EnableOIDCProvider")
		assert.ErrorContains(t, err, "WithOIDCPagesCarryFrameAncestors")
	}

	built := func(t *testing.T, chain *httpsec.Chain, err error) {
		t.Helper()

		require.NoError(t, err)
		assert.NotNil(t, chain)
	}

	cases := []testCase{
		{name: "frame-ancestors 'none' builds", csp: "frame-ancestors 'none'", assert: built},
		{name: "a non-breaking space after the directive name is refused", csp: "frame-ancestors\u00a0'none'", assert: refused},
		{name: "a directive name matching only under Unicode folding is refused", csp: "frame-ance\u017ftors 'none'", assert: refused},
		{name: "directive and keyword in mixed case build", csp: "Frame-Ancestors 'NONE'", assert: built},
		{name: "a frame-ancestors holding a non-ASCII origin is refused", csp: "frame-ancestors https://b\u00fccher.example", assert: refused},
		{name: "comma-joined policies where the second forbids framing build", csp: "script-src 'self', frame-ancestors 'none'", assert: built},
		{name: "comma-joined policies of which none forbids framing are refused", csp: "script-src 'self', frame-ancestors *", assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newOPFixture(t)
			p := f.provider(t)

			chain, err := httpsec.New(
				f.bearer(t, reporting(t, p)),
				httpsec.EnableJWKSEndpoint(f.keys),
				httpsec.EnableSecurityHeaders(httpsec.WithHeader("Content-Security-Policy", tc.csp)),
				httpsec.EnableCSRFProtection(),
				httpsec.EnableOIDCProvider(p),
			)
			tc.assert(t, chain, err)
		})
	}
}
