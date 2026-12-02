package httpsec_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/oidcprovider"
)

// TestOIDCCallback_PassesIssuer pins that the callback hands the response's
// "iss" (RFC 9207) to the manager with its presence read from the query's key
// set, refuses a repeated one whatever the provider's policy, and that a refusal
// on "iss" leaves the flow and its cookie live, reports one refused login and
// logs its reason, never the received value.
func TestOIDCCallback_PassesIssuer(t *testing.T) {
	t.Parallel()

	const foreign = "https://a.example"

	type testCase struct {
		name string

		// policy is the provider's IssuerResponse; zero is Auto.
		policy oidc.IssuerResponsePolicy

		// query is the callback's raw query; the genuine one with iss appended
		// where extra is not empty.
		query func(h *oidcHarness, l oidcLogin) string

		assert func(t *testing.T, h *oidcHarness, rec *eventRecorder, c *httpsec.Chain, l oidcLogin, out served)
	}

	withIss := func(extra func(h *oidcHarness) string) func(h *oidcHarness, l oidcLogin) string {
		return func(h *oidcHarness, l oidcLogin) string { return l.genuineCallback() + "&" + extra(h) }
	}

	completes := func(t *testing.T, _ *oidcHarness, _ *eventRecorder, _ *httpsec.Chain, _ oidcLogin, out served) {
		t.Helper()

		require.NoError(t, out.err)
		assert.Equal(t, http.StatusFound, out.rec.Code)
	}

	// refused asserts the callback was refused with target, the flow cookie kept
	// and the flow live, which the genuine callback that follows proves.
	refused := func(target error, reason string) func(
		t *testing.T, h *oidcHarness, rec *eventRecorder, c *httpsec.Chain, l oidcLogin, out served,
	) {
		return func(t *testing.T, h *oidcHarness, rec *eventRecorder, c *httpsec.Chain, l oidcLogin, out served) {
			t.Helper()

			require.ErrorIs(t, out.err, target)
			require.ErrorIs(t, out.err, oidc.ErrFlowUnspent)
			assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(out.err))
			assert.Empty(t, out.rec.Header().Values("Set-Cookie"), "the flow cookie is kept")
			assert.Empty(t, out.rec.Header().Get("Location"))
			assert.Zero(t, h.storedHandoffs(t))

			assert.Len(t, rec.named(event.AuthnLoginFail), 1, "one refused-login event; saw %v", rec.all())
			assert.Contains(t, h.logs.String(), "reason="+reason)
			assert.NotContains(t, h.logs.String(), foreign, "the received value is never logged")

			genuine := serve(t, c, callbackRequest(t.Context(), l.genuineCallback()+"&iss="+url.QueryEscape(h.provider.srv.URL), l.handle))
			require.NoError(t, genuine.err, "the flow survived the refused callback")
			assert.Equal(t, http.StatusFound, genuine.rec.Code)
		}
	}

	// refusedAtHandler asserts a callback refused before the manager was asked.
	refusedAtHandler := func(t *testing.T, h *oidcHarness, rec *eventRecorder, c *httpsec.Chain, l oidcLogin, out served) {
		t.Helper()

		require.ErrorIs(t, out.err, oidc.ErrInvalidState)
		assert.Empty(t, out.rec.Header().Values("Set-Cookie"), "no cookie-clearing header")
		assert.Zero(t, h.storedHandoffs(t))
		assert.Empty(t, rec.all(), "a repeated parameter is no login attempt")

		genuine := serve(t, c, callbackRequest(t.Context(), l.genuineCallback()+"&iss="+url.QueryEscape(h.provider.srv.URL), l.handle))
		require.NoError(t, genuine.err, "the flow survived the refused callback")
	}

	cases := []testCase{
		{
			name:   "a matching iss completes",
			query:  withIss(func(h *oidcHarness) string { return "iss=" + h.provider.srv.URL }),
			assert: completes,
		},
		{
			name: "an iss percent-encoded once is decoded once and matches",
			query: withIss(func(h *oidcHarness) string {
				return "iss=" + url.QueryEscape(h.provider.srv.URL)
			}),
			assert: completes,
		},
		{
			name:   "an iss twice encoded is not the issuer",
			query:  withIss(func(h *oidcHarness) string { return "iss=" + url.QueryEscape(url.QueryEscape(h.provider.srv.URL)) }),
			assert: refused(oidc.ErrIssuerMismatch, "issuer-mismatch"),
		},
		{
			name:   "a foreign iss is refused as a mismatch",
			query:  withIss(func(*oidcHarness) string { return "iss=" + url.QueryEscape(foreign) }),
			assert: refused(oidc.ErrIssuerMismatch, "issuer-mismatch"),
		},
		{
			name:   "an empty iss= is present, and a mismatch",
			query:  withIss(func(*oidcHarness) string { return "iss=" }),
			assert: refused(oidc.ErrIssuerMismatch, "issuer-mismatch"),
		},
		{
			name:   "a bare iss key is present, and a mismatch",
			query:  withIss(func(*oidcHarness) string { return "iss" }),
			assert: refused(oidc.ErrIssuerMismatch, "issuer-mismatch"),
		},
		{
			name:   "no iss under a Required provider is refused as missing",
			policy: oidc.IssuerResponseRequired,
			query:  func(_ *oidcHarness, l oidcLogin) string { return l.genuineCallback() },
			assert: refused(oidc.ErrIssuerMissing, "issuer-missing"),
		},
		{
			name:   "no iss under an Auto pinned provider completes",
			query:  func(_ *oidcHarness, l oidcLogin) string { return l.genuineCallback() },
			assert: completes,
		},
		{
			name:   "a foreign iss under an Ignored provider completes",
			policy: oidc.IssuerResponseIgnored,
			query:  withIss(func(*oidcHarness) string { return "iss=" + url.QueryEscape(foreign) }),
			assert: completes,
		},
		{
			name: "a repeated iss is refused as an invalid state",
			query: withIss(func(h *oidcHarness) string {
				return "iss=" + url.QueryEscape(h.provider.srv.URL) + "&iss=" + url.QueryEscape(foreign)
			}),

			assert: refusedAtHandler,
		},
		{
			name:   "a repeated iss is refused for an Ignored provider too",
			policy: oidc.IssuerResponseIgnored,
			query: withIss(func(*oidcHarness) string {
				return "iss=" + url.QueryEscape(foreign) + "&iss=" + url.QueryEscape(foreign)
			}),
			assert: refusedAtHandler,
		},
		{
			name: "an error response with a foreign iss is refused and the flow stays",
			query: func(_ *oidcHarness, l oidcLogin) string {
				return url.Values{"error": {"access_denied"}, "state": {l.state}, "iss": {foreign}}.Encode()
			},
			assert: refused(oidc.ErrIssuerMismatch, "issuer-mismatch"),
		},
		{
			name:   "an error link with a wrong state to a Required provider without iss is refused as missing",
			policy: oidc.IssuerResponseRequired,
			query:  func(*oidcHarness, oidcLogin) string { return "error=access_denied&state=not-the-state" },
			assert: refused(oidc.ErrIssuerMissing, "issuer-missing"),
		},
		{
			// The handler's guard answers before the manager is asked: an error link
			// without a state names no flow, so it causes no store operation.
			name:   "a stateless error link is an invalid state before the manager is asked",
			policy: oidc.IssuerResponseRequired,
			query:  func(*oidcHarness, oidcLogin) string { return "error=access_denied" },
			assert: refusedAtHandler,
		},
		{
			name: "an error response with a matching iss ends the flow",
			query: func(h *oidcHarness, l oidcLogin) string {
				return url.Values{"error": {"access_denied"}, "state": {l.state}, "iss": {h.provider.srv.URL}}.Encode()
			},
			assert: func(t *testing.T, h *oidcHarness, _ *eventRecorder, _ *httpsec.Chain, _ oidcLogin, out served) {
				t.Helper()

				require.ErrorIs(t, out.err, oidc.ErrInvalidState)
				assert.NotErrorIs(t, out.err, oidc.ErrIssuerMismatch)
				assert.Equal(t, 0, h.liveFlows(t), "the provider's error ended the flow")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &eventRecorder{}
			h := newOIDCHarnessEdited(t, httpsec.DefaultOIDCCallbackPath,
				func(p *oidc.Provider) { p.IssuerResponse = tc.policy })
			h.chainOpts = append(h.chainOpts, httpsec.EnableSecurityEvents(rec.sink))

			c := h.chain(t)
			l := startLogin(t, c, "")

			out := serve(t, c, callbackRequest(t.Context(), tc.query(h, l), l.handle))
			tc.assert(t, h, rec, c, l, out)
		})
	}
}

// TestOIDCCallback_ParkedRequestRefusedOnIssuer pins that a login for a parked
// request refused on "iss" is answered plainly: the flow is unspent, so the
// browser is not returned to the login page and keeps its flow cookie.
func TestOIDCCallback_ParkedRequestRefusedOnIssuer(t *testing.T) {
	t.Parallel()

	f := newCompletionFlow(t, completionSetup{})
	handle, flow := f.park(t, flowWeb)
	login := f.startSSO(t, parkedAt(handle))

	query := url.Values{"code": {login.nonce}, "state": {login.state}, "iss": {"https://a.example"}}.Encode()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
		f.issuer+httpsec.DefaultOIDCCallbackPath+testOIDCProvider+"?"+query, nil)

	a := f.serve(t, req, []flowChange{
		flowCookieOf(httpsec.DefaultOIDCFlowCookieName, login.rpFlow), flowCookieOf(flowCookie, flow),
	})

	require.ErrorIs(t, a.err, oidc.ErrIssuerMismatch)
	assert.Empty(t, a.header.Get("Location"), "no return to the login page")
	assert.Nil(t, a.cookie(httpsec.DefaultOIDCFlowCookieName), "the flow cookie is kept")
	assert.Equal(t, oidcprovider.StageLogin, f.stage(t, handle, flow), "the request stays parked")

	genuine := f.callBack(t, login, flowCookieOf(flowCookie, flow))
	require.NoError(t, genuine.err, "the flow survived the refused callback")
}
