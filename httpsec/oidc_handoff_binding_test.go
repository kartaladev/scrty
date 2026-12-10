package httpsec_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/session"
)

// The RFC 7636 Appendix B verifier and its S256 challenge, which a client
// binding its handoff with a verifier sends at the login start.
const (
	handoffTestVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	handoffTestChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// conveyedLogin is a login completed through the chain's callback: the handoff
// code its redirect carried and the binding cookie the callback set with it, nil
// when it set none.
type conveyedLogin struct {
	code   string
	binder *http.Cookie
}

// conveyThrough runs a whole login through c, from its start with query (the
// raw query of the start, beside nothing else) to the callback's redirect, and
// returns what the browser that ran it now holds.
func conveyThrough(t *testing.T, c *httpsec.Chain, query string) conveyedLogin {
	t.Helper()

	target := httpsec.DefaultOIDCAuthorizePath + testOIDCProvider
	if query != "" {
		target += "?" + query
	}

	started := serve(t, c, httptest.NewRequestWithContext(t.Context(), http.MethodGet, target, nil))
	require.NoError(t, started.err)
	require.Equal(t, http.StatusFound, started.rec.Code)

	flow := cookieNamed(started.rec, httpsec.DefaultOIDCFlowCookieName)
	require.NotNil(t, flow, "the start set the flow cookie")

	upstream, err := url.Parse(started.rec.Header().Get("Location"))
	require.NoError(t, err)

	l := oidcLogin{handle: flow.Value, state: upstream.Query().Get("state"), nonce: upstream.Query().Get("nonce")}

	out := serve(t, c, callbackRequest(t.Context(), l.genuineCallback(), l.handle))
	require.NoError(t, out.err)
	require.Equal(t, http.StatusFound, out.rec.Code)

	loc, err := url.Parse(out.rec.Header().Get("Location"))
	require.NoError(t, err)

	code := loc.Query().Get(httpsec.DefaultOIDCHandoffParam)
	require.NotEmpty(t, code, "the callback conveyed a handoff code")

	return conveyedLogin{code: code, binder: cookieNamed(out.rec, httpsec.OIDCHandoffCookie)}
}

// redemptionFrom posts code to the handoff endpoint with the extra form values,
// from a browser presenting cookies.
func redemptionFrom(t *testing.T, code string, extra url.Values, cookies ...*http.Cookie) *http.Request {
	t.Helper()

	values := url.Values{httpsec.DefaultOIDCHandoffParam: {code}}
	for k, v := range extra {
		values[k] = v
	}

	req := postValues(t.Context(), httpsec.DefaultOIDCHandoffPath, oidcTestSource, values)
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value}) //nolint:gosec // G124: a request cookie, never set
		}
	}

	return req
}

// codeUnspent reports whether the record behind code is stored and not consumed.
func (h *oidcHarness) codeUnspent(t *testing.T, code string) bool {
	t.Helper()

	tokenID, _, ok := strings.Cut(code, ".")
	require.True(t, ok, "a handoff code is <token id>.<secret>")

	rec, err := h.store.FindByTokenID(t.Context(), tokenID)
	require.NoError(t, err)

	return rec.ConsumedAt == nil
}

// refusedUnspent asserts a redemption was refused as invalid-handoff, 401 and
// not a server fault, opening no session and leaving code redeemable.
func refusedUnspent(t *testing.T, h *oidcHarness, out served, code string) {
	t.Helper()

	require.ErrorIs(t, out.err, oidc.ErrInvalidHandoff)
	assert.Equal(t, http.StatusUnauthorized, httpsec.StatusForError(out.err), "a refusal, never a server fault")
	assert.Nil(t, cookieNamed(out.rec, httpsec.OIDCHandoffCookie), "a refusal leaves the binder in place")
	assert.Zero(t, h.activeSessions(t), "a refused redemption opens no session")
	assert.True(t, h.codeUnspent(t, code), "a refused redemption leaves the code redeemable")
}

// redeemed asserts a redemption opened the linked user's session.
func redeemed(t *testing.T, h *oidcHarness, out served) {
	t.Helper()

	require.NoError(t, out.err)
	require.Equal(t, http.StatusOK, out.rec.Code, out.rec.Body.String())
	assert.Equal(t, 1, h.activeSessions(t))
}

// binderRedeemed asserts a redemption that presented the binder cookie opened
// the session and expired the cookie.
func binderRedeemed(t *testing.T, h *oidcHarness, out served) {
	t.Helper()

	redeemed(t, h, out)
	binderExpired(t, out)
}

// verifierRedeemed asserts a redemption bound by verifier opened the session and
// set no cookie: it was never given one to expire.
func verifierRedeemed(t *testing.T, h *oidcHarness, out served) {
	t.Helper()

	redeemed(t, h, out)
	assert.Nil(t, cookieNamed(out.rec, httpsec.OIDCHandoffCookie))
}

// binderExpired asserts out expires the binder cookie with the attributes it was
// set with, so the browser drops it once its code is spent.
func binderExpired(t *testing.T, out served) {
	t.Helper()

	c := cookieNamed(out.rec, httpsec.OIDCHandoffCookie)
	require.NotNil(t, c, "a spent code's binder is expired")
	assert.Negative(t, c.MaxAge, "expired")
	assert.Empty(t, c.Value)
	assert.Equal(t, "/", c.Path)
	assert.Empty(t, c.Domain)
	assert.True(t, c.Secure)
	assert.True(t, c.HttpOnly)
	assert.Equal(t, http.SameSiteLaxMode, c.SameSite)
}

// TestOIDCHandoff_BoundToTheBrowserThatStartedTheLogin pins D1's default: the
// callback sets a fresh __Host- binder with the code and stores only its digest,
// and only the browser presenting that binder redeems. An attacker who stops at
// their own redirect and has a victim's browser post the code gains nothing: the
// victim's browser holds another binder, or none.
func TestOIDCHandoff_BoundToTheBrowserThatStartedTheLogin(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// presents is what the posting browser holds: own is the login whose code
		// is posted, other a login the victim's browser completed itself.
		presents func(own, other conveyedLogin) []*http.Cookie

		assert func(t *testing.T, h *oidcHarness, c *httpsec.Chain, own conveyedLogin, out served)
	}

	cases := []testCase{
		{
			name:     "the attacker's code posted from the victim's browser is refused and stays unspent",
			presents: func(_, victim conveyedLogin) []*http.Cookie { return []*http.Cookie{victim.binder} },
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, attacker conveyedLogin, out served) {
				refusedUnspent(t, h, out, attacker.code)

				// The code is still the attacker's to redeem, from their own
				// browser: the refusal spent nothing.
				binderRedeemed(t, h, serve(t, c, redemptionFrom(t, attacker.code, nil, attacker.binder)))
			},
		},
		{
			name:     "the browser that started the login redeems",
			presents: func(own, _ conveyedLogin) []*http.Cookie { return []*http.Cookie{own.binder} },
			assert: func(t *testing.T, h *oidcHarness, _ *httpsec.Chain, _ conveyedLogin, out served) {
				binderRedeemed(t, h, out)
			},
		},
		{
			name:     "a browser that dropped the binding cookie is refused, not failed, and the code stays unspent",
			presents: func(conveyedLogin, conveyedLogin) []*http.Cookie { return nil },
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, own conveyedLogin, out served) {
				refusedUnspent(t, h, out, own.code)

				binderRedeemed(t, h, serve(t, c, redemptionFrom(t, own.code, nil, own.binder)))
			},
		},
		{
			name:     "the binding cookie is a fresh 256-bit __Host- binder, and only its digest is stored",
			presents: func(own, _ conveyedLogin) []*http.Cookie { return []*http.Cookie{own.binder} },
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, own conveyedLogin, out served) {
				b := own.binder
				require.NotNil(t, b)
				assert.True(t, strings.HasPrefix(b.Name, "__Host-"), b.Name)
				assert.True(t, b.HttpOnly)
				assert.True(t, b.Secure)
				assert.Equal(t, http.SameSiteLaxMode, b.SameSite)
				assert.Equal(t, "/", b.Path)
				assert.Empty(t, b.Domain, "a __Host- cookie names no domain")
				assert.Positive(t, b.MaxAge)

				raw, err := base64.RawURLEncoding.Strict().DecodeString(b.Value)
				require.NoError(t, err, "the binder is unpadded base64url")
				assert.Len(t, raw, 32, "256 bits")

				another := conveyThrough(t, c, "")
				require.NotNil(t, another.binder)
				assert.NotEqual(t, b.Value, another.binder.Value, "every callback draws a fresh binder")

				tokenID, _, _ := strings.Cut(own.code, ".")
				rec, err := h.store.FindByTokenID(t.Context(), tokenID)
				require.NoError(t, err)

				digest := sha256.Sum256([]byte(b.Value))
				assert.Equal(t, oidc.BindingCookie, rec.Binding.Kind)
				assert.Equal(t, digest[:], rec.Binding.Digest)
				assert.NotContains(t, string(rec.Binding.Digest), b.Value, "the binder itself is never stored")

				binderRedeemed(t, h, out)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newOIDCHarness(t)
			h.issueTokens()
			c := h.chain(t)

			own := conveyThrough(t, c, "")
			other := conveyThrough(t, c, "")

			out := serve(t, c, redemptionFrom(t, own.code, nil, tc.presents(own, other)...))
			tc.assert(t, h, c, own, out)
		})
	}
}

// TestOIDCHandoff_VerifierBinding pins D1's override: with
// WithOIDCHandoffVerifier a login started with a handoff_challenge is bound to it
// instead of a cookie, and is redeemed only with the matching handoff_verifier.
// A challenge the chain did not opt into, or one that is not a challenge, refuses
// the start before any flow is stored.
func TestOIDCHandoff_VerifierBinding(t *testing.T) {
	t.Parallel()

	challenged := url.Values{httpsec.DefaultOIDCHandoffChallengeParam: {handoffTestChallenge}}.Encode()
	verifier := func(v string) url.Values { return url.Values{httpsec.DefaultOIDCHandoffVerifierParam: {v}} }

	type testCase struct {
		name     string
		verifier bool // whether the chain has WithOIDCHandoffVerifier

		// managerOpts configure the relying party beside the harness's own.
		managerOpts func(t *testing.T) []oidc.Option

		// start is the raw query the login is started with.
		start string

		assert func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string)
	}

	// refusedStart asserts the start was refused as malformed, 400, setting no
	// cookie, redirecting nowhere and storing no flow.
	refusedStart := func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
		t.Helper()

		out := serve(t, c, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
			httpsec.DefaultOIDCAuthorizePath+testOIDCProvider+"?"+start, nil))
		require.Error(t, out.err)
		assert.Equal(t, http.StatusBadRequest, httpsec.StatusForError(out.err), "a malformed start")
		assert.False(t, out.handlerRan)
		assert.Empty(t, out.rec.Header().Get("Location"))
		assert.Empty(t, out.rec.Header().Values("Set-Cookie"))
		assert.Zero(t, h.liveFlows(t), "no flow is stored")
	}

	cases := []testCase{
		{
			name:     "the matching verifier redeems, with no cookie",
			verifier: true,
			start:    challenged,
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				l := conveyThrough(t, c, start)
				assert.Nil(t, l.binder, "a verifier-bound code sets no binding cookie")

				tokenID, _, _ := strings.Cut(l.code, ".")
				rec, err := h.store.FindByTokenID(t.Context(), tokenID)
				require.NoError(t, err)
				assert.Equal(t, oidc.BindingVerifier, rec.Binding.Kind)

				verifierRedeemed(t, h, serve(t, c, redemptionFrom(t, l.code, verifier(handoffTestVerifier))))
			},
		},
		{
			name:     "a verifier redemption leaves the binder of another pending login in place",
			verifier: true,
			start:    challenged,
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				cookieBound := conveyThrough(t, c, "")
				require.NotNil(t, cookieBound.binder, "the login without a challenge is bound by cookie")
				verifierBound := conveyThrough(t, c, start)
				require.Nil(t, verifierBound.binder)

				// The browser still holds the first login's binder when it
				// redeems the second login's code by verifier.
				out := serve(t, c, redemptionFrom(t, verifierBound.code, verifier(handoffTestVerifier), cookieBound.binder))
				redeemed(t, h, out)
				assert.Nil(t, cookieNamed(out.rec, httpsec.OIDCHandoffCookie),
					"a verifier-bound redemption must not expire the binder another pending login is bound by")

				again := serve(t, c, redemptionFrom(t, cookieBound.code, nil, cookieBound.binder))
				require.NoError(t, again.err, "the first login still redeems with its binder")
				require.Equal(t, http.StatusOK, again.rec.Code, again.rec.Body.String())
				binderExpired(t, again)
			},
		},
		{
			name:     "a wrong verifier is refused and the code stays unspent",
			verifier: true,
			start:    challenged,
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				l := conveyThrough(t, c, start)

				wrong := strings.Repeat("A", 43)
				refusedUnspent(t, h, serve(t, c, redemptionFrom(t, l.code, verifier(wrong))), l.code)

				verifierRedeemed(t, h, serve(t, c, redemptionFrom(t, l.code, verifier(handoffTestVerifier))))
			},
		},
		{
			name:     "a binding cookie does not stand in for the verifier",
			verifier: true,
			start:    challenged,
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				l := conveyThrough(t, c, start)
				cookieBound := conveyThrough(t, c, "")
				require.NotNil(t, cookieBound.binder)

				refusedUnspent(t, h, serve(t, c, redemptionFrom(t, l.code, nil, cookieBound.binder)), l.code)
			},
		},
		{
			name:     "a login started without a challenge is still bound by cookie",
			verifier: true,
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				l := conveyThrough(t, c, start)
				require.NotNil(t, l.binder, "no challenge, so the cookie binds the code")

				refusedUnspent(t, h, serve(t, c, redemptionFrom(t, l.code, verifier(handoffTestVerifier))), l.code)
				binderRedeemed(t, h, serve(t, c, redemptionFrom(t, l.code, nil, l.binder)))
			},
		},
		{
			name:     "a challenge the flow store returns corrupted fails the login and never falls back to a cookie",
			verifier: true,
			start:    challenged,
			managerOpts: func(t *testing.T) []oidc.Option {
				flows, err := oidc.NewMemoryFlowStore()
				require.NoError(t, err)

				return []oidc.Option{oidc.WithFlowStore(challengeCorruptingFlowStore{FlowStore: flows})}
			},
			assert: func(t *testing.T, h *oidcHarness, c *httpsec.Chain, start string) {
				started := serve(t, c, httptest.NewRequestWithContext(t.Context(), http.MethodGet,
					httpsec.DefaultOIDCAuthorizePath+testOIDCProvider+"?"+start, nil))
				require.NoError(t, started.err)
				require.Equal(t, http.StatusFound, started.rec.Code)

				flow := cookieNamed(started.rec, httpsec.DefaultOIDCFlowCookieName)
				require.NotNil(t, flow)
				upstream, err := url.Parse(started.rec.Header().Get("Location"))
				require.NoError(t, err)
				l := oidcLogin{handle: flow.Value, state: upstream.Query().Get("state"), nonce: upstream.Query().Get("nonce")}

				out := serve(t, c, callbackRequest(t.Context(), l.genuineCallback(), l.handle))
				require.Error(t, out.err)
				assert.NotErrorIs(t, out.err, oidc.ErrInvalidHandoffChallenge, "a store contract break is not a client's malformed challenge")
				assert.NotErrorIs(t, out.err, session.ErrStoreContract,
					"a flow store is not a session store: the session store contract sentinel does not name this fault")
				assert.Equal(t, http.StatusInternalServerError, httpsec.StatusForError(out.err), "a dependency failure, never a client error")
				assert.Empty(t, out.rec.Header().Get("Location"), "no code is conveyed")
				assert.Nil(t, cookieNamed(out.rec, httpsec.OIDCHandoffCookie), "no binder stands in for the challenge")
				assert.Zero(t, h.storedHandoffs(t), "no code is issued")
				assert.Contains(t, h.logs.String(), "reason=handoff-binding")
			},
		},
		{
			name:   "a challenge while the option is off is a malformed start and stores no flow",
			start:  challenged,
			assert: refusedStart,
		},
		{
			name:   "an empty challenge while the option is off is a malformed start too",
			start:  httpsec.DefaultOIDCHandoffChallengeParam + "=",
			assert: refusedStart,
		},
		{
			name:     "a malformed challenge is refused and stores no flow",
			verifier: true,
			start:    url.Values{httpsec.DefaultOIDCHandoffChallengeParam: {"not-a-challenge"}}.Encode(),
			assert:   refusedStart,
		},
		{
			name:     "a repeated challenge is refused and stores no flow",
			verifier: true,
			start:    challenged + "&" + challenged,
			assert:   refusedStart,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var managerOpts []oidc.Option
			if tc.managerOpts != nil {
				managerOpts = tc.managerOpts(t)
			}

			h := newOIDCHarness(t, managerOpts...)
			h.issueTokens()

			var opts []httpsec.OIDCOption
			if tc.verifier {
				opts = append(opts, httpsec.WithOIDCHandoffVerifier())
			}

			tc.assert(t, h, h.chain(t, opts...), tc.start)
		})
	}
}

// challengeCorruptingFlowStore is a consumer flow store that hands back every
// completed flow carrying a handoff challenge with that challenge cut short, as a
// store truncating the column would.
type challengeCorruptingFlowStore struct{ oidc.FlowStore }

func (s challengeCorruptingFlowStore) Complete(ctx context.Context, handle, provider, state string) (oidc.Flow, error) {
	f, err := s.FlowStore.Complete(ctx, handle, provider, state)
	if f.HandoffChallenge != "" {
		f.HandoffChallenge = f.HandoffChallenge[:len(f.HandoffChallenge)-1]
	}

	return f, err
}
