package httpsec_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
)

// TestChain_RefusesRepeatedAuthorizationHeader pins that a request carrying
// the Authorization header more than once is refused as a malformed request,
// 400, before any interceptor that reads the header judges it, at every such
// built-in: the session bearer, the signed bearer, Basic and API key. No
// credential is judged and nothing is recorded: every double is strict, so a
// call nothing expected fails the row. A request with one header is judged as
// before.
func TestChain_RefusesRepeatedAuthorizationHeader(t *testing.T) {
	t.Parallel()

	basicCred := "Basic " + base64.StdEncoding.EncodeToString([]byte("ada:s3cret"))

	type testCase struct {
		name string
		// chain builds the chain under test over h, and keys a key harness.
		chain func(t *testing.T, h *authHarness, keys *apiKeyHarness) *httpsec.Chain
		// lines are the Authorization lines the request carries, in order.
		lines  []string
		assert func(t *testing.T, s served, keys *apiKeyHarness)
	}

	sessionBearer := func(t *testing.T, h *authHarness, _ *apiKeyHarness) *httpsec.Chain {
		t.Helper()

		return chainOf(t, httpsec.EnableSessionBearer(h.sessionBearerDeps()))
	}
	signedBearer := func(t *testing.T, h *authHarness, _ *apiKeyHarness) *httpsec.Chain {
		t.Helper()

		return chainOf(t, httpsec.EnableBearerToken(h.bearerTokenDeps()))
	}
	basic := func(t *testing.T, h *authHarness, _ *apiKeyHarness) *httpsec.Chain {
		t.Helper()

		return chainOf(t, httpsec.EnableBasicAuth(h.basicAuthDeps()))
	}
	apiKey := func(t *testing.T, _ *authHarness, keys *apiKeyHarness) *httpsec.Chain {
		t.Helper()

		return keys.chain(t)
	}

	refused := func(t *testing.T, s served, keys *apiKeyHarness) {
		t.Helper()

		require.ErrorIs(t, s.err, httpsec.ErrMalformedRequest)
		assert.Equal(t, http.StatusBadRequest, httpsec.StatusForError(s.err))
		assert.False(t, s.handlerRan, "the handler does not run")
		assert.Zero(t, keys.store.reads.Load(), "no API key was looked up")
	}

	// refusedAsBearer is refused, carrying the invalid_request challenge a
	// chain with a bearer answers it with (RFC 6750 §3.1).
	refusedAsBearer := func(t *testing.T, s served, keys *apiKeyHarness) {
		t.Helper()

		refused(t, s, keys)
		assert.Equal(t, []string{`Bearer error="invalid_request"`}, s.rec.Header().Values("WWW-Authenticate"))
	}

	// refusedUnchallenged is refused with no challenge: no scheme on the chain
	// defines one for a malformed request.
	refusedUnchallenged := func(t *testing.T, s served, keys *apiKeyHarness) {
		t.Helper()

		refused(t, s, keys)
		assert.Empty(t, s.rec.Header().Values("WWW-Authenticate"))
	}

	cases := []testCase{
		{
			name:   "session bearer, a bearer line and a Basic line",
			chain:  sessionBearer,
			lines:  []string{"Bearer live-session-reference", basicCred},
			assert: refusedAsBearer,
		},
		{
			name:   "signed bearer, two bearer lines",
			chain:  signedBearer,
			lines:  []string{"Bearer a.b.c", "Bearer d.e.f"},
			assert: refusedAsBearer,
		},
		{
			name:   "Basic, two Basic lines",
			chain:  basic,
			lines:  []string{basicCred, basicCred},
			assert: refusedUnchallenged,
		},
		{
			name:   "API key, two key lines",
			chain:  apiKey,
			lines:  []string{httpsec.DefaultAPIKeyScheme + "sk_one", httpsec.DefaultAPIKeyScheme + "sk_two"},
			assert: refused,
		},
		{
			name:   "Basic, a second, empty Authorization line",
			chain:  basic,
			lines:  []string{basicCred, ""},
			assert: refusedUnchallenged,
		},
		{
			name: "a chain that reads no Authorization header leaves the repetition to its handler",
			chain: func(t *testing.T, _ *authHarness, _ *apiKeyHarness) *httpsec.Chain {
				t.Helper()

				return chainOf(t)
			},
			lines: []string{basicCred, basicCred},
			assert: func(t *testing.T, s served, _ *apiKeyHarness) {
				t.Helper()

				require.NoError(t, s.err)
				assert.True(t, s.handlerRan)
			},
		},
		{
			name: "Basic, one header is judged as before",
			chain: func(t *testing.T, h *authHarness, keys *apiKeyHarness) *httpsec.Chain {
				t.Helper()

				h.expectAuthenticated(testPrincipal())
				h.attempts.EXPECT().Reset(gomock.Any(), identKey("ada")).Return(nil)

				return basic(t, h, keys)
			},
			lines: []string{basicCred},
			assert: func(t *testing.T, s served, _ *apiKeyHarness) {
				t.Helper()

				require.NoError(t, s.err)
				require.True(t, s.handlerRan)
				_, ok := authenticate.AuthenticationFromContext(s.handled.Context())
				assert.True(t, ok, "the one credential was judged and accepted")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newAuthHarness(t)
			keys := newAPIKeyHarness(t)
			c := tc.chain(t, h, keys)

			req := rawBasicRequest(context.WithoutCancel(t.Context()), "")
			for _, line := range tc.lines {
				req.Header.Add("Authorization", line)
			}

			tc.assert(t, serve(t, c, req), keys)
		})
	}
}

// chainOf builds a chain of opts, failing the test on a configuration error.
func chainOf(t *testing.T, opts ...httpsec.Option) *httpsec.Chain {
	t.Helper()

	c, err := httpsec.New(opts...)
	require.NoError(t, err)

	return c
}
