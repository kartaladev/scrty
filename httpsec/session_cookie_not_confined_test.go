package httpsec_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
)

// TestSessionCookie_NotConfined pins that confinement is a property of the
// session-reference bearer alone: a live session cookie authenticates on
// consumer routes that no built-in endpoint answers, as it always has.
func TestSessionCookie_NotConfined(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		method string
		path   string
	}

	cases := []testCase{
		{name: "a consumer page", method: http.MethodGet, path: "/account"},
		{name: "a consumer API route", method: http.MethodGet, path: "/api/v1/vessels"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := newCookieFixture(t)
			chain, err := httpsec.New(f.chainOptions()...)
			require.NoError(t, err)

			req := sessionCookieRequest(t.Context(), tc.method, named(f.signIn.ID), nil)
			req.URL.Path = tc.path

			s := f.serve(t, chain, req, nil)

			require.NoError(t, s.err)
			require.True(t, s.handlerRan, "the consumer's handler is reached")

			auth, ok := authenticate.AuthenticationFromContext(s.handled.Context())
			require.True(t, ok, "the cookie authenticated the request")
			assert.Equal(t, identity.UserID("u-1"), auth.Principal.ID)
			assert.Empty(t, f.limiter.recorded(), "a live session spends nothing")
		})
	}
}
