package httpsec

import (
	"context"
	"crypto/subtle"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/session"
)

// TestCheckCSRFToken_MarksCheckedSession pins the mark CheckCSRFToken leaves
// for the administration endpoints' cookie caller (Exchange.csrfChecked): it
// is the session handed in, on every path that returns nil, and nothing on
// every path that returns an error.
func TestCheckCSRFToken_MarksCheckedSession(t *testing.T) {
	t.Parallel()

	const stored = "csrf-mark-0123456789"

	type testCase struct {
		name string

		// method is the request's method; token the CSRF header it carries,
		// none when "".
		method, token string

		// layer publishes the CSRF layer's state as it would for the request,
		// with unsafe as given; optOut marks a WithoutCSRFProtection chain.
		layer, unsafe, optOut bool

		// earlier is a mark an earlier check on the request left, nil for none.
		earlier *session.Session

		assert func(t *testing.T, err error, mark, sess, earlier *session.Session)
	}

	marked := func(t *testing.T, err error, mark, sess, _ *session.Session) {
		t.Helper()

		require.NoError(t, err)
		assert.Same(t, sess, mark, "the session handed in is marked")
	}

	refused := func(target error) func(t *testing.T, err error, mark, sess, earlier *session.Session) {
		return func(t *testing.T, err error, mark, _, earlier *session.Session) {
			t.Helper()

			require.ErrorIs(t, err, target)
			assert.Same(t, earlier, mark, "a failed check marks nothing")
		}
	}

	cases := []testCase{
		{name: "a chain that opted out", method: http.MethodPost, optOut: true, assert: marked},
		{name: "a safe method", method: http.MethodGet, layer: true, assert: marked},
		{name: "an unsafe method the layer did not judge (an exempt route)", method: http.MethodPost, layer: true, assert: marked},
		{name: "an unsafe method with the sign-in's token", method: http.MethodPost, token: stored, layer: true, unsafe: true, assert: marked},
		{
			name: "an unsafe method with no token", method: http.MethodPost, layer: true, unsafe: true,
			assert: refused(ErrCrossSiteRequest),
		},
		{
			name: "an unsafe method with another token", method: http.MethodPost, token: "csrf-other", layer: true, unsafe: true,
			assert: refused(ErrCrossSiteRequest),
		},
		{
			name: "an unsafe method with another token, after an earlier check passed", method: http.MethodPost,
			token: "csrf-other", layer: true, unsafe: true, earlier: &session.Session{ID: "s-earlier"},
			assert: refused(ErrCrossSiteRequest),
		},
		{name: "a request no CSRF layer judged", method: http.MethodPost, assert: refused(ErrConfig)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequestWithContext(t.Context(), tc.method, "/admin/users", nil)
			if tc.token != "" {
				req.Header.Set(DefaultCSRFTokenHeader, tc.token)
			}

			ex := NewExchange(t.Context(), NewHTTPRequest(req), NewHTTPResponseWriter(httptest.NewRecorder()))
			ex.csrfOptOut = tc.optOut
			ex.csrfChecked = tc.earlier

			if tc.layer {
				l := &csrfLayer{header: DefaultCSRFTokenHeader, tokens: sessionCSRFTokens{compare: subtle.ConstantTimeCompare}}
				ex.SetContext(context.WithValue(ex.Context(), csrfKey{}, &csrfRequest{layer: l, unsafe: tc.unsafe}))
			}

			sess := &session.Session{ID: "s-checked", CSRFToken: stored}

			err := CheckCSRFToken(ex, sess)
			tc.assert(t, err, ex.csrfChecked, sess, tc.earlier)
		})
	}
}

// TestExchangeScope_RestoresMarks pins that a run puts back the session marks
// it found (Chain.Assemble's saveScope and restoreScope): a session an inner
// chain's cookie authenticator checked (csrfChecked), or an inner chain's
// built-in bearer published (bearerSession), is not the outer chain's after
// the inner run returns, and a mark the outer run held is not lost.
func TestExchangeScope_RestoresMarks(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// mark is the mark under test on ex.
		mark func(ex *Exchange) **session.Session

		// outer is the mark the outer run held, nil for none.
		outer *session.Session

		assert func(t *testing.T, got, outer *session.Session)
	}

	putBack := func(t *testing.T, got, outer *session.Session) {
		t.Helper()

		assert.Same(t, outer, got, "the mark the outer run held is put back")
	}

	csrfChecked := func(ex *Exchange) **session.Session { return &ex.csrfChecked }
	bearerSession := func(ex *Exchange) **session.Session { return &ex.bearerSession }

	cases := []testCase{
		{name: "csrfChecked, an outer mark", mark: csrfChecked, outer: &session.Session{ID: "s-outer"}, assert: putBack},
		{name: "csrfChecked, no outer mark", mark: csrfChecked, assert: putBack},
		{name: "bearerSession, an outer mark", mark: bearerSession, outer: &session.Session{ID: "s-outer"}, assert: putBack},
		{name: "bearerSession, no outer mark", mark: bearerSession, assert: putBack},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ex := newScopeExchange(t)

			mark := tc.mark(ex)
			*mark = tc.outer

			saved := ex.saveScope()
			*mark = &session.Session{ID: "s-inner"}
			ex.restoreScope(saved)

			tc.assert(t, *mark, tc.outer)
		})
	}
}
