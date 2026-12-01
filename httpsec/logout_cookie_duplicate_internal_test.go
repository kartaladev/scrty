package httpsec

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/identity"
)

// TestLogout_ExpiresCookieOnlyWhenPresentedOnce pins that logout drops the
// browser's session cookie only when the request carried it exactly once: a
// duplicate names no session this request ended, and an expiry would remove the
// victim's cookie while a planted twin survives. The cookie session refuses a
// duplicate before logout runs on a built chain, so the interceptor is driven
// directly.
func TestLogout_ExpiresCookieOnlyWhenPresentedOnce(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		cookies []string
		assert  func(t *testing.T, setCookies []string)
	}

	cases := []testCase{
		{
			name:    "a cookie presented once is expired",
			cookies: []string{DefaultSessionCookieName + "=a"},
			assert: func(t *testing.T, setCookies []string) {
				t.Helper()
				require.Len(t, setCookies, 1)
				assert.Contains(t, setCookies[0], "Max-Age=0")
			},
		},
		{
			name:    "a cookie presented twice is not expired",
			cookies: []string{DefaultSessionCookieName + "=a; " + DefaultSessionCookieName + "=b"},
			assert: func(t *testing.T, setCookies []string) {
				t.Helper()
				assert.Empty(t, setCookies)
			},
		},
		{
			name:    "a cookie presented on two header lines is not expired",
			cookies: []string{DefaultSessionCookieName + "=a", DefaultSessionCookieName + "=b"},
			assert: func(t *testing.T, setCookies []string) {
				t.Helper()
				assert.Empty(t, setCookies)
			},
		},
		{
			name:   "no cookie sets none",
			assert: func(t *testing.T, setCookies []string) { t.Helper(); assert.Empty(t, setCookies) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			l := &logout{
				path:   endpointPath{resolved: DefaultLogoutPath},
				log:    slog.New(slog.DiscardHandler),
				cookie: &sessionCookie{name: DefaultSessionCookieName},
			}

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, DefaultLogoutPath, nil)
			for _, c := range tc.cookies {
				req.Header.Add("Cookie", c)
			}

			rec := httptest.NewRecorder()
			ex := &Exchange{
				Request: NewHTTPRequest(req),
				Writer:  NewHTTPResponseWriter(rec),
				Authentication: &authenticate.Authentication{
					Principal: &identity.Principal{ID: "u-1", Kind: identity.KindUser},
					Time:      time.Now(),
				},
			}

			require.NoError(t, l.Intercept(ex, func(*Exchange) error { return nil }))
			tc.assert(t, rec.Header().Values("Set-Cookie"))
		})
	}
}
