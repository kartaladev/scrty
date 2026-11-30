package httpsec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// issuedValues is how many values each producer is asked for. Every producer draws its value
// at random, so a single draw proves little: a byte outside the cookie octet set shows up in
// only some draws.
const issuedValues = 100

// cookieSpy is a response writer that remembers every cookie handed to SetCookie, as the
// interceptor built it, before it passes the cookie on. The values are read here and not from
// the response, because net/http's own SetCookie silently strips a byte it dislikes from a
// value: a producer that issued one would show a clean Set-Cookie line, and the test would
// pass on net/http while the same value breaks on fiber.
type cookieSpy struct {
	httpsec.ResponseWriter

	mu      sync.Mutex
	cookies []http.Cookie
}

func (s *cookieSpy) SetCookie(cookie *httpsec.Cookie) {
	if cookie != nil {
		s.mu.Lock()
		s.cookies = append(s.cookies, *cookie)
		s.mu.Unlock()
	}

	s.ResponseWriter.SetCookie(cookie)
}

// valueOf is the value of the first cookie named name the spy saw.
func (s *cookieSpy) valueOf(t *testing.T, name string) string {
	t.Helper()

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range s.cookies {
		if c.Name == name {
			return c.Value
		}
	}

	require.Failf(t, "no cookie issued", "no cookie named %q was set, only %d others", name, len(s.cookies))

	return ""
}

// serveSpied runs req through chain with a writer that records the cookies the chain sets, and
// returns the value of the one named name.
func serveSpied(t *testing.T, chain *httpsec.Chain, req *http.Request, name string) string {
	t.Helper()

	return serveSpiedContext(t.Context(), t, chain, req, name)
}

func serveSpiedContext(ctx context.Context, t *testing.T, chain *httpsec.Chain, req *http.Request, name string) string {
	t.Helper()

	spy := &cookieSpy{ResponseWriter: httpsec.NewHTTPResponseWriter(httptest.NewRecorder())}
	run := chain.Assemble(func(*httpsec.Exchange) error { return nil }) //nolint:contextcheck // the exchange carries ctx

	ex := httpsec.NewExchange(ctx, httpsec.NewHTTPRequest(req), spy)
	require.NoError(t, run(ex))

	return spy.valueOf(t, name)
}

// cookieOctets reports whether every byte of value lies in RFC 6265's cookie-octet set:
// printable ASCII without space, double quote, comma, semicolon and backslash. It is
// narrower than net/http's Cookie.Valid, which still lets a space and a comma through.
func cookieOctets(value string) bool {
	for i := range len(value) {
		switch b := value[i]; {
		case b == 0x21,
			0x23 <= b && b <= 0x2b,
			0x2d <= b && b <= 0x3a,
			0x3c <= b && b <= 0x5b,
			0x5d <= b && b <= 0x7e:
		default:
			return false
		}
	}

	return true
}

// TestIssuedCookieValues_AreValidCookieOctets pins that every cookie value the library
// generates lies in the cookie octet set. The fiber adapter reports a cookie whose value
// fails net/http's rules as absent, so a value outside the set would silently break a
// deployment on fiber while passing on net/http.
//
// Each row drives one producer through its real code path and returns a function that issues
// one more value per call. Cookies set with an empty value only clear a cookie and carry no
// generated value: the logout, session-expiry, passwordless-finish, flow-cookie and end-session
// clears. They need no row.
//
// The producers are covered through the chain, except the OIDC provider's browser-session
// secret, which is read from the provider's resume result: the chain sets that value verbatim
// (setOIDCCookie). The OIDC provider's device-entry and end-session flow cookies draw the same
// secret as the authorization row.
func TestIssuedCookieValues_AreValidCookieOctets(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		cookie string
		// issue sets the producer up and returns what issues one value per call.
		issue func(t *testing.T) func() string
	}

	cases := []testCase{
		{
			name:   "session identifier set by the form login",
			cookie: httpsec.DefaultSessionCookieName,
			issue: func(t *testing.T) func() string {
				w := newBrowserWorld(t).build(t)

				return func() string {
					req := postValues(t.Context(), httpsec.DefaultLoginPath, e2eSource, url.Values{
						httpsec.DefaultLoginUsernameParam: {e2eAddress},
						httpsec.DefaultLoginPasswordParam: {e2ePassword},
					})

					return serveSpied(t, w.chain, req, httpsec.DefaultSessionCookieName)
				}
			},
		},
		{
			name:   "magic-link binding nonce",
			cookie: httpsec.DefaultBindingCookieName,
			issue: func(t *testing.T) func() string {
				h := newMagicLinkHarness(t)
				c := h.chain(t)

				return func() string {
					req := formRequest(t.Context(), DefaultMagicLinkRequestPathForTest,
						url.Values{"email": {magicLinkKnown}}.Encode())

					return serveSpied(t, c, req, httpsec.DefaultBindingCookieName)
				}
			},
		},
		{
			name:   "OIDC login flow handle",
			cookie: httpsec.DefaultOIDCFlowCookieName,
			issue: func(t *testing.T) func() string {
				h := newOIDCHarness(t)
				c := h.chain(t)

				return func() string {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
						httpsec.DefaultOIDCAuthorizePath+testOIDCProvider, nil)

					return serveSpied(t, c, req, httpsec.DefaultOIDCFlowCookieName)
				}
			},
		},
		{
			name:   "passwordless ceremony binding",
			cookie: httpsec.DefaultPasswordlessCookieName,
			issue: func(t *testing.T) func() string {
				d := newPwlDeployment(t).build(t)

				// Each begin comes from its own source: one source is limited to 50 begins.
				var n int

				return func() string {
					n++

					req := post(t.Context(), passwordlessBeginPath, "")
					req.RemoteAddr = fmt.Sprintf("198.51.100.%d:51000", n)

					return serveSpied(t, d.chain, req, httpsec.DefaultPasswordlessCookieName)
				}
			},
		},
		{
			name:   "OIDC provider flow secret",
			cookie: flowCookie,
			issue: func(t *testing.T) func() string {
				w := newOPFlow(t, flowSetup{})

				return func() string {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet,
						w.issuer+flowAuthorizePath+"?"+flowParams(flowWeb).Encode(), nil)
					req.RemoteAddr = flowAddr

					return serveSpied(t, w.chain, req, flowCookie)
				}
			},
		},
		{
			name:   "OIDC provider browser-session secret",
			cookie: httpsec.OIDCBrowserSessionCookie,
			issue: func(t *testing.T) func() string {
				w := newOPFlow(t, flowSetup{})

				return func() string {
					return w.browserSession(t, w.session(t))
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			next := tc.issue(t)

			// Every row asserts the same invariant, so one block judges them all: each of the
			// values the producer issues is a valid cookie value and lies in the cookie octet set.
			seen := make(map[string]struct{}, issuedValues)

			for i := range issuedValues {
				value := next()

				require.NotEmpty(t, value, "%s: draw %d issued an empty value", tc.name, i)
				require.NoError(t, (&http.Cookie{Name: tc.cookie, Value: value}).Valid(), //nolint:gosec // G124: a value under test, never sent
					"%s: draw %d issued %q, which net/http rejects as a cookie value", tc.name, i, value)
				assert.Truef(t, cookieOctets(value),
					"%s: draw %d issued %q, which has a byte outside the cookie octet set", tc.name, i, value)

				seen[value] = struct{}{}
			}

			assert.Len(t, seen, issuedValues, "%s: every draw is a new value, so every draw really ran the producer", tc.name)
		})
	}
}
