package fibersec_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
)

// TestRealm_LeavesCookieHeaderAsSent pins that a realm-wired chain hands the
// route the Cookie lines the client sent, byte for byte, as an app with no
// realm does: the realm removes its selection header, and doing so must not
// make fasthttp rebuild the Cookie header from its parse.
func TestRealm_LeavesCookieHeaderAsSent(t *testing.T) {
	t.Parallel()

	// observe reports the Cookie header the route reads, as fiber's Get and as
	// the raw lines, joined with a separator the lines cannot hold.
	observe := func(c fiber.Ctx) error {
		raw := c.Request().Header.PeekAll(fiber.HeaderCookie)
		lines := make([]string, len(raw))
		for i, l := range raw {
			lines[i] = string(l)
		}

		return c.SendString("get=" + c.Get(fiber.HeaderCookie) + "\nraw=" + strings.Join(lines, "\x00"))
	}

	read := func(t *testing.T, app *fiber.App, req *http.Request) string {
		t.Helper()

		resp, err := app.Test(req)
		require.NoError(t, err)

		defer func() { require.NoError(t, resp.Body.Close()) }()

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

		return string(body)
	}

	newApp := func(t *testing.T, mw ...fiber.Handler) *fiber.App {
		t.Helper()

		app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
		for _, m := range mw {
			app.Use(m)
		}

		app.Get("/", observe)

		return app
	}

	realm := httpsectest.NewRealm(t, httpsectest.User("reader"))

	chain, err := httpsec.New(realm.Option())
	require.NoError(t, err)

	realmApp := newApp(t, fibersec.Middleware(chain))
	plainApp := newApp(t)

	type testCase struct {
		name   string
		lines  []string
		marked bool
	}

	shapes := []struct {
		name  string
		lines []string
	}{
		{"quoted value with a space", []string{`a="x y"`}},
		{"quoted value", []string{`a="x"`}},
		{"two Cookie lines", []string{"a=1", "b=2"}},
		{"duplicate name", []string{"a=1; a=2"}},
		{"backslash value", []string{`a=x\y; b=2`}},
		{"empty value and stray separator", []string{"a=; ; b=2"}},
		{"value fasthttp may drop", []string{"a=1; =novalue; b=2"}},
	}

	var cases []testCase
	for _, s := range shapes {
		cases = append(cases,
			testCase{name: s.name + "/unmarked", lines: s.lines},
			testCase{name: s.name + "/marked", lines: s.lines, marked: true},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			newReq := func() *http.Request {
				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Header["Cookie"] = tc.lines

				return req
			}

			want := read(t, plainApp, newReq())

			req := newReq()
			if tc.marked {
				req = realm.As(t, "reader", req)
			}

			assert.Equal(t, want, read(t, realmApp, req))
		})
	}
}

// TestDelHeaders_LeavesCookieHeaderAsSent pins that removing headers from a
// request removes exactly the headers match selects: the Cookie lines a route
// reads afterwards are byte for byte the ones it reads when nothing was
// removed, unless match selected Cookie itself, which removes every line.
func TestDelHeaders_LeavesCookieHeaderAsSent(t *testing.T) {
	t.Parallel()

	const seenForwarded = "X-Seen-Forwarded-For"

	// observe reports the Cookie header the route reads, as fiber's Get and as
	// the raw lines, and echoes X-Forwarded-For so a case can see it removed.
	observe := func(c fiber.Ctx) error {
		raw := c.Request().Header.PeekAll(fiber.HeaderCookie)
		lines := make([]string, len(raw))
		for i, l := range raw {
			lines[i] = string(l)
		}

		c.Set(seenForwarded, c.Get(fiber.HeaderXForwardedFor))

		return c.SendString("get=" + c.Get(fiber.HeaderCookie) + "\nraw=" + strings.Join(lines, "\x00"))
	}

	newApp := func(mw ...fiber.Handler) *fiber.App {
		app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
		for _, m := range mw {
			app.Use(m)
		}

		app.Get("/", observe)

		return app
	}

	delHeaders := func(match func(string) bool) fiber.Handler {
		return func(c fiber.Ctx) error {
			fibersec.NewRequest(c).(interface{ DelHeaders(func(string) bool) }).DelHeaders(match)

			return c.Next()
		}
	}

	proxies, err := httpsec.New(httpsec.EnableTrustedProxies(httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
	}))
	require.NoError(t, err)

	plainApp := newApp()

	// asSent is the outcome of every case that must not touch the cookies: the
	// route reads what it reads with nothing removed, and X-Forwarded-For is gone.
	asSent := func(t *testing.T, got, plain response) {
		t.Helper()

		assert.Equal(t, plain.body, got.body, "the Cookie header is left as sent")
		assert.Empty(t, got.header.Get(seenForwarded), "X-Forwarded-For is removed")
	}

	type testCase struct {
		name   string
		app    *fiber.App
		assert func(t *testing.T, got, plain response)
	}

	kinds := []testCase{
		{
			name: "match selecting X-Forwarded-For",
			app: newApp(delHeaders(func(name string) bool {
				return strings.EqualFold(name, fiber.HeaderXForwardedFor)
			})),
			assert: asSent,
		},
		{
			name: "match selecting Cookie",
			app: newApp(delHeaders(func(name string) bool {
				return strings.EqualFold(name, fiber.HeaderCookie)
			})),
			assert: func(t *testing.T, got, _ response) {
				t.Helper()

				assert.Equal(t, "get=\nraw=", got.body, "every Cookie line is removed")
				assert.Equal(t, "203.0.113.7", got.header.Get(seenForwarded), "X-Forwarded-For is left alone")
			},
		},
		{
			name:   "trusted-proxy chain from a loopback peer",
			app:    newApp(fibersec.Middleware(proxies)),
			assert: asSent,
		},
	}

	shapes := []struct {
		name  string
		lines []string
	}{
		{"quoted value with a space", []string{`a="x y"`}},
		{"two Cookie lines", []string{"a=1", "b=2"}},
		{"empty value and stray separator", []string{"a=; ; b=2"}},
		{"value fasthttp may drop", []string{"a=1; =novalue; b=2"}},
	}

	for _, k := range kinds {
		for _, s := range shapes {
			t.Run(k.name+"/"+s.name, func(t *testing.T) {
				newReq := func() *http.Request {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
					req.Header["Cookie"] = s.lines
					req.Header.Set(fiber.HeaderXForwardedFor, "203.0.113.7")

					return req
				}

				plain := serveFrom(t, plainApp, newReq(), "127.0.0.1:41000")
				require.Equal(t, http.StatusOK, plain.status, plain.body)

				got := serveFrom(t, k.app, newReq(), "127.0.0.1:41000")
				require.Equal(t, http.StatusOK, got.status, got.body)

				k.assert(t, got, plain)
			})
		}
	}
}
