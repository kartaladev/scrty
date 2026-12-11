package fibersec_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// TestMiddleware_RulesSeeTheHostFiberRoutes pins that the rules judge the host
// fiber's Domain router routes on: fiber removes every trailing dot from the
// request host, so a rule for "admin.example" must also refuse a request that
// names it with trailing dots, in any letter case, with or without a port.
func TestMiddleware_RulesSeeTheHostFiberRoutes(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		host   string
		assert func(t *testing.T, status int, body string)
	}

	refused := func(t *testing.T, status int, body string) {
		t.Helper()
		assert.Equal(t, http.StatusUnauthorized, status)
		assert.NotContains(t, body, "private")
	}

	cases := []testCase{
		{name: "the exact host", host: "admin.example", assert: refused},
		{name: "one trailing dot", host: "admin.example.", assert: refused},
		{name: "mixed case with a trailing dot", host: "ADMIN.Example.", assert: refused},
		{name: "several trailing dots", host: "admin.example..", assert: refused},
		{name: "a trailing dot before a port", host: "admin.example.:8443", assert: refused},
		{
			name: "another host is public",
			host: "docs.example",
			assert: func(t *testing.T, status int, body string) {
				assert.Equal(t, http.StatusOK, status)
				assert.Equal(t, "public", body)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, err := httpsec.New(httpsec.EnableAuthorization(permittingAuthorizer(t),
				authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithHost("admin.example"), Require: authorize.Authenticated()},
				authorize.Rule[httpsec.Request]{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
			))
			require.NoError(t, err)

			app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
			app.Use(fibersec.Middleware(chain))
			app.Domain("admin.example").Get("/", func(c fiber.Ctx) error { return c.SendString("private") })
			app.Get("/", func(c fiber.Ctx) error { return c.SendString("public") })

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Host = tc.host

			res, err := app.Test(req)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()

			b, err := io.ReadAll(res.Body)
			require.NoError(t, err)

			tc.assert(t, res.StatusCode, string(b))
		})
	}
}
