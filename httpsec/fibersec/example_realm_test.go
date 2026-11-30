package fibersec_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
)

// Example_realm signs different users in to one fiber app, request by
// request. The whole file is the example: realmExample is the test code it
// shows, and TestExample_realm runs it.
func Example_realm() {
	// realmExample(t) holds the realistic test code.
}

// realmExample wires a realm into the application's own chain and fiber
// routes, then selects the caller on each request.
func realmExample(t *testing.T) {
	realm := httpsectest.NewRealm(t,
		httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
		httpsectest.User("nobody"),
	)

	// The application's real authorizer, judging through the realm's roles.
	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
	require.NoError(t, err)

	guards, err := fibersec.NewGuards(az)
	require.NoError(t, err)

	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
	app.Use(fibersec.Middleware(chain))
	app.Get("/vessels",
		guards.ResourcePrivileges("master", "vessels").RequireOne("read"),
		func(c fiber.Ctx) error { return c.SendStatus(http.StatusOK) })

	newRequest := func() *http.Request {
		return httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/vessels", nil)
	}

	tests := []struct {
		name    string
		request func() *http.Request
		assert  func(t *testing.T, status int)
	}{
		{
			name:    "reader holds READ",
			request: func() *http.Request { return realm.As(t, "reader", newRequest()) },
			assert:  func(t *testing.T, status int) { assert.Equal(t, http.StatusOK, status) },
		},
		{
			name:    "nobody holds nothing",
			request: func() *http.Request { return realm.As(t, "nobody", newRequest()) },
			assert:  func(t *testing.T, status int) { assert.Equal(t, http.StatusForbidden, status) },
		},
		{
			name:    "anonymous is unauthenticated",
			request: func() *http.Request { return realm.Anonymous(t, newRequest()) },
			assert:  func(t *testing.T, status int) { assert.Equal(t, http.StatusUnauthorized, status) },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := app.Test(tc.request())
			require.NoError(t, err)
			defer func() { require.NoError(t, resp.Body.Close()) }()
			tc.assert(t, resp.StatusCode)
		})
	}
}
