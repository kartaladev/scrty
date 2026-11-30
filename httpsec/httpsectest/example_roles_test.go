package httpsectest_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
)

// Example_roles declares shared roles, a user holding two roles, a super-role
// user and a service caller with scopes, and shows the status the
// application's real guards give each. The whole file is the example: roles
// is the test code it shows, and TestExample_roles runs it.
func Example_roles() {
	// roles(t) holds the realistic test code.
}

// roles runs each declared user against the same routes. Each check builds a
// chain whose realm names that user as its default.
func roles(t *testing.T) {
	declarations := []httpsectest.Entry{
		// Shared roles: users hold them through Roles.
		httpsectest.Role("viewer", httpsectest.Grants("master", "vessels", "read")),
		httpsectest.Role("exporter", httpsectest.Grants("master", "vessels", "read", "export")),

		// Two users sharing one role.
		httpsectest.User("ana", httpsectest.Roles("viewer")),
		httpsectest.User("ben", httpsectest.Roles("viewer")),

		// A user holding both roles, acting under the one that cannot export.
		httpsectest.User("cy", httpsectest.Roles("viewer", "exporter"), httpsectest.ActiveRole("viewer")),

		// A super-role user: its role is not subject to privilege checks.
		httpsectest.User("root", httpsectest.SuperRole()),

		// A service caller, judged by its scopes.
		httpsectest.User("batch", httpsectest.Service(), httpsectest.Scopes("reports:read")),
	}

	// status sends GET path as the user key through the application's chain.
	status := func(t *testing.T, key, path string) int {
		t.Helper()

		realm := httpsectest.NewRealm(t, append(declarations, httpsectest.DefaultUser(key))...)

		az, err := authorize.NewPrivilegeAuthorizer(realm)
		require.NoError(t, err)

		chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
		require.NoError(t, err)

		guards, err := httpsec.NewGuards(az)
		require.NoError(t, err)

		reportsScope, err := guards.Require(authorize.HasAllScopes("reports:read"))
		require.NoError(t, err)

		ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		vessels := guards.ResourcePrivileges("master", "vessels")

		mux := http.NewServeMux()
		mux.Handle("GET /vessels", vessels.RequireOne("read")(ok))
		mux.Handle("GET /vessels/export", vessels.RequireOne("export")(ok))
		mux.Handle("GET /reports", reportsScope(ok))

		rec := httptest.NewRecorder()
		chain.Middleware()(mux).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))

		return rec.Code
	}

	// A shared role grants the same to every user holding it.
	assert.Equal(t, http.StatusOK, status(t, "ana", "/vessels"))
	assert.Equal(t, http.StatusOK, status(t, "ben", "/vessels"))

	// Only the active role counts: cy holds "exporter" but acts as "viewer".
	assert.Equal(t, http.StatusOK, status(t, "cy", "/vessels"))
	assert.Equal(t, http.StatusForbidden, status(t, "cy", "/vessels/export"))

	// A super role passes a privilege it was never granted.
	assert.Equal(t, http.StatusOK, status(t, "root", "/vessels/export"))

	// A service caller passes on its scopes; a user without them does not.
	assert.Equal(t, http.StatusOK, status(t, "batch", "/reports"))
	assert.Equal(t, http.StatusForbidden, status(t, "ana", "/reports"))
}
