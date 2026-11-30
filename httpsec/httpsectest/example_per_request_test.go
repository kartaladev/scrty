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

// Example_perRequestTable runs one router for a whole table of cases, each
// naming the user it runs as. The whole file is the example: perRequestTable is
// the test code it shows, and TestExample_perRequestTable runs it.
func Example_perRequestTable() {
	// perRequestTable(t) holds the realistic test code.
}

// perRequestTable builds the application's chain and routes once, then picks
// the caller of each request with As and Anonymous.
func perRequestTable(t *testing.T) {
	// Two users and no default: each request says who it runs as.
	realm := httpsectest.NewRealm(t,
		httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
		httpsectest.User("nobody"),
	)

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.Handle("GET /vessels", guards.ResourcePrivileges("master", "vessels").RequireOne("read")(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })))

	// One router serves every case.
	router := chain.Middleware()(mux)

	type testCase struct {
		name string
		// user is the declared user the request runs as; empty runs it anonymous.
		user   string
		assert func(t *testing.T, rec *httptest.ResponseRecorder)
	}

	status := func(want int) func(t *testing.T, rec *httptest.ResponseRecorder) {
		return func(t *testing.T, rec *httptest.ResponseRecorder) { assert.Equal(t, want, rec.Code) }
	}

	cases := []testCase{
		{name: "a user holding the privilege", user: "reader", assert: status(http.StatusOK)},
		{name: "a user without it", user: "nobody", assert: status(http.StatusForbidden)},
		{name: "an anonymous caller", user: "", assert: status(http.StatusUnauthorized)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/vessels", nil)

			if tc.user == "" {
				req = realm.Anonymous(t, req)
			} else {
				req = realm.As(t, tc.user, req)
			}

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			tc.assert(t, rec)
		})
	}
}
