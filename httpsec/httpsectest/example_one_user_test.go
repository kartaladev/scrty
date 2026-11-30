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
	"github.com/kartaladev/scrty/identity"
)

// Example_oneUserPerChain signs one user in to every request of a chain, the
// shape a per-chain mock-user option migrates to. The whole file is the
// example: oneUserPerChain is the test code it shows, and
// TestExample_oneUserPerChain runs it.
func Example_oneUserPerChain() {
	// oneUserPerChain(t) holds the realistic test code.
}

// oneUserPerChain wires a one-user realm into the application's own chain and
// routes, then sends plain requests: no credential and no per-request step.
func oneUserPerChain(t *testing.T) {
	// One user is the realm's default, so every request runs as it.
	realm := httpsectest.NewRealm(t,
		httpsectest.User("reader", httpsectest.Grants("master", "vessels", "read")),
	)

	// The application's real authorizer, judging through the realm's roles.
	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	// The application's own chain, with the realm's option appended.
	chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az))
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az)
	require.NoError(t, err)

	vessels := guards.ResourcePrivileges("master", "vessels")

	mux := http.NewServeMux()
	mux.Handle("GET /vessels", vessels.RequireOne("read")(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			caller, _ := identity.PrincipalFromContext(r.Context())
			_, _ = w.Write([]byte(caller.ID))
		})))
	mux.Handle("DELETE /vessels", vessels.RequireOne("delete")(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))

	router := chain.Middleware()(mux)

	// The user holds READ, so the route runs and sees it as the caller.
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/vessels", nil))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "reader", rec.Body.String())

	// The same request selected as anonymous is refused: the realm's one
	// user is only the default.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, realm.Anonymous(t, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/vessels", nil)))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// It does not hold DELETE, so the real guard refuses it.
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/vessels", nil))
	assert.Equal(t, http.StatusForbidden, rec.Code)
}
