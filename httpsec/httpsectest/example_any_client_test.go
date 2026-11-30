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

// Example_anyClient drives the application over a real HTTP server with a
// client that builds its own requests, so the selection travels as a header
// pair. The whole file is the example: anyClient is the test code it shows, and
// TestExample_anyClient runs it.
func Example_anyClient() {
	// anyClient(t) holds the realistic test code.
}

// anyClient starts the application on an httptest server and selects the
// caller of each request with SelectionHeader and AnonymousHeader, as any HTTP
// client, including a fluent assertion library, can.
func anyClient(t *testing.T) {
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

	server := httptest.NewServer(chain.Middleware()(mux))
	t.Cleanup(server.Close)

	// get sends GET /vessels, letting mark set the selection header.
	get := func(mark func(h http.Header)) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/vessels", nil)
		require.NoError(t, err)

		mark(req.Header)

		resp, err := server.Client().Do(req)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		return resp.StatusCode
	}

	// The header pair selects the declared user.
	status := get(func(h http.Header) { h.Set(realm.SelectionHeader(t, "reader")) })
	assert.Equal(t, http.StatusOK, status)

	// The anonymous pair selects no caller at all.
	status = get(func(h http.Header) { h.Set(realm.AnonymousHeader(t)) })
	assert.Equal(t, http.StatusUnauthorized, status)
}
