package httpsectest_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/session"
)

// Example_recency tests a route behind the recency guard with users declared
// signed in at different distances. The whole file is the example: recency is
// the test code it shows, and TestExample_recency runs it.
func Example_recency() {
	// recency(t) holds the realistic test code.
}

// recency declares one user signed in a minute ago and one an hour ago, and
// sends each to a route that needs a sign-in within 15 minutes.
func recency(t *testing.T) {
	// One fake clock for the session manager, the chain and the guards, so
	// every time the test sees comes from one source. SignedInAgo is measured
	// on the session manager's clock.
	clk := clockwork.NewFakeClock()

	sessions, err := session.New(session.WithClock(clk))
	require.NoError(t, err)

	// Each request of a user with SignedInAgo carries a fresh session, created
	// through the chain's own session manager, signed in that long before the
	// request.
	realm := httpsectest.NewRealm(t,
		httpsectest.User("fresh", httpsectest.SignedInAgo(time.Minute)),
		httpsectest.User("stale", httpsectest.SignedInAgo(time.Hour)),
		httpsectest.WithSessions(sessions),
	)

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	var refusal error

	onRefusal := func(w http.ResponseWriter, _ *http.Request, err error) {
		refusal = err
		w.WriteHeader(httpsec.StatusForError(err))
	}

	chain, err := httpsec.New(realm.Option(), httpsec.EnableAuthorization(az), httpsec.WithClock(clk))
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az,
		httpsec.WithGuardClock(clk),
		httpsec.WithRecentAuthenticationWindow(15*time.Minute),
		httpsec.WithGuardErrorHandler(onRefusal),
	)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.Handle("POST /account/email", guards.RequireRecentAuthentication()(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })))

	router := chain.Middleware()(mux)

	send := func(key string) int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, realm.As(t, key,
			httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/account/email", nil)))

		return rec.Code
	}

	// Signed in a minute ago: inside the window, so the route runs.
	assert.Equal(t, http.StatusNoContent, send("fresh"))

	// Signed in an hour ago: the recency guard asks for a fresh proof.
	assert.Equal(t, http.StatusForbidden, send("stale"))

	var reauth *httpsec.ReauthenticationRequiredError
	assert.True(t, errors.As(refusal, &reauth))
}
