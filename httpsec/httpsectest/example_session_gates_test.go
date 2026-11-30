package httpsectest_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate/mfa"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// Example_sessionGates sends users whose sessions owe a second factor or a
// password change to the chain's own gates. The whole file is the example:
// sessionGates is the test code it shows, and TestExample_sessionGates runs
// it.
func Example_sessionGates() {
	// sessionGates(t) holds the realistic test code.
}

// sessionGates wires the second-factor and password-change gates as the
// application does, and declares one user for each pending state beside a
// plain one.
func sessionGates(t *testing.T) {
	// The chain's own session manager. The realm creates its users' sessions
	// through it, so the gates find them in its store.
	sessions, err := session.New()
	require.NoError(t, err)

	realm := httpsectest.NewRealm(t,
		httpsectest.User("owes-mfa", httpsectest.PendingSecondFactor()),
		httpsectest.User("owes-password", httpsectest.PendingPasswordChange()),
		httpsectest.User("plain"),
		httpsectest.WithSessions(sessions),
	)

	// The application's second factor. The gate's challenge lists the methods
	// the user can answer it with, looked up by the user's identifier in the
	// method's enrolment store.
	totp, err := mfa.NewTOTP(mfa.NewMemoryEnrolmentStore(), "Example")
	require.NoError(t, err)

	keys, err := signingkey.New(t.Context(), signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
	require.NoError(t, err)

	// The token generator is wired only because EnableMFA requires it, not
	// because the realm needs it.
	tokens, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
	require.NoError(t, err)

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	var refusal error

	chain, err := httpsec.New(
		realm.Option(),
		httpsec.EnableMFA([]mfa.Method{totp}, httpsec.WithMFATokens(tokens)),
		httpsec.EnablePasswordChangeGate(sessions),
		httpsec.EnableAuthorization(az),
		httpsec.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
			refusal = err
			w.WriteHeader(httpsec.StatusForError(err))
		}),
	)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /dashboard", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

	router := chain.Middleware()(mux)

	// send returns the status and the challenge a gate refused with, if any.
	send := func(key string) (int, policy.ChallengeKind) {
		refusal = nil

		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, realm.As(t, key,
			httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/dashboard", nil)))

		var challenge *httpsec.ChallengeError
		if errors.As(refusal, &challenge) {
			return rec.Code, challenge.Kind
		}

		return rec.Code, policy.ChallengeNone
	}

	// The second-factor gate challenges a session that owes a second factor.
	code, kind := send("owes-mfa")
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Equal(t, policy.ChallengeMFA, kind)

	// The password-change gate challenges a session that owes a new password.
	code, kind = send("owes-password")
	assert.Equal(t, http.StatusForbidden, code)
	assert.Equal(t, policy.ChallengePasswordChange, kind)

	// A user with no session option has no session, and both gates pass it.
	code, _ = send("plain")
	assert.Equal(t, http.StatusOK, code)
}
