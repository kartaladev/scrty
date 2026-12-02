package prblmsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kartaladev/prblm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/policy/lockout"
)

// unaskedUsers is a user store a busy login must never reach: it counts every
// load, and answers none.
type unaskedUsers struct{ loads *atomic.Int32 }

func (u unaskedUsers) LoadByUsername(context.Context, string) (*identity.Details, error) {
	u.loads.Add(1)

	return nil, identity.ErrUserNotFound
}

func (u unaskedUsers) LoadByUserID(context.Context, identity.UserID) (*identity.Details, error) {
	u.loads.Add(1)

	return nil, identity.ErrUserNotFound
}

// TestBusyLogin_RenderedAsProblem pins that a Basic login refused as busy,
// answered by the prblm handler on net/http, keeps the 503 status and the
// Retry-After the chain set, as a problem document with no detail.
func TestBusyLogin_RenderedAsProblem(t *testing.T) {
	t.Parallel()

	var loads atomic.Int32

	authn, err := authenticate.NewUsernamePasswordAuthenticator(unaskedUsers{loads: &loads},
		authenticate.WithPasswordVerificationLimit(1, 0))
	require.NoError(t, err)

	attempts, err := lockout.NewMemoryAttemptStore()
	require.NoError(t, err)

	h := prblm.NewHandler(prblm.WithNamespace("/probs"), newProblems(t).Option())

	chain, err := httpsec.New(
		httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{Authenticator: authn, Attempts: attempts}),
		httpsec.WithErrorHandler(h.Write),
	)
	require.NoError(t, err)

	_, release, err := authn.AcquireVerification(t.Context())
	require.NoError(t, err, "precondition: the slot was free")
	t.Cleanup(release)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/records", http.NoBody)
	req.SetBasicAuth("ada", "guess")

	rec := httptest.NewRecorder()
	chain.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})).ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "a busy refusal was challenged as a 401")
	assert.NotContains(t, rec.Body.String(), "busy", "the problem carried the error's text")
	assert.Zero(t, loads.Load(), "a busy login loaded the user")
}
