package httpsectest_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/httpsectest"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token"
	"github.com/kartaladev/scrty/token/signingkey"
)

// Example_realCredential keeps a real bearer token beside the realm: the token
// wins over the realm's default user, and a token sent together with a
// per-request selection is refused. The whole file is the example:
// realCredential is the test code it shows, and TestExample_realCredential
// runs it.
func Example_realCredential() {
	// realCredential(t) holds the realistic test code.
}

// accountStore is the application's user store, reduced to what the bearer
// token's verification reloads.
type accountStore struct{}

func (accountStore) LoadByUsername(_ context.Context, username string) (*identity.Details, error) {
	return &identity.Details{ID: identity.UserID(username), Username: username, Active: true}, nil
}

func (accountStore) LoadByUserID(_ context.Context, id identity.UserID) (*identity.Details, error) {
	return &identity.Details{ID: id, Username: string(id), Active: true}, nil
}

// realCredential wires bearer tokens into the chain beside the realm, then
// sends three requests: none, a token, and a token with a selection.
func realCredential(t *testing.T) {
	ctx := t.Context()

	// The application's real bearer setup, with a token for "alice".
	sessions, err := session.New()
	require.NoError(t, err)

	keys, err := signingkey.New(ctx, signingkey.WithKeyStore(signingkey.NewMemoryKeyStore()))
	require.NoError(t, err)

	generator, err := token.NewGenerator(keys, token.WithoutIssuer(), token.WithoutAudience())
	require.NoError(t, err)

	alice := &identity.Principal{ID: "alice", Username: "alice"}

	sess, err := sessions.Create(ctx, alice.ID)
	require.NoError(t, err)

	tok, err := generator.Generate(ctx, sess.ID, alice)
	require.NoError(t, err)

	bearer := httpsec.EnableBearerToken(httpsec.BearerTokenDeps{
		Verifier: generator, Sessions: sessions, Users: accountStore{},
	})

	// A one-user realm: "reader" is the default for a request with no credential.
	realm := httpsectest.NewRealm(t, httpsectest.User("reader"))

	az, err := authorize.NewPrivilegeAuthorizer(realm)
	require.NoError(t, err)

	var refused error

	chain, err := httpsec.New(realm.Option(), bearer, httpsec.EnableAuthorization(az),
		httpsec.WithErrorHandler(func(w http.ResponseWriter, _ *http.Request, err error) {
			refused = err

			w.WriteHeader(httpsec.StatusForError(err))
		}))
	require.NoError(t, err)

	guards, err := httpsec.NewGuards(az)
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.Handle("GET /me", guards.RequireAuthenticated()(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			caller, _ := identity.PrincipalFromContext(r.Context())
			_, _ = w.Write([]byte(caller.ID))
		})))

	router := chain.Middleware()(mux)

	send := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)

		return rec
	}

	newRequest := func() *http.Request {
		return httptest.NewRequestWithContext(ctx, http.MethodGet, "/me", nil)
	}

	// No credential: the default user.
	rec := send(newRequest())
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "reader", rec.Body.String())

	// A real token wins over the default user.
	req := newRequest()
	req.Header.Set("Authorization", "Bearer "+tok)

	rec = send(req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "alice", rec.Body.String())

	// A token and a selection are two identities on one request: refused, so
	// the test bug shows instead of one identity silently winning.
	req = realm.As(t, "reader", req)

	rec = send(req)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.ErrorIs(t, refused, httpsectest.ErrIdentityConflict)
}
