package ginsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy/lockout"
)

// TestBusyBasic_Gin pins that a Basic login refused as busy keeps its 503
// and Retry-After: 1 through the gin adapter, with no challenge, and never
// reaches the user store or the route.
func TestBusyBasic_Gin(t *testing.T) {
	t.Parallel()

	users := NewMockUserLoader(gomock.NewController(t))
	users.EXPECT().LoadByUsername(gomock.Any(), gomock.Any()).Times(0)

	authn, err := authenticate.NewUsernamePasswordAuthenticator(users,
		authenticate.WithPasswordVerificationLimit(1, 0))
	require.NoError(t, err)

	chain := newChain(t, httpsec.EnableBasicAuth(httpsec.BasicAuthDeps{
		Authenticator: authn, Attempts: must.Must(lockout.NewMemoryAttemptStore()),
	}))

	var reached bool

	eng := gin.New()
	eng.Use(ginsec.Middleware(chain))
	eng.GET("/records", func(gc *gin.Context) {
		reached = true
		gc.Status(http.StatusOK)
	})

	_, release, err := authn.AcquireVerification(t.Context())
	require.NoError(t, err, "precondition: the slot was free")
	t.Cleanup(release)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/records", http.NoBody)
	req.SetBasicAuth("ada", "guess")

	rec := serve(eng, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "1", rec.Header().Get("Retry-After"))
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "a busy refusal was challenged as a 401")
	assert.False(t, reached, "the route was reached")
}
