package fibersec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy/lockout"
)

// TestBusyBasic_Fiber pins that a Basic login refused as busy keeps its 503
// and Retry-After: 1 through the fiber adapter and its error handler, with no
// challenge, and never reaches the user store or the route.
func TestBusyBasic_Fiber(t *testing.T) {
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

	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
	app.Use(fibersec.Middleware(chain))
	app.Get("/records", func(c fiber.Ctx) error {
		reached = true

		return c.SendStatus(http.StatusOK)
	})

	_, release, err := authn.AcquireVerification(t.Context())
	require.NoError(t, err, "precondition: the slot was free")
	t.Cleanup(release)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/records", http.NoBody)
	req.SetBasicAuth("ada", "guess")

	// From an attributable peer: the in-memory transport reports the
	// unspecified address, which the source guard refuses before any slot.
	res := serveFrom(t, app, req, "198.51.100.7:51000")

	assert.Equal(t, http.StatusServiceUnavailable, res.status)
	assert.Equal(t, "1", res.header.Get("Retry-After"))
	assert.Empty(t, res.header.Get("WWW-Authenticate"), "a busy refusal was challenged as a 401")
	assert.False(t, reached, "the route was reached")
}
