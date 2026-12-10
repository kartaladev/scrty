package httpsec

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/internal/ctxlog"
)

// TestWithErrorHandler_SeesTheChainLogger pins that the request the consumer's
// error handler is handed carries the chain's logger (WithLogger), as the
// run's own context did, so a record the handler routes through the library
// lands where the chain's records do. It is internal because the logger rides
// on the context under a module-internal key.
func TestWithErrorHandler_SeesTheChainLogger(t *testing.T) {
	t.Parallel()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	var got *slog.Logger

	chain, err := New(
		WithLogger(logger),
		RegisterInterceptor(InterceptorFunc(func(*Exchange, Next) error {
			return ErrAuthenticationRequired
		}), OrderBearerToken),
		WithErrorHandler(func(w http.ResponseWriter, r *http.Request, _ error) {
			got = ctxlog.From(r.Context())
			w.WriteHeader(http.StatusUnauthorized)
		}),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	chain.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the handler must not run on a refused request")
	})).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusUnauthorized, rec.Code)
	assert.Same(t, logger, got, "the handler's request carries the chain's logger")
}
