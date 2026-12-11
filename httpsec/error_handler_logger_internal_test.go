package httpsec

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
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

// abortRunMark is a context key an interceptor sets during the run.
type abortRunMark struct{}

// panickingIsError is a refusal whose classification gives up: its Is panics.
type panickingIsError struct{}

func (panickingIsError) Error() string { return "refused" }
func (panickingIsError) Is(error) bool { panic("the link's Is panicked") }

// ctxMarkHandler records, for every aborted-classification record, the
// abortRunMark value on the context the record was written with.
type ctxMarkHandler struct {
	mu    sync.Mutex
	marks []any
}

// classificationAbortedMessage is the message of the record under test.
const classificationAbortedMessage = "httpsec: error classification aborted"

func (h *ctxMarkHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *ctxMarkHandler) Handle(ctx context.Context, r slog.Record) error {
	if r.Message != classificationAbortedMessage {
		return nil
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.marks = append(h.marks, ctx.Value(abortRunMark{}))

	return nil
}

func (h *ctxMarkHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *ctxMarkHandler) WithGroup(string) slog.Handler      { return h }

// TestHandleError_AbortRecordCarriesTheRunsValues pins that the record the
// default error path writes when a refusal's classification gives up is
// written on the run's final context, so a handler that reads request values
// (a trace or request ID the run attached) finds them there, not on the
// exchange's context, which the run's scope restore has already reset.
func TestHandleError_AbortRecordCarriesTheRunsValues(t *testing.T) {
	t.Parallel()

	logs := &ctxMarkHandler{}

	chain, err := New(
		WithLogger(slog.New(logs)),
		RegisterInterceptor(InterceptorFunc(func(ex *Exchange, _ Next) error {
			ex.SetContext(context.WithValue(ex.Context(), abortRunMark{}, "run"))

			return panickingIsError{}
		}), OrderBearerToken),
	)
	require.NoError(t, err)

	rec := httptest.NewRecorder()
	chain.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("the handler must not run on a refused request")
	})).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))

	assert.Equal(t, http.StatusInternalServerError, rec.Code)

	logs.mu.Lock()
	defer logs.mu.Unlock()

	require.Len(t, logs.marks, 1, "the aborted classification is logged once")
	assert.Equal(t, "run", logs.marks[0], "the abort record is written on the run's context")
}
