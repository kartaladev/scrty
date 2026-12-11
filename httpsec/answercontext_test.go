package httpsec_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/internal/guardauth"
)

var errAnswerContextRefusal = errors.New("refused after resolving a value")

// answerKey is a value a run puts on the exchange's context before it refuses.
type answerKey struct{}

// TestAnswerContext pins the module-internal context the gin and fiber
// adapters answer a refusal on, through guardauth.AnswerContext: what the
// net/http adapter hands its error handler, the run's final context (else the
// exchange's own), with every value and without the cancellation.
func TestAnswerContext(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// run runs a chain on ex, whose context cancel ends, and returns what
		// AnswerContext is asked about.
		run    func(t *testing.T, ex *httpsec.Exchange, cancel context.CancelFunc) any
		assert func(t *testing.T, got context.Context, ex *httpsec.Exchange)
	}

	// settingChain puts "resolved" under answerKey, runs act, then refuses.
	settingChain := func(t *testing.T, act func()) *httpsec.Chain {
		t.Helper()

		c, err := httpsec.New(httpsec.RegisterInterceptor(httpsec.InterceptorFunc(
			func(ex *httpsec.Exchange, _ httpsec.Next) error {
				ex.SetContext(context.WithValue(ex.Context(), answerKey{}, "resolved"))
				act()

				return errAnswerContextRefusal
			}), httpsec.OrderAuthorizer))
		require.NoError(t, err)

		return c
	}

	notCancelled := func(t *testing.T, got context.Context) {
		t.Helper()
		assert.NoError(t, got.Err(), "the answer context carries the request's cancellation")
		assert.Nil(t, got.Done(), "the answer context can still be cancelled")
		_, hasDeadline := got.Deadline()
		assert.False(t, hasDeadline, "the answer context carries a deadline")
	}

	cases := []testCase{
		{
			name: "not an exchange",
			run:  func(*testing.T, *httpsec.Exchange, context.CancelFunc) any { return "not an exchange" },
			assert: func(t *testing.T, got context.Context, _ *httpsec.Exchange) {
				assert.Nil(t, got)
			},
		},
		{
			name: "a nil exchange",
			run:  func(*testing.T, *httpsec.Exchange, context.CancelFunc) any { return (*httpsec.Exchange)(nil) },
			assert: func(t *testing.T, got context.Context, _ *httpsec.Exchange) {
				assert.Nil(t, got)
			},
		},
		{
			name: "an exchange with no context, not built by NewExchange",
			run:  func(*testing.T, *httpsec.Exchange, context.CancelFunc) any { return &httpsec.Exchange{} },
			assert: func(t *testing.T, got context.Context, _ *httpsec.Exchange) {
				assert.Nil(t, got)
			},
		},
		{
			name: "before any run: the exchange's own context, without its cancellation",
			run: func(_ *testing.T, ex *httpsec.Exchange, cancel context.CancelFunc) any {
				cancel()

				return ex
			},
			assert: func(t *testing.T, got context.Context, ex *httpsec.Exchange) {
				require.NotNil(t, got)
				assert.Equal(t, "base", got.Value(baseKey{}), "the exchange's own value")
				require.Error(t, ex.Context().Err(), "precondition: the exchange's context was cancelled")
				notCancelled(t, got)
			},
		},
		{
			name: "after a run: the value the run set, though the exchange's context was put back",
			run: func(t *testing.T, ex *httpsec.Exchange, cancel context.CancelFunc) any {
				require.ErrorIs(t, settingChain(t, func() {}).Assemble(okTerminal)(ex), errAnswerContextRefusal)
				cancel()

				return ex
			},
			assert: func(t *testing.T, got context.Context, ex *httpsec.Exchange) {
				require.NotNil(t, got)
				assert.Equal(t, "resolved", got.Value(answerKey{}), "the value the run resolved")
				assert.Equal(t, "base", got.Value(baseKey{}), "the value from before the run")
				assert.Nil(t, ex.Context().Value(answerKey{}), "precondition: the exchange's context was put back")
				notCancelled(t, got)
			},
		},
		{
			name: "cancelled mid-run: the run's values, without the cancellation",
			run: func(t *testing.T, ex *httpsec.Exchange, cancel context.CancelFunc) any {
				require.ErrorIs(t, settingChain(t, cancel).Assemble(okTerminal)(ex), errAnswerContextRefusal)

				return ex
			},
			assert: func(t *testing.T, got context.Context, _ *httpsec.Exchange) {
				require.NotNil(t, got)
				assert.Equal(t, "resolved", got.Value(answerKey{}))
				notCancelled(t, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(context.WithValue(t.Context(), baseKey{}, "base"))
			t.Cleanup(cancel)

			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			ex := httpsec.NewExchange(ctx, httpsec.NewHTTPRequest(r), httpsec.NewHTTPResponseWriter(httptest.NewRecorder()))

			subject := tc.run(t, ex, cancel)
			tc.assert(t, guardauth.AnswerContext(subject), ex)
		})
	}
}

// baseKey is a value on the exchange's context before any run.
type baseKey struct{}
