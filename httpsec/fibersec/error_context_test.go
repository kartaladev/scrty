package fibersec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// stampKey is what an interceptor of the chain writes on the run's context.
type stampKey struct{}

// lateKey is written after the route ran.
type lateKey struct{}

// seenByHandler is what a consumer's fiber error handler read from the context
// of the refusal it was handed.
type seenByHandler struct {
	called      bool
	client      bool
	stamp       any
	late        any
	trace       any
	hasDeadline bool
	ctxErr      error
	routeRan    bool
}

// TestFiber_ErrorHandlerReadsTheRunsValues pins that the context a consumer's
// fiber error handler reads carries what the chain's run resolved, without its
// cancellation or a deadline, for a refusal made before the route and for one
// made after it.
func TestFiber_ErrorHandlerReadsTheRunsValues(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// interceptors is what the chain is built with, in the order given.
		interceptors func() []httpsec.Option
		// inner, when set, builds a second, different chain mounted behind the
		// first, so the route runs inside both.
		inner  func() []httpsec.Option
		assert func(t *testing.T, res response, got seenByHandler)
	}

	stampingAs := func(v string) httpsec.Interceptor {
		return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
			ex.SetContext(context.WithValue(ex.Context(), stampKey{}, v))

			return next(ex)
		})
	}
	stamping := stampingAs("stamped")

	// refusingAfterRoute refuses once the route has run, after writing a late
	// value on the run's context.
	refusingAfterRoute := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		if err := next(ex); err != nil {
			return err
		}

		ex.SetContext(context.WithValue(ex.Context(), lateKey{}, "late"))

		return httpsec.ErrAuthenticationRequired
	})

	cases := []testCase{
		{
			name: "a refusal before the route carries the resolved client and the run's values",
			interceptors: func() []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(stamping, httpsec.OrderBearerToken),
					httpsec.RegisterInterceptor(refusing(httpsec.ErrAuthenticationRequired, nil), httpsec.OrderBearerToken+1),
				}
			},
			assert: func(t *testing.T, res response, got seenByHandler) {
				assert.Equal(t, http.StatusUnauthorized, res.status)
				require.True(t, got.called)
				assert.False(t, got.routeRan)
				assert.True(t, got.client, "the client the chain resolved is readable")
				assert.Equal(t, "stamped", got.stamp, "a value an interceptor wrote is readable")
				assert.Equal(t, "outside", got.trace, "a value set outside the chain is still readable")
				assert.NoError(t, got.ctxErr, "the run's end-of-request cancellation does not reach the handler")
				assert.False(t, got.hasDeadline)
			},
		},
		{
			name: "a refusal made after the route ran reads the run's final context",
			interceptors: func() []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(stamping, httpsec.OrderBearerToken),
					httpsec.RegisterInterceptor(refusingAfterRoute, httpsec.OrderBearerToken+1),
				}
			},
			assert: func(t *testing.T, res response, got seenByHandler) {
				assert.Equal(t, http.StatusUnauthorized, res.status)
				require.True(t, got.called)
				assert.True(t, got.routeRan)
				assert.True(t, got.client)
				assert.Equal(t, "stamped", got.stamp)
				assert.Equal(t, "late", got.late, "a value set after the route ran is read, as net/http's handler reads it")
				assert.Equal(t, "outside", got.trace)
				assert.NoError(t, got.ctxErr)
			},
		},
		{
			// The inner refusal passes through the outer chain as the route's
			// error, so it keeps the context the inner chain answered it on.
			name: "a refusal by an inner chain nested in another reads the inner run's final context",
			interceptors: func() []httpsec.Option {
				return []httpsec.Option{httpsec.RegisterInterceptor(stampingAs("outer"), httpsec.OrderBearerToken)}
			},
			inner: func() []httpsec.Option {
				return []httpsec.Option{
					httpsec.RegisterInterceptor(stampingAs("inner"), httpsec.OrderBearerToken),
					httpsec.RegisterInterceptor(refusingAfterRoute, httpsec.OrderBearerToken+1),
				}
			},
			assert: func(t *testing.T, res response, got seenByHandler) {
				assert.Equal(t, http.StatusUnauthorized, res.status)
				require.True(t, got.called)
				assert.True(t, got.routeRan)
				assert.True(t, got.client)
				assert.Equal(t, "inner", got.stamp, "the inner run's value, not the outer run's")
				assert.Equal(t, "late", got.late, "the inner run's value set after the route ran")
				assert.Equal(t, "outside", got.trace)
				assert.NoError(t, got.ctxErr)
				assert.False(t, got.hasDeadline)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var got seenByHandler

			app := fiber.New(fiber.Config{ErrorHandler: func(fc fiber.Ctx, err error) error {
				ctx := fc.Context()
				got.called = true
				_, got.client = httpsec.ClientFromContext(ctx)
				got.stamp = ctx.Value(stampKey{})
				got.late = ctx.Value(lateKey{})
				got.trace = ctx.Value(traceKey{})
				got.ctxErr = ctx.Err()
				_, got.hasDeadline = ctx.Deadline()

				return fibersec.ErrorHandler(fc, err)
			}})
			app.Use(func(fc fiber.Ctx) error {
				fc.SetContext(context.WithValue(fc.Context(), traceKey{}, "outside"))

				return fc.Next()
			})
			app.Use(fibersec.Middleware(newChain(t, tc.interceptors()...)))

			if tc.inner != nil {
				app.Use(fibersec.Middleware(newChain(t, tc.inner()...)))
			}
			app.Get("/orders", func(fc fiber.Ctx) error {
				got.routeRan = true

				return fc.SendStatus(http.StatusNoContent)
			})

			res := serve(t, app,
				httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/orders", nil))

			tc.assert(t, res, got)
		})
	}
}
