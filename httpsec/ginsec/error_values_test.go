package ginsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// resolvedKey is a value an interceptor resolves on the run's context before
// the chain refuses the request.
type resolvedKey struct{}

// TestGin_ErrorMiddlewareSeesTheRunValues pins that a consumer's gin error
// middleware, reading c.Request.Context() after the chain refused, reads what
// the chain's run resolved (the client a trusted proxy forwarded, the CSP
// nonce the response carries, a value an interceptor set), and reads it
// without the run's cancellation or deadline, as the net/http adapter hands
// its error handler.
func TestGin_ErrorMiddlewareSeesTheRunValues(t *testing.T) {
	t.Parallel()

	// seen is what the consumer's error middleware read off c.Request.
	type seen struct {
		ran        bool
		client     httpsec.Client
		clientOK   bool
		nonce      string
		nonceOK    bool
		csp        string
		resolved   any
		trace      any
		ctxErr     error
		deadlineOK bool
	}

	type testCase struct {
		name    string
		options []httpsec.Option
		// refuse is the interceptor that refuses the request, given the
		// request's cancel.
		refuse func(cancel context.CancelFunc) httpsec.Interceptor
		ctx    func(ctx context.Context) context.Context // nil means identity
		assert func(t *testing.T, s seen)
	}

	proxy := httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
	}

	// resolveThenRefuse sets resolvedKey, runs act, then refuses before the
	// route.
	resolveThenRefuse := func(act func()) httpsec.Interceptor {
		return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, _ httpsec.Next) error {
			ex.SetContext(context.WithValue(ex.Context(), resolvedKey{}, "resolved"))
			act()

			return httpsec.ErrAuthenticationRequired
		})
	}

	refuseBeforeRoute := func(context.CancelFunc) httpsec.Interceptor { return resolveThenRefuse(func() {}) }

	carriesClient := func(t *testing.T, s seen) {
		t.Helper()
		require.True(t, s.ran)
		require.True(t, s.clientOK, "the error middleware's request carries the resolved client")
		assert.Equal(t, "203.0.113.7", s.client.IP)
		assert.True(t, s.client.ViaProxy)
	}

	cases := []testCase{
		{
			name:    "the client a trusted proxy forwarded, refused before the route",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse:  refuseBeforeRoute,
			assert: func(t *testing.T, s seen) {
				carriesClient(t, s)
				assert.Equal(t, "resolved", s.resolved, "the value the run resolved")
				assert.Equal(t, "trace-1", s.trace, "a value gin middleware outside the chain set survives")
				assert.NoError(t, s.ctxErr)
			},
		},
		{
			name:    "the CSP nonce the response carries",
			options: []httpsec.Option{httpsec.EnableSecurityHeaders()},
			refuse:  refuseBeforeRoute,
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				require.True(t, s.nonceOK, "the error middleware's request carries the nonce")
				require.NotEmpty(t, s.nonce)
				assert.Contains(t, s.csp, "'nonce-"+s.nonce+"'", "a page it renders can use the header's nonce")
			},
		},
		{
			name:    "the request cancelled mid-run",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse: func(cancel context.CancelFunc) httpsec.Interceptor {
				return resolveThenRefuse(cancel)
			},
			assert: func(t *testing.T, s seen) {
				carriesClient(t, s)
				assert.NoError(t, s.ctxErr, "the error middleware's context is not done with the run's")
				assert.Equal(t, "resolved", s.resolved)
			},
		},
		{
			name:    "the request's deadline does not reach the error middleware",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse:  refuseBeforeRoute,
			ctx: func(ctx context.Context) context.Context {
				// Far enough ahead that the run itself never meets it.
				ctx, cancel := context.WithTimeout(ctx, time.Hour)
				t.Cleanup(cancel)

				return ctx
			},
			assert: func(t *testing.T, s seen) {
				carriesClient(t, s)
				assert.False(t, s.deadlineOK, "the error middleware's context carries no deadline of the run's")
			},
		},
		{
			name:    "refused after the route ran, the request cancelled",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse: func(cancel context.CancelFunc) httpsec.Interceptor {
				return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					ex.SetContext(context.WithValue(ex.Context(), resolvedKey{}, "resolved"))
					if err := next(ex); err != nil {
						return err
					}

					cancel()

					return httpsec.ErrAuthenticationRequired
				})
			},
			assert: func(t *testing.T, s seen) {
				carriesClient(t, s)
				assert.Equal(t, "resolved", s.resolved, "the chain's context the route ran on")
				assert.NoError(t, s.ctxErr, "the error middleware's context is not done with the run's")
			},
		},

		{
			name:    "refused after the route ran, a value set after next",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse: func(context.CancelFunc) httpsec.Interceptor {
				return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
					if err := next(ex); err != nil {
						return err
					}

					ex.SetContext(context.WithValue(ex.Context(), resolvedKey{}, "late"))

					return httpsec.ErrAuthenticationRequired
				})
			},
			assert: func(t *testing.T, s seen) {
				carriesClient(t, s)
				assert.Equal(t, "late", s.resolved, "the context the run ended with, as net/http's error handler gets")
				assert.NoError(t, s.ctxErr)
			},
		}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()

			chain := newChain(t, append([]httpsec.Option{
				httpsec.RegisterInterceptor(tc.refuse(cancel), httpsec.OrderBearerToken),
			}, tc.options...)...)

			var s seen

			eng := gin.New()
			eng.Use(func(gc *gin.Context) {
				gc.Next()

				if len(gc.Errors) == 0 {
					return
				}

				rctx := gc.Request.Context()
				s.ran = true
				s.client, s.clientOK = httpsec.ClientFromContext(rctx)
				s.nonce, s.nonceOK = httpsec.CSPNonce(rctx)
				s.csp = gc.Writer.Header().Get("Content-Security-Policy")
				s.resolved = rctx.Value(resolvedKey{})
				s.trace = rctx.Value(traceKey{})
				s.ctxErr = rctx.Err()
				_, s.deadlineOK = rctx.Deadline()
			})
			eng.Use(tracing("trace-1"))
			eng.Use(ginsec.Middleware(chain))
			eng.GET("/page", func(gc *gin.Context) { gc.Status(http.StatusOK) })

			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/page", nil)
			req.RemoteAddr = "10.20.0.2:41000"
			req.Header.Set("X-Forwarded-For", "203.0.113.7")

			rec := serve(eng, req)

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			tc.assert(t, s)
		})
	}
}
