package httpsec_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/httpsec"
)

// innerMark is a context key only an inner chain's run sets.
type innerMark struct{}

// TestWithErrorHandler_SeesTheResolvedClient pins that the consumer's error
// handler reads, on the request it is handed, what the chain's run resolved:
// the client behind a trusted proxy, the CSP nonce the response carries. It
// reads them without the run's cancellation, so a client that went away
// before the handler wrote does not cut the handler's own work short, and it
// reads the outermost run's values, not what a chain nested inside it set.
func TestWithErrorHandler_SeesTheResolvedClient(t *testing.T) {
	t.Parallel()

	// seen is what the consumer's handler read off the request it was given.
	type seen struct {
		ran       bool
		client    httpsec.Client
		clientOK  bool
		nonce     string
		nonceOK   bool
		csp       string
		ctxErr    error
		innerMark any

		// deadlineOK is what the handler's r.Context().Deadline() reported.
		deadlineOK bool
	}

	type testCase struct {
		name string

		// options are the chain's, beside the error handler; refuse is the
		// interceptor that refuses the request, given the request's cancel.
		options []httpsec.Option
		refuse  func(cancel context.CancelFunc) httpsec.Interceptor
		remote  string
		header  http.Header
		ctx     func(ctx context.Context) context.Context // nil means identity
		assert  func(t *testing.T, s seen)
	}

	proxy := httpsec.TrustedProxies{
		Prefixes: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")},
		Headers:  httpsec.XForwarded(httpsec.ForwardedFor),
	}

	refuseOnly := func(context.CancelFunc) httpsec.Interceptor {
		return httpsec.InterceptorFunc(func(*httpsec.Exchange, httpsec.Next) error {
			return httpsec.ErrAuthenticationRequired
		})
	}

	cases := []testCase{
		{
			name:    "the client a trusted proxy forwarded",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse:  refuseOnly,
			remote:  "10.20.0.2:41000",
			header:  http.Header{"X-Forwarded-For": {"203.0.113.7"}},
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				require.True(t, s.clientOK, "the handler's request carries the resolved client")
				assert.Equal(t, "203.0.113.7", s.client.IP)
				assert.True(t, s.client.ViaProxy)
			},
		},
		{
			name:    "the CSP nonce the response carries",
			options: []httpsec.Option{httpsec.EnableSecurityHeaders()},
			refuse:  refuseOnly,
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				require.True(t, s.nonceOK, "the handler's request carries the nonce")
				assert.Equal(t, nonceOf(t, s.csp), s.nonce, "a page the handler renders can use the header's nonce")
			},
		},
		{
			name:    "the run's context cancelled before the handler writes",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse: func(cancel context.CancelFunc) httpsec.Interceptor {
				return httpsec.InterceptorFunc(func(*httpsec.Exchange, httpsec.Next) error {
					cancel()

					return httpsec.ErrAuthenticationRequired
				})
			},
			remote: "10.20.0.2:41000",
			header: http.Header{"X-Forwarded-For": {"203.0.113.7"}},
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				assert.NoError(t, s.ctxErr, "the handler's context is not done with the run's")
				assert.True(t, s.clientOK, "and still carries the run's values")
				assert.Equal(t, "203.0.113.7", s.client.IP)
			},
		},
		{
			name:    "the request's deadline does not reach the handler",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse:  refuseOnly,
			remote:  "10.20.0.2:41000",
			header:  http.Header{"X-Forwarded-For": {"203.0.113.7"}},
			ctx: func(ctx context.Context) context.Context {
				// Far enough ahead that the run itself never meets it.
				ctx, cancel := context.WithTimeout(ctx, time.Hour)
				t.Cleanup(cancel)

				return ctx
			},
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				assert.False(t, s.deadlineOK, "the handler's context carries no deadline of the run's")
				assert.True(t, s.clientOK, "and still carries the run's values")
			},
		},
		{
			name:    "a chain run nested on the exchange leaves the outermost run's values",
			options: []httpsec.Option{httpsec.EnableTrustedProxies(proxy)},
			refuse: func(context.CancelFunc) httpsec.Interceptor {
				inner, err := httpsec.New()
				if err != nil {
					panic(err)
				}

				return httpsec.InterceptorFunc(func(ex *httpsec.Exchange, _ httpsec.Next) error {
					if err := inner.Assemble(func(ex *httpsec.Exchange) error {
						ex.SetContext(context.WithValue(ex.Context(), innerMark{}, "inner"))

						return nil
					})(ex); err != nil {
						return err
					}

					return httpsec.ErrAuthenticationRequired
				})
			},
			remote: "10.20.0.2:41000",
			header: http.Header{"X-Forwarded-For": {"203.0.113.7"}},
			assert: func(t *testing.T, s seen) {
				require.True(t, s.ran)
				assert.Nil(t, s.innerMark, "the nested run's scope was put back before the refusal")
				assert.True(t, s.clientOK)
				assert.Equal(t, "203.0.113.7", s.client.IP)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			ctx, cancel := context.WithCancel(ctx)
			defer cancel()

			var s seen

			chain, err := httpsec.New(append([]httpsec.Option{
				httpsec.RegisterInterceptor(tc.refuse(cancel), httpsec.OrderBearerToken),
				httpsec.WithErrorHandler(func(w http.ResponseWriter, r *http.Request, _ error) {
					s.ran = true
					s.client, s.clientOK = httpsec.ClientFromContext(r.Context())
					s.nonce, s.nonceOK = httpsec.CSPNonce(r.Context())
					s.csp = w.Header().Get("Content-Security-Policy")
					s.ctxErr = r.Context().Err()
					s.innerMark = r.Context().Value(innerMark{})
					_, s.deadlineOK = r.Context().Deadline()
					w.WriteHeader(http.StatusUnauthorized)
				}),
			}, tc.options...)...)
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/page", nil)
			if tc.remote != "" {
				req.RemoteAddr = tc.remote
			}

			for name, values := range tc.header {
				req.Header[name] = values
			}

			rec := httptest.NewRecorder()
			chain.Middleware()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Error("the handler must not run on a refused request")
			})).ServeHTTP(rec, req)

			assert.Equal(t, http.StatusUnauthorized, rec.Code)
			tc.assert(t, s)
		})
	}
}
