package httpsec_test

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/session"
)

// TestAdminErrorHandler pins that the consumer's error handler still decides
// how an administration refusal is rendered on a net/http chain: it receives
// the error with its cause intact, and its status replaces the library's own.
// Without a handler the library's default answers.
func TestAdminErrorHandler(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// handler is the consumer's error handler; nil leaves the default.
		handler func(seen *[]error) func(w http.ResponseWriter, r *http.Request, err error)
		assert  func(t *testing.T, rec *httptest.ResponseRecorder, seen []error)
	}

	cases := []testCase{
		{
			name: "a handler that answers 418 decides the status of a stale update",
			handler: func(seen *[]error) func(http.ResponseWriter, *http.Request, error) {
				return func(w http.ResponseWriter, _ *http.Request, err error) {
					*seen = append(*seen, err)

					w.WriteHeader(http.StatusTeapot)
				}
			},
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, seen []error) {
				t.Helper()

				assert.Equal(t, http.StatusTeapot, rec.Code, "the consumer's status, not the default 412")
				require.Len(t, seen, 1, "the handler is called once")
				assert.ErrorIs(t, seen[0], admin.ErrStaleUpdate, "the handler receives the cause")
			},
		},
		{
			name: "without a handler the default answers 412",
			assert: func(t *testing.T, rec *httptest.ResponseRecorder, _ []error) {
				t.Helper()

				assert.Equal(t, http.StatusPreconditionFailed, rec.Code)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var seen []error

			ctrl := gomock.NewController(t)
			store := NewMockAdminUserStore(ctrl)
			store.EXPECT().UpdateUser(gomock.Any(), adminAda, int64(3), gomock.Any(), gomock.Any()).
				Return(admin.User{}, false, admin.ErrStaleUpdate)

			deps := adminDepsFor(t, adminSetup{})

			revoker, err := session.New()
			require.NoError(t, err)

			deps.Users, err = admin.NewUsers(adminUserStore{
				UserStore:     store,
				GuardReporter: adminReporter(t, true),
				TargetChecker: NewMockAdminTargetChecker(ctrl),
				AuditInTx:     NewMockAdminAuditInTx(ctrl),
			}, admin.WithSessionRevocation(revoker))
			require.NoError(t, err)

			principal := adminSuperPrincipal()
			clk := clockwork.NewFakeClockAt(adminSignedIn)

			opts := []httpsec.Option{
				httpsec.WithClock(clk),
				httpsec.WithLogger(slog.New(&capturingHandler{})),
				httpsec.RegisterInterceptor(adminSessionCarrier{s: adminSessionOf(principal, clk.Now()), principal: principal}, httpsec.OrderBearerToken),
			}
			opts = append(opts, adminCookieChain()...)

			if tc.handler != nil {
				opts = append(opts, httpsec.WithErrorHandler(tc.handler(&seen)))
			}

			opts = append(opts, httpsec.EnableAdminEndpoints(deps))

			chain, err := httpsec.New(opts...)
			require.NoError(t, err)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, adminAdaPath, strings.NewReader(`{"name":"Ada"}`))
			req.RemoteAddr = "203.0.113.7:51000"
			req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("If-Match", `"3"`)

			out := mount(t, chain, req)

			assert.False(t, out.handlerRan, "a refused request never reaches the application's handler")
			tc.assert(t, out.rec, seen)
		})
	}
}
