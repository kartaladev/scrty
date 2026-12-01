package ginsec_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/ginsec"
)

// TestGin_RemoveExtraSlashNeverReachesADeniedHandler pins that a path holding
// an empty segment, as sent or decoded once, never reaches a handler a rule
// denies on a gin engine that collapses repeated slashes before routing. gin
// with RemoveExtraSlash serves "//admin/users" as "/admin/users", while a rule
// denying the prefix "/admin" judges the path as sent, so the chain refuses
// the path before any rule runs. Every target is sent as written over a real
// connection, so no client cleans it first.
func TestGin_RemoveExtraSlashNeverReachesADeniedHandler(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, status int, body string, reached bool)
	}

	badRequest := func(t *testing.T, status int, body string, reached bool) {
		t.Helper()
		assert.False(t, reached, "the /admin/users handler ran (status %d)", status)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Empty(t, body, "a refusal carries no error text")
	}

	cases := []testCase{
		{name: "leading double slash", target: "//admin/users", assert: badRequest},
		{name: "encoded leading slash", target: "/%2Fadmin/users", assert: badRequest},
		{name: "interior double slash", target: "/admin//users", assert: badRequest},
		{name: "encoded interior double slash", target: "/admin%2F%2Fusers", assert: badRequest},
		{
			name: "control: the denied spelling is refused by the rule", target: "/admin/users",
			assert: func(t *testing.T, status int, _ string, reached bool) {
				t.Helper()
				assert.False(t, reached, "the /admin/users handler ran")
				assert.Equal(t, http.StatusForbidden, status)
			},
		},
		{
			name: "control: a permitted path is served", target: "/public/page",
			assert: func(t *testing.T, status int, _ string, _ bool) {
				t.Helper()
				assert.Equal(t, http.StatusOK, status)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)),
				authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithPathPrefix("/admin"), Require: authorize.DenyAll()},
				authorize.Rule[httpsec.Request]{Match: func(httpsec.Request) bool { return true }, Require: authorize.PermitAll()},
			))

			var reached atomic.Bool

			e := gin.New()
			e.RemoveExtraSlash = true
			e.Use(ginsec.Middleware(chain))
			e.GET("/admin/users", func(c *gin.Context) { reached.Store(true); c.String(http.StatusOK, "admin") })
			e.GET("/public/page", func(c *gin.Context) { c.String(http.StatusOK, "public") })

			srv := httptest.NewServer(e)
			t.Cleanup(srv.Close)

			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

			_, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", tc.target)
			require.NoError(t, err)

			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()
			body, err := io.ReadAll(res.Body)
			require.NoError(t, err)

			t.Logf("%-24s -> %d", tc.target, res.StatusCode)
			tc.assert(t, res.StatusCode, string(body), reached.Load())
		})
	}
}
