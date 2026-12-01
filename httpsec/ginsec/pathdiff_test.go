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

// TestGin_NonCanonicalTargetsNeverReachTheHandler pins that no raw spelling of
// /admin/users reaches its handler under a rule set that permits /public and
// denies /admin, on gin and on net/http's ServeMux, each behind the chain.
// Every target is sent as written over a real connection, so no client cleans
// it first.
func TestGin_NonCanonicalTargetsNeverReachTheHandler(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		handler func(t *testing.T, chain *httpsec.Chain, reached *atomic.Bool) http.Handler
		target  string
		assert  func(t *testing.T, status int, body string, reached bool)
	}

	notReached := func(t *testing.T, status int, _ string, reached bool) {
		t.Helper()
		assert.False(t, reached, "the /admin/users handler ran (status %d)", status)
		assert.NotEqual(t, http.StatusOK, status)
	}
	badRequest := func(t *testing.T, status int, body string, reached bool) {
		t.Helper()
		notReached(t, status, body, reached)
		assert.Equal(t, http.StatusBadRequest, status)
		assert.Empty(t, body, "a refusal carries no error text")
	}

	ginEngine := func(_ *testing.T, chain *httpsec.Chain, reached *atomic.Bool) http.Handler {
		e := gin.New()
		e.Use(ginsec.Middleware(chain))
		e.GET("/admin/users", func(c *gin.Context) { reached.Store(true); c.String(http.StatusOK, "admin") })

		return e
	}
	serveMux := func(_ *testing.T, chain *httpsec.Chain, reached *atomic.Bool) http.Handler {
		m := http.NewServeMux()
		m.HandleFunc("GET /admin/users", func(w http.ResponseWriter, _ *http.Request) {
			reached.Store(true)
			w.WriteHeader(http.StatusOK)
		})

		return chain.Middleware()(m)
	}

	frameworks := []struct {
		name    string
		handler func(t *testing.T, chain *httpsec.Chain, reached *atomic.Bool) http.Handler
	}{
		{"gin default", ginEngine},
		{"net/http ServeMux", serveMux},
	}

	targets := []struct {
		target string
		assert func(t *testing.T, status int, body string, reached bool)
	}{
		{"/public/../admin/users", badRequest},
		{"/public/%2e%2e/admin/users", badRequest},
		{"/admin/./users", badRequest},
		{"/public%2F..%2Fadmin/users", badRequest},
		{"/ADMIN/users", notReached},
		{"/admin/users/", notReached},
		{"/admin//users", notReached},
	}

	var cases []testCase
	for _, f := range frameworks {
		for _, tg := range targets {
			cases = append(cases, testCase{
				name: f.name + " " + tg.target, handler: f.handler, target: tg.target, assert: tg.assert,
			})
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)),
				authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithPathPrefix("/public"), Require: authorize.PermitAll()},
				authorize.Rule[httpsec.Request]{Match: httpsec.RequestWithPathPrefix("/admin"), Require: authorize.DenyAll()},
			))

			var reached atomic.Bool

			srv := httptest.NewServer(tc.handler(t, chain, &reached))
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

			t.Logf("%-32s -> %d", tc.target, res.StatusCode)
			tc.assert(t, res.StatusCode, string(body), reached.Load())
		})
	}
}

// TestPathDiff_RequestMatchers pins the path divergences the request matchers
// document, on gin and on net/http's ServeMux behind the chain: an encoded
// slash decodes to a separator for the matchers, and a rule written for GET
// also covers HEAD. Targets are sent as written over a real connection.
func TestPathDiff_RequestMatchers(t *testing.T) {
	t.Parallel()

	type rule = authorize.Rule[httpsec.Request]

	type testCase struct {
		name    string
		handler func(chain *httpsec.Chain) http.Handler
		rules   []rule
		method  string
		target  string
		assert  func(t *testing.T, status int)
	}

	ginEngine := func(chain *httpsec.Chain) http.Handler {
		e := gin.New()
		e.Use(ginsec.Middleware(chain))
		e.GET("/files/:name", func(c *gin.Context) { c.String(http.StatusOK, "file") })
		e.GET("/admin/users", func(c *gin.Context) { c.String(http.StatusOK, "admin") })

		return e
	}
	serveMux := func(chain *httpsec.Chain) http.Handler {
		m := http.NewServeMux()
		m.HandleFunc("GET /files/{name}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		m.HandleFunc("GET /admin/users", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

		return chain.Middleware()(m)
	}

	refused := func(t *testing.T, status int) {
		t.Helper()
		assert.Equal(t, http.StatusForbidden, status)
	}
	notRefused := func(t *testing.T, status int) {
		t.Helper()
		assert.NotEqual(t, http.StatusForbidden, status, "the deny rule matched")
	}

	filesStar := []rule{
		{Match: httpsec.RequestWithPathPattern("/files/*"), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}
	filesStarStar := []rule{
		{Match: httpsec.RequestWithPathPattern("/files/**"), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}
	adminGET := []rule{
		{Match: httpsec.RequestWithMethod("GET").And(httpsec.RequestWithPathPrefix("/admin")), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	frameworks := []struct {
		name    string
		handler func(chain *httpsec.Chain) http.Handler
	}{
		{"gin default", ginEngine},
		{"net/http ServeMux", serveMux},
	}

	var cases []testCase
	for _, f := range frameworks {
		cases = append(cases,
			testCase{f.name + " encoded slash is two segments to a single star", f.handler, filesStar, http.MethodGet, "/files/a%2Fb", notRefused},
			testCase{f.name + " encoded slash is covered by a double star", f.handler, filesStarStar, http.MethodGet, "/files/a%2Fb", refused},
			testCase{f.name + " HEAD is covered by a GET rule", f.handler, adminGET, http.MethodHead, "/admin/users", refused},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), tc.rules...))

			srv := httptest.NewServer(tc.handler(chain))
			t.Cleanup(srv.Close)

			conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(t.Context(), "tcp", srv.Listener.Addr().String())
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

			_, err = fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", tc.method, tc.target)
			require.NoError(t, err)

			res, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: tc.method})
			require.NoError(t, err)
			defer func() { _ = res.Body.Close() }()

			t.Logf("%-8s %-16s -> %d", tc.method, tc.target, res.StatusCode)
			tc.assert(t, res.StatusCode)
		})
	}
}
