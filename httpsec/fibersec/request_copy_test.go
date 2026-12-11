package fibersec_test

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
)

// keepAliveExchange writes each wire request in turn on ONE connection to addr,
// reading the whole response of one before sending the next, so fasthttp serves
// them from the same recycled request buffers.
func keepAliveExchange(t *testing.T, addr string, wires ...string) {
	t.Helper()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)

	t.Cleanup(func() { _ = conn.Close() })

	br := bufio.NewReader(conn)

	for _, wire := range wires {
		_, err := conn.Write([]byte(wire))
		require.NoError(t, err)

		res, err := http.ReadResponse(br, nil)
		require.NoError(t, err)
		require.NoError(t, res.Body.Close())
	}
}

// probeRequest is a wire request whose probe header lines and query are
// spelled by the caller.
func probeRequest(query string, headerLines ...string) string {
	var b strings.Builder

	b.WriteString("GET /?" + query + " HTTP/1.1\r\nHost: example.test\r\n")

	for _, line := range headerLines {
		b.WriteString(line + "\r\n")
	}

	b.WriteString("\r\n")

	return b.String()
}

// TestFiber_RequestStringsOutliveTheRequest pins that what Request.Header and
// Request.Query return is the chain's own copy: fiber's accessors are views
// into buffers fasthttp reuses for the next request on the connection, and a
// value the chain keeps (a session's user agent, a stored hint) must not change
// under it. The Immutable rows show fiber's own opt-in already holds, so the
// rows without it are what the adapter's copy is answerable for.
func TestFiber_RequestStringsOutliveTheRequest(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name      string
		immutable bool
		first     string
		second    string
		read      func(r httpsec.Request) string
		assert    func(t *testing.T, kept, snapshot string)
	}

	unchanged := func(want string) func(t *testing.T, kept, snapshot string) {
		return func(t *testing.T, kept, snapshot string) {
			t.Helper()
			assert.Equal(t, want, snapshot, "the value as the request held it")
			assert.Equal(t, snapshot, kept, "the kept string changed after the next request reused the buffer")
		}
	}

	header := func(r httpsec.Request) string { return r.Header("X-Probe") }
	query := func(r httpsec.Request) string { return r.Query("probe") }

	cases := []testCase{
		{
			name:   "header",
			first:  probeRequest("a=1", "X-Probe: first-value-1"),
			second: probeRequest("a=2", "X-Probe: other-value-2"),
			read:   header,
			assert: unchanged("first-value-1"),
		},
		{
			name:   "query",
			first:  probeRequest("probe=first-value-1"),
			second: probeRequest("probe=other-value-2"),
			read:   query,
			assert: unchanged("first-value-1"),
		},
		{
			name:   "header repeated: the first line is the one copied",
			first:  probeRequest("a=1", "X-Probe: first-value-1", "X-Probe: third-value-3"),
			second: probeRequest("a=2", "X-Probe: other-value-2", "X-Probe: fifth-value-5"),
			read:   header,
			assert: unchanged("first-value-1"),
		},
		{
			name:   "header absent stays empty",
			first:  probeRequest("a=1"),
			second: probeRequest("a=2", "X-Probe: other-value-2"),
			read:   header,
			assert: unchanged(""),
		},
		{
			name:   "query absent stays empty",
			first:  probeRequest("a=1"),
			second: probeRequest("probe=other-value-2"),
			read:   query,
			assert: unchanged(""),
		},
		{
			name:      "header under fiber's Immutable",
			immutable: true,
			first:     probeRequest("a=1", "X-Probe: first-value-1"),
			second:    probeRequest("a=2", "X-Probe: other-value-2"),
			read:      header,
			assert:    unchanged("first-value-1"),
		},
		{
			name:      "query under fiber's Immutable",
			immutable: true,
			first:     probeRequest("probe=first-value-1"),
			second:    probeRequest("probe=other-value-2"),
			read:      query,
			assert:    unchanged("first-value-1"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu        sync.Mutex
				kept      []string
				snapshots []string
			)

			app := fiber.New(fiber.Config{Immutable: tc.immutable})
			app.Get("/", func(c fiber.Ctx) error {
				got := tc.read(fibersec.NewRequest(c))

				mu.Lock()
				defer mu.Unlock()

				kept = append(kept, got)
				snapshots = append(snapshots, strings.Clone(got))

				return c.SendString("ok")
			})

			keepAliveExchange(t, serveFiber(t, app), tc.first, tc.second)

			mu.Lock()
			defer mu.Unlock()

			require.Len(t, kept, 2)
			tc.assert(t, kept[0], snapshots[0])
		})
	}
}

// TestFiber_SessionUserAgentSurvivesTheNextRequestOnTheConnection pins that the
// user agent a session records at sign-in is the chain's own copy: over fiber's
// real listener a second request on the same keep-alive connection reuses the
// buffers the first one was read from, and the recorded sign-in must not follow.
func TestFiber_SessionUserAgentSurvivesTheNextRequestOnTheConnection(t *testing.T) {
	t.Parallel()

	const (
		signedInAs = "Mozilla/5.0 (first-browser-1)"
		laterAgent = "Mozilla/5.0 (other-browser-2)"
	)

	store, err := session.NewMemoryStore()
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(store), session.WithSessionMetadata())
	require.NoError(t, err)

	authn := NewMockAuthenticator(gomock.NewController(t))
	authn.EXPECT().Authenticate(gomock.Any(), gomock.Any()).Return(
		&authenticate.Authentication{Principal: &identity.Principal{ID: "u-1", Username: "ada"}}, nil,
	).AnyTimes()

	chain, err := httpsec.New(
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authn,
			Sessions:      sessions,
			Attempts:      must.Must(lockout.New()).Attempts(),
		}),
		httpsec.EnableSessionBearer(httpsec.SessionBearerDeps{
			Sessions: sessions, Users: NewMockUserLoader(gomock.NewController(t)),
		}),
	)
	require.NoError(t, err)

	app := fiber.New()
	app.Use(fibersec.Middleware(chain))
	app.Get("/", func(c fiber.Ctx) error { return c.SendString("ok") })

	body := "username=ada&password=secret"
	login := func(agent string) string {
		return "POST " + httpsec.DefaultLoginPath + " HTTP/1.1\r\nHost: example.test\r\n" +
			"Content-Type: application/x-www-form-urlencoded\r\nUser-Agent: " + agent + "\r\n" +
			"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	}

	// Both requests are served over one connection; the second reuses the
	// buffers the first was read into.
	keepAliveExchange(t, serveFiber(t, app), login(signedInAs), login(laterAgent))

	signIns, err := sessions.ListSignIns(t.Context(), "u-1", nil)
	require.NoError(t, err)
	require.NotEmpty(t, signIns)

	agents := make([]string, 0, len(signIns))
	for _, si := range signIns {
		agents = append(agents, si.UserAgent)
	}

	assert.ElementsMatch(t, []string{signedInAs, laterAgent}, agents,
		"each sign-in keeps the user agent its own request sent")
}
