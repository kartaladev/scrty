package fibersec_test

import (
	"bufio"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/encryptcookie"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// TestCookieRead_LeavesCookieHeaderAsSent pins that a chain stage reading a
// cookie through the framework-neutral request leaves the Cookie lines the
// route sees exactly as the client sent them. Reading a cookie must not make
// fasthttp parse and rebuild the header in place.
func TestCookieRead_LeavesCookieHeaderAsSent(t *testing.T) {
	t.Parallel()

	// observe reports the Cookie header the route reads, as fiber's Get and as
	// the raw lines, joined with a separator the lines cannot hold.
	observe := func(c fiber.Ctx) error {
		raw := c.Request().Header.PeekAll(fiber.HeaderCookie)
		lines := make([]string, len(raw))
		for i, l := range raw {
			lines[i] = string(l)
		}

		return c.SendString("get=" + c.Get(fiber.HeaderCookie) + "\nraw=" + strings.Join(lines, "\x00"))
	}

	read := func(t *testing.T, app *fiber.App, lines []string) string {
		t.Helper()

		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header["Cookie"] = lines

		resp, err := app.Test(req)
		require.NoError(t, err)

		defer func() { require.NoError(t, resp.Body.Close()) }()

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, string(body))

		return string(body)
	}

	var gotValue string

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		gotValue, _ = ex.Request.Cookie("b")

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	newApp := func(mw ...fiber.Handler) *fiber.App {
		app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
		for _, m := range mw {
			app.Use(m)
		}

		app.Get("/", observe)

		return app
	}

	// plainApp has no chain and so reads no cookie: it is the baseline.
	plainApp := newApp()
	readingApp := newApp(fibersec.Middleware(chain))

	type testCase struct {
		name   string
		lines  []string
		assert func(t *testing.T, sent []string, baseline, got string)
	}

	sentExactly := func(t *testing.T, sent []string, baseline, got string) {
		t.Helper()

		// With no cookie read, fiber's Get returns the first Cookie line and the
		// raw lines are exactly those sent.
		assert.Equal(t, "get="+sent[0]+"\nraw="+strings.Join(sent, "\x00"), baseline,
			"the no-read baseline must be the lines as sent")
		assert.Equal(t, baseline, got, "reading cookie b changed what the route sees")
	}

	cases := []testCase{
		{
			name:   "two lines, quoted value with a space",
			lines:  []string{`a="x y"`, `b=2`},
			assert: sentExactly,
		},
		{
			name:   "quoted value and a second pair on one line",
			lines:  []string{`a="x"; b=2`},
			assert: sentExactly,
		},
		{
			name:   "backslash value fasthttp drops",
			lines:  []string{`a=x\y; b=2`},
			assert: sentExactly,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotValue = ""

			baseline := read(t, plainApp, tc.lines)
			got := read(t, readingApp, tc.lines)

			assert.Equal(t, "2", gotValue, "the chain stage must still find cookie b")
			tc.assert(t, tc.lines, baseline, got)
		})
	}
}

// cookieRead is one answer to Request.Cookie.
type cookieRead struct {
	value string
	ok    bool
}

// observeCookieHeader is a route that reports the Cookie header it reads, as
// fiber's Get and as the raw lines, joined with a separator the lines cannot
// hold.
func observeCookieHeader(c fiber.Ctx) error {
	raw := c.Request().Header.PeekAll(fiber.HeaderCookie)
	lines := make([]string, len(raw))
	for i, l := range raw {
		lines[i] = string(l)
	}

	return c.SendString("get=" + c.Get(fiber.HeaderCookie) + "\nraw=" + strings.Join(lines, "\x00"))
}

// cookieReadBufferSize lets a 4 KiB cookie, and more cookies than the standard
// reader's per-request cap, through fiber's in-memory server, whose default
// read buffer caps the whole header block at 4 KiB.
const cookieReadBufferSize = 64 << 10

// cookieReadingChain builds a chain whose consumer interceptor reads cookie
// name, and returns it with the answer of the last read it ran.
func cookieReadingChain(t *testing.T, name string) (*httpsec.Chain, func() cookieRead) {
	t.Helper()

	chain, got := cookiesReadingChain(t, []string{name})

	return chain, func() cookieRead { return got()[0] }
}

// cookiesReadingChain builds a chain whose consumer interceptor reads each of
// names in turn, in one stage, and returns it with the answers of the last run.
func cookiesReadingChain(t *testing.T, names []string) (*httpsec.Chain, func() []cookieRead) {
	t.Helper()

	var (
		mu  sync.Mutex
		got = make([]cookieRead, len(names))
	)

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		reads := make([]cookieRead, len(names))
		for i, name := range names {
			v, ok := ex.Request.Cookie(name)
			reads[i] = cookieRead{value: v, ok: ok}
		}

		mu.Lock()
		got = reads
		mu.Unlock()

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	return chain, func() []cookieRead {
		mu.Lock()
		defer mu.Unlock()

		return got
	}
}

// readCookiesOnFiber sends a request, by send, through a fiber app whose chain
// reads each of names in turn, and through the same app without the chain. The
// apps keep header names as sent when keepCase is set, as fiber's
// DisableHeaderNormalizing does. It returns what the chain read, the Cookie
// header the route saw after the reads, and the one it saw with no read at all.
func readCookiesOnFiber(t *testing.T, keepCase bool, send func(t *testing.T, app *fiber.App) response, names []string) ([]cookieRead, string, string) {
	t.Helper()

	chain, got := cookiesReadingChain(t, names)

	newApp := func(mw ...fiber.Handler) *fiber.App {
		app := fiber.New(fiber.Config{
			ErrorHandler: fibersec.ErrorHandler, ReadBufferSize: cookieReadBufferSize, DisableHeaderNormalizing: keepCase,
		})
		for _, m := range mw {
			app.Use(m)
		}

		app.Get("/", observeCookieHeader)

		return app
	}

	baseline := send(t, newApp())
	require.Equal(t, http.StatusOK, baseline.status, baseline.body)

	after := send(t, newApp(fibersec.Middleware(chain)))
	require.Equal(t, http.StatusOK, after.status, after.body)

	return got(), after.body, baseline.body
}

// readCookiesFromWireOnNetHTTP parses the request wire with net/http's own
// request parser and reads each of names in turn through the net/http adapter.
// It returns what the adapter read, and the request's headers before and after
// the reads.
func readCookiesFromWireOnNetHTTP(t *testing.T, wire []byte, names []string) ([]cookieRead, http.Header, http.Header) {
	t.Helper()

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(wire)))
	require.NoError(t, err)

	before := req.Header.Clone()
	r := httpsec.NewHTTPRequest(req)

	reads := make([]cookieRead, len(names))
	for i, name := range names {
		v, ok := r.Cookie(name)
		reads[i] = cookieRead{value: v, ok: ok}
	}

	return reads, before, req.Header
}

// TestCookieRead_MatchesNetHTTP pins that the fiber adapter reads a cookie as
// the net/http adapter does, for the same Cookie lines on the wire, and that
// neither read changes the request. The net/http adapter, which runs the
// standard library's reader, is the oracle: every row asserts fiber's answer
// equals it, and the rows the spec names also assert the answer itself.
func TestCookieRead_MatchesNetHTTP(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// header is the header name the lines are sent under, "Cookie" when empty.
		header string
		// lines are the header lines as sent; nil sends no Cookie header.
		lines []string
		// rawLine, when set, replaces header and lines: one header line sent as
		// these exact bytes, edge whitespace included, which a request sent
		// through httputil.DumpRequest cannot carry.
		rawLine string
		// keepCase builds the fiber apps with DisableHeaderNormalizing, so header
		// names are kept as sent and the chain's own header reads take fiber's
		// walking lookup.
		keepCase bool
		cookie   string
		// then is a second cookie the same stage reads after cookie, when set.
		then   string
		assert func(t *testing.T, fiberRead, netRead []cookieRead)
	}

	// reads asserts the answers both adapters give, one per cookie the row reads.
	// Every row names its answer, the standard reader's, so a row cannot pass
	// with both adapters agreeing on something else.
	reads := func(want ...cookieRead) func(t *testing.T, fiberRead, netRead []cookieRead) {
		return func(t *testing.T, fiberRead, netRead []cookieRead) {
			t.Helper()

			assert.Equal(t, want, netRead, "net/http")
			assert.Equal(t, want, fiberRead, "fiber")
		}
	}

	absent := reads(cookieRead{})
	one := reads(cookieRead{value: "1", ok: true})
	two := reads(cookieRead{value: "2", ok: true})
	long := strings.Repeat("v", 4<<10)

	// overCap is one line with one cookie more than the standard reader reads
	// from a request: it answers no cookie at all past its cap of 3,000.
	overCap := make([]string, 3001)
	for i := range overCap {
		overCap[i] = "c" + strconv.Itoa(i) + "=" + strconv.Itoa(i)
	}

	cases := []testCase{
		{name: "plain value", lines: []string{"a=1"}, cookie: "a", assert: one},
		{name: "quoted value with a space is unquoted", lines: []string{`a="x y"`}, cookie: "a", assert: reads(cookieRead{value: "x y", ok: true})},
		{name: "non-ASCII value is absent", lines: []string{"a=\u00e9"}, cookie: "a", assert: absent},
		{name: "empty value is present", lines: []string{"a="}, cookie: "a", assert: reads(cookieRead{value: "", ok: true})},
		{name: "same name twice on one line reads the first", lines: []string{"a=1; a=2"}, cookie: "a", assert: one},
		{name: "same name on two lines reads the first", lines: []string{"a=1", "a=2"}, cookie: "a", assert: one},
		{name: "no Cookie header is absent", cookie: "a", assert: absent},
		{name: "pair with no name before the one read", lines: []string{"a=1; =novalue; b=2"}, cookie: "b", assert: two},
		{name: "extra space before a later name", lines: []string{"b=2;  a=1"}, cookie: "a", assert: one},
		{name: "no space after the separator", lines: []string{"a=1;b=2"}, cookie: "b", assert: two},
		{name: "4 KiB value", lines: []string{"a=" + long}, cookie: "a", assert: reads(cookieRead{value: long, ok: true})},
		{name: "refused value before a valid one of the same name", lines: []string{"a=\u00e9; a=2"}, cookie: "a", assert: two},
		{name: "backslash value is absent", lines: []string{`a=x\y; b=2`}, cookie: "a", assert: absent},
		{name: "name is case-sensitive", lines: []string{"a=1"}, cookie: "A", assert: absent},
		{name: "empty name is absent", lines: []string{"a=1"}, cookie: "", assert: absent},
		{name: "lower-case header name", header: "cookie", lines: []string{"a=1"}, cookie: "a", assert: one},
		{name: "empty Cookie line is absent", lines: []string{""}, cookie: "a", assert: absent},
		{name: "pair with no '=' is present and empty", lines: []string{"a"}, cookie: "a", assert: reads(cookieRead{value: "", ok: true})},
		{name: "pair with no '=' before another pair", lines: []string{"a; b=2"}, cookie: "a", assert: reads(cookieRead{value: "", ok: true})},
		{name: "space after '=' is kept in the value", lines: []string{"a= 1"}, cookie: "a", assert: reads(cookieRead{value: " 1", ok: true})},
		{name: "quoted value after a space is absent", lines: []string{`a= "x"`}, cookie: "a", assert: absent},
		{name: "tab after '=' is absent", lines: []string{"a=\t1"}, cookie: "a", assert: absent},
		{name: "more cookies than the standard reader's cap", lines: []string{strings.Join(overCap, "; ")}, cookie: "c0", assert: absent},
		{
			name: "two reads in one stage each read their own cookie", lines: []string{"a=1; b=2"}, cookie: "a", then: "b",
			assert: reads(cookieRead{value: "1", ok: true}, cookieRead{value: "2", ok: true}),
		},
		{name: "wire: extra space before the name", rawLine: "Cookie:  a=1", cookie: "a", assert: one},
		{name: "wire: tab before the name", rawLine: "Cookie: \ta=1", cookie: "a", assert: one},
		{name: "wire: trailing whitespace after the value", rawLine: "Cookie: a=1 \t", cookie: "a", assert: one},
		{name: "names kept as sent, line sent as cookie", keepCase: true, header: "cookie", lines: []string{"a=1"}, cookie: "a", assert: one},
		{name: "names kept as sent, line sent as COOKIE", keepCase: true, header: "COOKIE", lines: []string{"a=1"}, cookie: "a", assert: one},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			names := []string{tc.cookie}
			if tc.then != "" {
				names = append(names, tc.then)
			}

			// Both adapters receive the same bytes, wire. A rawLine row writes
			// them by hand and serves them to fiber as written. Every other row
			// sends a request through fiber's app.Test, which writes it with
			// DumpRequest, so wire is DumpRequest's output too.
			var (
				wire []byte
				send func(t *testing.T, app *fiber.App) response
			)

			if tc.rawLine != "" {
				wire = []byte("GET / HTTP/1.1\r\nHost: example.com\r\n" + tc.rawLine + "\r\n\r\n")
				send = func(t *testing.T, app *fiber.App) response { return serveWire(t, app, wire) }
			} else {
				header := tc.header
				if header == "" {
					header = fiber.HeaderCookie
				}

				// The header map is written directly so the lines go out exactly
				// as listed, the header name's case included: DumpRequest writes
				// each key as stored.
				newReq := func() *http.Request {
					req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
					if tc.lines != nil {
						req.Header[header] = tc.lines
					}

					return req
				}

				var err error

				wire, err = httputil.DumpRequest(newReq(), true)
				require.NoError(t, err)

				// DumpRequest trims a value's edge whitespace, so no row here
				// carries any: those are the rawLine rows.
				for _, line := range tc.lines {
					require.Contains(t, string(wire), "\r\n"+header+": "+line+"\r\n",
						"the wire form must carry the line as listed")
				}

				send = func(t *testing.T, app *fiber.App) response { return serve(t, app, newReq()) }
			}

			fiberRead, fiberAfter, fiberBaseline := readCookiesOnFiber(t, tc.keepCase, send, names)
			netRead, netBefore, netAfter := readCookiesFromWireOnNetHTTP(t, wire, names)

			// Every row: fiber answers as net/http does, and neither read changes
			// the Cookie header the handler then reads, raw lines included.
			assert.Equal(t, netRead, fiberRead, "fiber must read the cookie as net/http does")
			assert.Equal(t, fiberBaseline, fiberAfter, "the read changed the Cookie header the fiber route sees")
			assert.Equal(t, netBefore, netAfter, "the read changed the net/http request's headers")

			tc.assert(t, fiberRead, netRead)
		})
	}
}

// readCookieFromWire parses the request wire into a fiber context of an app
// built with DisableHeaderNormalizing, so fasthttp stores every header name as
// sent, and reads cookie name through the adapter with no chain ahead of it. It
// returns the answer and the header fasthttp holds, serialised without parsing
// a cookie, before and after the read.
//
// No chain runs, so the read is measured alone: the header before and after
// it, with no other stage's read in between. Through the chain the fallback is
// reached the same way, since the chain's own header reads leave the request's
// cookies uncollected on such an app (TestCookieRead_FallbackThroughChain).
func readCookieFromWire(t *testing.T, wire []byte, name string) (cookieRead, string, string) {
	t.Helper()

	app := fiber.New(fiber.Config{DisableHeaderNormalizing: true})

	rctx := new(fasthttp.RequestCtx)
	rctx.Request.Header.DisableNormalizing()
	require.NoError(t, rctx.Request.Header.Read(bufio.NewReader(bytes.NewReader(wire))))

	c := app.AcquireCtx(rctx)
	defer app.ReleaseCtx(c)

	before := rctx.Request.Header.String()
	v, ok := fibersec.NewRequest(c).Cookie(name)

	return cookieRead{value: v, ok: ok}, before, rctx.Request.Header.String()
}

// readCookieFromWireOnNetHTTP is readCookiesFromWireOnNetHTTP for one cookie.
func readCookieFromWireOnNetHTTP(t *testing.T, wire []byte, name string) (cookieRead, http.Header, http.Header) {
	t.Helper()

	reads, before, after := readCookiesFromWireOnNetHTTP(t, wire, []string{name})

	return reads[0], before, after
}

// TestCookieRead_NonCanonicalHeaderName pins that, on an app built with fiber's
// DisableHeaderNormalizing, a Cookie line received under another spelling of
// the name is still read, as net/http reads it, and that the read leaves the
// header as fasthttp stored it. fasthttp's PeekAll matches the name exactly, so
// these lines reach the read only through its fallback. Both adapters parse the
// same request bytes.
func TestCookieRead_NonCanonicalHeaderName(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// header is the spelling the line is sent under.
		header string
		line   string
		cookie string
		assert func(t *testing.T, fiberRead, netRead cookieRead)
	}

	reads := func(want cookieRead) func(t *testing.T, fiberRead, netRead cookieRead) {
		return func(t *testing.T, fiberRead, netRead cookieRead) {
			t.Helper()

			assert.Equal(t, want, netRead, "net/http")
			assert.Equal(t, want, fiberRead, "fiber")
		}
	}

	cases := []testCase{
		{name: "lower-case header name", header: "cookie", line: "a=1", cookie: "a", assert: reads(cookieRead{value: "1", ok: true})},
		{name: "upper-case header name", header: "COOKIE", line: "a=1", cookie: "a", assert: reads(cookieRead{value: "1", ok: true})},
		{name: "lower-case header name, second pair", header: "cookie", line: "a=1; b=2", cookie: "b", assert: reads(cookieRead{value: "2", ok: true})},
		{name: "lower-case header name, cookie not sent", header: "cookie", line: "a=1", cookie: "b", assert: reads(cookieRead{})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sent := tc.header + ": " + tc.line
			wire := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n" + sent + "\r\n\r\n")

			fiberRead, fiberBefore, fiberAfter := readCookieFromWire(t, wire, tc.cookie)
			netRead, netBefore, netAfter := readCookieFromWireOnNetHTTP(t, wire, tc.cookie)

			// Every row: fasthttp stored the line under the spelling sent, fiber
			// answers as net/http does, and neither read changes the request.
			require.Contains(t, fiberBefore, "\r\n"+sent+"\r\n", "fasthttp must store the line under the spelling sent")
			assert.Equal(t, netRead, fiberRead, "fiber must read the cookie as net/http does")
			assert.Equal(t, fiberBefore, fiberAfter, "the read changed the header fasthttp holds")
			assert.Equal(t, netBefore, netAfter, "the read changed the net/http request's headers")

			tc.assert(t, fiberRead, netRead)
		})
	}
}

// TestCookieRead_ConcurrentReads pins that concurrent requests each read their
// own cookie, on both paths of the read: half the requests carry a Cookie line
// PeekAll finds, through the chain, and half a "cookie" line on a
// DisableHeaderNormalizing header, which only the fallback over a pooled
// header copy finds. A buffer or pooled header shared between two reads, or a
// value kept as a view into a buffer fasthttp reuses, shows up here as a wrong
// answer or, under -race, as a data race.
func TestCookieRead_ConcurrentReads(t *testing.T) {
	t.Parallel()

	const requests = 200

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		v, ok := ex.Request.Cookie("a")
		ex.Writer.SetHeader("X-Read", v)
		ex.Writer.SetHeader("X-Read-Ok", strconv.FormatBool(ok))

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
	app.Use(fibersec.Middleware(chain))
	app.Get("/", observeCookieHeader)

	// keepCase reads directly, with no chain ahead, on a context built from the
	// raw wire, so the "cookie" line arrives with its spelling kept and the
	// header can be checked right after the read. The chain reaches the same
	// fallback (TestCookieRead_FallbackThroughChain).
	keepCase := fiber.New(fiber.Config{DisableHeaderNormalizing: true})

	var wg sync.WaitGroup

	for i := range requests {
		if i%2 == 1 {
			wg.Go(func() {
				sent := "cookie: a=" + strconv.Itoa(i) + "; b=" + strings.Repeat("x", i)
				wire := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n" + sent + "\r\n\r\n")

				rctx := new(fasthttp.RequestCtx)
				rctx.Request.Header.DisableNormalizing()

				if !assert.NoError(t, rctx.Request.Header.Read(bufio.NewReader(bytes.NewReader(wire)))) {
					return
				}

				c := keepCase.AcquireCtx(rctx)
				defer keepCase.ReleaseCtx(c)

				v, ok := fibersec.NewRequest(c).Cookie("a")

				assert.Equal(t, cookieRead{value: strconv.Itoa(i), ok: true}, cookieRead{value: v, ok: ok},
					"request %d read another request's cookie", i)
				assert.Contains(t, rctx.Request.Header.String(), "\r\n"+sent+"\r\n", "request %d: the header changed", i)
			})

			continue
		}

		wg.Go(func() {
			sent := "a=" + strconv.Itoa(i) + "; b=" + strings.Repeat("x", i)

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set(fiber.HeaderCookie, sent)

			res, err := app.Test(req, fiber.TestConfig{Timeout: 0, FailOnTimeout: false})
			if !assert.NoError(t, err) {
				return
			}

			body, err := io.ReadAll(res.Body)
			assert.NoError(t, err)
			assert.NoError(t, res.Body.Close())

			assert.Equal(t, strconv.Itoa(i), res.Header.Get("X-Read"), "request %d read another request's cookie", i)
			assert.Equal(t, "true", res.Header.Get("X-Read-Ok"), "request %d", i)
			assert.Equal(t, "get="+sent+"\nraw="+sent, string(body), "request %d: the Cookie header changed", i)
		})
	}

	wg.Wait()
}

// TestCookieRead_SeesMiddlewareCookies pins which cookies a read sees: the
// Cookie lines fasthttp holds when the read runs. That is the cookie a
// framework middleware ahead of the chain rewrote or added, and, on a request
// built in code with no raw header block, what the header holds. Each row
// would read wrong from the raw lines as received.
func TestCookieRead_SeesMiddlewareCookies(t *testing.T) {
	t.Parallel()

	// observed is what a row's read returned, and the request's Cookie header as
	// fiber's Get reads it before and after the read, where the row checks it.
	type observed struct {
		read          cookieRead
		before, after string
	}

	// throughChain sends req through app, with the chain reading cookie name
	// after the middleware mw, and returns what it read.
	throughChain := func(t *testing.T, mw fiber.Handler, req *http.Request, name string) observed {
		t.Helper()

		chain, got := cookieReadingChain(t, name)

		app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
		app.Use(mw)
		app.Use(fibersec.Middleware(chain))
		app.Get("/", observeCookieHeader)

		res := serve(t, app, req)
		require.Equal(t, http.StatusOK, res.status, res.body)

		return observed{read: got()}
	}

	type testCase struct {
		name   string
		run    func(t *testing.T) observed
		assert func(t *testing.T, got observed)
	}

	cases := []testCase{
		{
			name: "cookie decrypted by encryptcookie ahead of the chain",
			run: func(t *testing.T) observed {
				key := encryptcookie.GenerateKey(32)

				enc, err := encryptcookie.EncryptCookie("flow", "plain-value", key)
				require.NoError(t, err)

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Header.Set(fiber.HeaderCookie, "flow="+enc)

				return throughChain(t, encryptcookie.New(encryptcookie.Config{Key: key}), req, "flow")
			},
			assert: func(t *testing.T, got observed) {
				assert.Equal(t, cookieRead{value: "plain-value", ok: true}, got.read,
					"the chain must read the value encryptcookie decrypted, not the ciphertext sent")
			},
		},
		{
			name: "cookie added by a middleware ahead of the chain",
			run: func(t *testing.T) observed {
				adding := func(c fiber.Ctx) error {
					c.Request().Header.SetCookie("n", "v")

					return c.Next()
				}

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Header.Set(fiber.HeaderCookie, "a=1")

				return throughChain(t, adding, req, "n")
			},
			assert: func(t *testing.T, got observed) {
				assert.Equal(t, cookieRead{value: "v", ok: true}, got.read, "the chain must read the cookie the middleware added")
			},
		},
		{
			name: "every cookie removed by a middleware ahead of the chain",
			run: func(t *testing.T) observed {
				removing := func(c fiber.Ctx) error {
					c.Request().Header.DelAllCookies()

					return c.Next()
				}

				req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
				req.Header.Set(fiber.HeaderCookie, "a=1")

				return throughChain(t, removing, req, "a")
			},
			assert: func(t *testing.T, got observed) {
				assert.Equal(t, cookieRead{}, got.read,
					"the chain must read the cookies as the middleware left them, not those the client sent")
			},
		},
		{
			// Header.Set parses a Cookie line into fasthttp's cookie list at once,
			// so this request's cookies are already collected when the read runs.
			name: "request with no raw header block, cookies collected when set",
			run: func(t *testing.T) observed {
				app := fiber.New()

				rctx := new(fasthttp.RequestCtx)
				rctx.Request.Header.SetMethod(http.MethodGet)
				rctx.Request.SetRequestURI("/")
				rctx.Request.Header.Set(fiber.HeaderCookie, `a=1; n="v"`)

				c := app.AcquireCtx(rctx)
				defer app.ReleaseCtx(c)

				require.Empty(t, rctx.Request.Header.RawHeaders(), "the request must have no raw header block")

				before := c.Get(fiber.HeaderCookie)
				v, ok := fibersec.NewRequest(c).Cookie("n")

				return observed{read: cookieRead{value: v, ok: ok}, before: before, after: c.Get(fiber.HeaderCookie)}
			},
			assert: func(t *testing.T, got observed) {
				assert.Equal(t, cookieRead{value: "v", ok: true}, got.read, "the cookie set in code must be read")
				assert.NotEmpty(t, got.before)
				assert.Equal(t, got.before, got.after, "the read changed the Cookie header")
			},
		},
		{
			// With special headers off, Set stores the Cookie line in the header
			// map as given, unparsed: a request built in code whose cookies
			// nothing has collected, which only the read itself could parse.
			name: "request with no raw header block, Cookie line unparsed in the header map",
			run: func(t *testing.T) observed {
				app := fiber.New()

				rctx := new(fasthttp.RequestCtx)
				rctx.Request.Header.SetMethod(http.MethodGet)
				rctx.Request.SetRequestURI("/")
				rctx.Request.Header.DisableSpecialHeader()
				rctx.Request.Header.Set(fiber.HeaderCookie, `a=1; n="v"`)
				rctx.Request.Header.EnableSpecialHeader()

				c := app.AcquireCtx(rctx)
				defer app.ReleaseCtx(c)

				require.Empty(t, rctx.Request.Header.RawHeaders(), "the request must have no raw header block")

				before := c.Get(fiber.HeaderCookie)
				v, ok := fibersec.NewRequest(c).Cookie("n")

				return observed{read: cookieRead{value: v, ok: ok}, before: before, after: c.Get(fiber.HeaderCookie)}
			},
			assert: func(t *testing.T, got observed) {
				assert.Equal(t, cookieRead{value: "v", ok: true}, got.read, "the quoted value must read unquoted, as net/http reads it")
				assert.Equal(t, `a=1; n="v"`, got.before, "the Cookie line must sit in the header map unparsed, quotes and all")
				assert.Equal(t, got.before, got.after, "the read changed the Cookie header")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, tc.run(t))
		})
	}
}

// TestCookieRead_FallbackThroughChain pins that a cookie on a line spelled
// "cookie", on a DisableHeaderNormalizing app, is read through the whole chain
// by the fallback over a pooled header copy, and that the request the route
// then sees is the one a route with no chain sees. The chain's own header
// reads on such an app must leave the request's cookies uncollected: a read
// that collected them would rebuild the line the route sees.
func TestCookieRead_FallbackThroughChain(t *testing.T) {
	t.Parallel()

	wire := []byte("GET / HTTP/1.1\r\nHost: example.com\r\ncookie: a=1\r\n\r\n")

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		v, ok := ex.Request.Cookie("a")
		ex.Writer.SetHeader("X-Read", v)
		ex.Writer.SetHeader("X-Read-Ok", strconv.FormatBool(ok))

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	reportHeader := func(c fiber.Ctx) error { return c.SendString(c.Request().Header.String()) }

	control := serveWire(t, headerReadApp(true, reportHeader), wire)
	require.Equal(t, http.StatusOK, control.status, control.body)
	require.Contains(t, control.body, "\r\ncookie: a=1\r\n", "the control sees the line as sent")

	withChain := serveWire(t, headerReadApp(true, reportHeader, fibersec.Middleware(chain)), wire)
	require.Equal(t, http.StatusOK, withChain.status, withChain.body)

	read := cookieRead{
		value: withChain.header.Get("X-Read"),
		ok:    withChain.header.Get("X-Read-Ok") == "true",
	}
	assert.Equal(t, cookieRead{value: "1", ok: true}, read)
	assert.Equal(t, control.body, withChain.body, "the chain changed the header the route sees")
}
