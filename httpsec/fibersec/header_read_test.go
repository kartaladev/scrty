package fibersec_test

import (
	"bufio"
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// serveWire runs the request whose exact bytes are wire through app's
// handler, and returns the response.
//
// fiber's app.Test sends a request through httputil.DumpRequest, which trims
// a header value's edge whitespace, drops a Trailer header and rewrites a
// chunked body to a sized one. A test that needs the bytes to arrive exactly
// as written reads them as fasthttp's server does instead: names kept as sent
// when the app sets DisableHeaderNormalizing, the header first, then the body,
// trailer section included.
func serveWire(t *testing.T, app *fiber.App, wire []byte) response {
	t.Helper()

	var freq fasthttp.Request
	if app.Config().DisableHeaderNormalizing {
		freq.Header.DisableNormalizing()
	}

	br := bufio.NewReaderSize(bytes.NewReader(wire), len(wire)+1)
	require.NoError(t, freq.Header.Read(br))
	require.NoError(t, freq.ContinueReadBody(br, 0, false))

	var ctx fasthttp.RequestCtx
	ctx.Init(&freq, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 51000}, nil)

	app.Handler()(&ctx)

	header := http.Header{}
	for k, v := range ctx.Response.Header.All() {
		header.Add(string(k), string(v))
	}

	return response{status: ctx.Response.StatusCode(), header: header, body: string(ctx.Response.Body())}
}

// requestHeaderState reports the request header h as a handler finds it,
// without collecting a cookie: the header fasthttp holds, serialised, the
// trailer names it holds and the exact-name Cookie lines.
func requestHeaderState(h *fasthttp.RequestHeader) string {
	stored := h.String()

	trailers := make([]string, 0, len(h.PeekTrailerKeys()))
	for _, k := range h.PeekTrailerKeys() {
		trailers = append(trailers, string(k))
	}

	raw := h.PeekAll(fiber.HeaderCookie)
	lines := make([]string, len(raw))

	for i, l := range raw {
		lines[i] = string(l)
	}

	return "stored=" + stored + "\ntrailers=" + strings.Join(trailers, ",") + "\nraw=" + strings.Join(lines, "\x00") + "\n"
}

// observeRequestHeader is a route that reports the request header's state and
// last fiber's own Get("Cookie"), which on a walking lookup collects the
// cookies itself and so must come after everything else.
func observeRequestHeader(c fiber.Ctx) error {
	state := requestHeaderState(&c.Request().Header)

	return c.SendString(state + "get=" + c.Get(fiber.HeaderCookie))
}

// wireContext reads the request whose exact bytes are wire into a fiber
// context of app, as fasthttp's server reads it, trailer section included, but
// without fiber's router: the router drops a request's trailer section, which
// collects its cookies, before any handler runs. A context built this way is
// how a request with a trailer section reaches the adapter at all.
func wireContext(t *testing.T, app *fiber.App, wire []byte) fiber.Ctx {
	t.Helper()

	rctx := new(fasthttp.RequestCtx)
	if app.Config().DisableHeaderNormalizing {
		rctx.Request.Header.DisableNormalizing()
	}

	br := bufio.NewReaderSize(bytes.NewReader(wire), len(wire)+1)
	require.NoError(t, rctx.Request.Header.Read(br))
	require.NoError(t, rctx.Request.ContinueReadBody(br, 0, false))

	c := app.AcquireCtx(rctx)
	t.Cleanup(func() { app.ReleaseCtx(c) })

	return c
}

// readingChain builds a chain whose consumer interceptor runs stage on the
// request and returns it with what the last run's stage answered.
func readingChain(t *testing.T, stage func(r httpsec.Request) string) (*httpsec.Chain, func() string) {
	t.Helper()

	var (
		mu  sync.Mutex
		got string
	)

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		v := stage(ex.Request)

		mu.Lock()
		got = v
		mu.Unlock()

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	return chain, func() string {
		mu.Lock()
		defer mu.Unlock()

		return got
	}
}

// headerReadApp builds a fiber app, keeping header names as sent when keepCase
// is set, that runs mw and then route for every method on "/".
func headerReadApp(keepCase bool, route fiber.Handler, mw ...fiber.Handler) *fiber.App {
	app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler, DisableHeaderNormalizing: keepCase})
	for _, m := range mw {
		app.Use(m)
	}

	app.All("/", route)

	return app
}

// The request lines the header-read tests send: two Cookie lines, the first
// quoted, which fasthttp's cookie parse would merge and unquote.
const (
	headerReadCookies = "Cookie: a=\"x y\"\r\nCookie: b=2\r\n"

	// headerReadTrailerBody announces a trailer section and sends it, with a
	// one-byte chunked body.
	headerReadTrailerBody = "Trailer: X-Trail\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Trail: v\r\n\r\n"
)

// TestHeaderRead_LeavesRequestUnchanged pins that a header read through the
// framework-neutral request leaves the request header as it is without the
// read: on an app that keeps header names as sent (DisableHeaderNormalizing),
// and on a request with a trailer section, where fiber's own lookup walks
// every header and so has fasthttp collect and rebuild the Cookie lines in
// place.
//
// The chain rows run a chain stage and compare the header the route then sees
// with a no-chain control's. The direct rows read a request with a trailer
// section on a context built outside fiber's router, because the router drops
// a trailer section, collecting the cookies as it does, before any handler or
// chain runs: they compare the header before and after the read.
func TestHeaderRead_LeavesRequestUnchanged(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		keepCase bool
		// direct reads on a context built outside fiber's router (wireContext),
		// with no chain, instead of through a chain stage.
		direct bool
		wire   string
		// stage is the read; its answer is recorded.
		stage  func(r httpsec.Request) string
		assert func(t *testing.T, read, after, before string)
	}

	// readsUnchanged asserts the stage read want, that the header held the
	// Cookie lines as sent, and that the read left it as it was.
	readsUnchanged := func(want string) func(t *testing.T, read, after, before string) {
		return func(t *testing.T, read, after, before string) {
			t.Helper()

			assert.Equal(t, want, read, "the read")
			assert.Contains(t, before, "\nraw=a=\"x y\"\x00b=2\n", "the header must hold the Cookie lines as sent")
			assert.Equal(t, before, after, "the read changed the request header")
		}
	}

	// withTrailer is readsUnchanged on a request that must hold a trailer section.
	withTrailer := func(want string) func(t *testing.T, read, after, before string) {
		unchanged := readsUnchanged(want)

		return func(t *testing.T, read, after, before string) {
			t.Helper()

			assert.Contains(t, before, "\ntrailers=X-Trail\n", "the request must hold a trailer section")
			unchanged(t, read, after, before)
		}
	}

	userAgent := func(r httpsec.Request) string { return r.Header("User-Agent") }

	const (
		get        = "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n" + headerReadCookies + "\r\n"
		postedForm = "POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n" +
			"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n" + headerReadCookies + "\r\nf=1"
		withTrailerSection = "POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n" + headerReadCookies + headerReadTrailerBody
	)

	cookieThenHeader := func(r httpsec.Request) string {
		v, _ := r.Cookie("a")

		return v + "|" + r.Header("User-Agent")
	}

	headerThenCookie := func(r httpsec.Request) string {
		ua := r.Header("User-Agent")
		v, _ := r.Cookie("a")

		return ua + "|" + v
	}

	cases := []testCase{
		{name: "User-Agent read on an app that keeps header names as sent", keepCase: true, wire: get, stage: userAgent, assert: readsUnchanged("t")},
		{
			name: "posted form read on an app that keeps header names as sent", keepCase: true, wire: postedForm,
			stage: func(r httpsec.Request) string { return r.FormValue("f") }, assert: readsUnchanged("1"),
		},
		{name: "cookie read then header read in one stage, names kept as sent", keepCase: true, wire: get, stage: cookieThenHeader, assert: readsUnchanged("x y|t")},
		{name: "header read then cookie read in one stage, names kept as sent", keepCase: true, wire: get, stage: headerThenCookie, assert: readsUnchanged("t|x y")},
		{name: "direct: User-Agent read on a request with a trailer section", direct: true, wire: withTrailerSection, stage: userAgent, assert: withTrailer("t")},
		{
			name: "direct: User-Agent read on a request with a trailer section, names kept as sent", direct: true, keepCase: true,
			wire: withTrailerSection, stage: userAgent, assert: withTrailer("t"),
		},
		{name: "direct: Cookie header read on a request with a trailer section", direct: true, wire: withTrailerSection, stage: func(r httpsec.Request) string { return r.Header("Cookie") }, assert: withTrailer("a=x y; b=2")},
		{name: "direct: cookie read then header read on a request with a trailer section", direct: true, wire: withTrailerSection, stage: cookieThenHeader, assert: withTrailer("x y|t")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.direct {
				c := wireContext(t, headerReadApp(tc.keepCase, observeRequestHeader), []byte(tc.wire))

				before := requestHeaderState(&c.Request().Header)
				read := tc.stage(fibersec.NewRequest(c))

				tc.assert(t, read, requestHeaderState(&c.Request().Header), before)

				return
			}

			chain, stageRead := readingChain(t, tc.stage)

			control := serveWire(t, headerReadApp(tc.keepCase, observeRequestHeader), []byte(tc.wire))
			require.Equal(t, http.StatusOK, control.status, control.body)

			withChain := serveWire(t, headerReadApp(tc.keepCase, observeRequestHeader, fibersec.Middleware(chain)), []byte(tc.wire))
			require.Equal(t, http.StatusOK, withChain.status, withChain.body)

			tc.assert(t, stageRead(), withChain.body, control.body)
		})
	}
}

// TestHeaderRead_MatchesFiberGet pins that a header read through the
// framework-neutral request answers what fiber's own Get answers for the same
// request bytes, on both of fiber's lookups: the keyed one, and the walk it
// takes when names are kept as sent or the request holds a trailer section.
//
// The chain rows read in a chain stage on one app, and with Get in a route on
// a separate app. The direct rows build two contexts from the same bytes
// outside fiber's router, which would drop the trailer section first, and read
// one with the adapter and the other with Get.
func TestHeaderRead_MatchesFiberGet(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		keepCase bool
		// direct reads on contexts built outside fiber's router (wireContext).
		direct bool
		// lines are header lines sent after Host, each ending in CRLF; body,
		// when set, replaces the blank line that ends the header.
		lines string
		body  string
		// set, when its name is not empty, is a header line set in code on a
		// direct row's contexts after they are read.
		set    [2]string
		header string
		assert func(t *testing.T, adapter, fiberGet string)
	}

	// answers asserts both reads answered want.
	answers := func(want string) func(t *testing.T, adapter, fiberGet string) {
		return func(t *testing.T, adapter, fiberGet string) {
			t.Helper()

			assert.Equal(t, want, fiberGet, "fiber's Get")
			assert.Equal(t, want, adapter, "the adapter's Header")
		}
	}

	cases := []testCase{
		{name: "canonical name", lines: "X-Test: 1\r\n", header: "X-Test", assert: answers("1")},
		{name: "canonical name, names kept as sent", keepCase: true, lines: "X-Test: 1\r\n", header: "X-Test", assert: answers("1")},
		{name: "name in another case, names kept as sent", keepCase: true, lines: "x-test: 1\r\n", header: "X-Test", assert: answers("1")},
		{name: "name read in another case, names kept as sent", keepCase: true, lines: "X-Test: 1\r\n", header: "x-TEST", assert: answers("1")},
		{name: "empty first line then a value", lines: "X-Test:\r\nX-Test: 2\r\n", header: "X-Test", assert: answers("2")},
		{name: "empty first line then a value, names kept as sent", keepCase: true, lines: "x-test:\r\nX-Test: 2\r\n", header: "X-Test", assert: answers("2")},
		{name: "absent name", lines: "X-Test: 1\r\n", header: "X-Other", assert: answers("")},
		{name: "absent name, names kept as sent", keepCase: true, lines: "X-Test: 1\r\n", header: "X-Other", assert: answers("")},
		{
			// fasthttp refuses such a name on the wire, so it is set in code.
			name: "direct: name set in code equal only under Unicode folding is absent", direct: true, keepCase: true,
			set: [2]string{"X-As\u212a", "1"}, header: "X-Ask", assert: answers(""),
		},
		{name: "special header in another case, names kept as sent", keepCase: true, lines: "content-type: text/plain\r\n", header: "Content-Type", assert: answers("text/plain")},
		{name: "User-Agent, names kept as sent", keepCase: true, lines: "user-agent: t\r\n", header: "User-Agent", assert: answers("t")},
		{name: "Cookie on the keyed lookup reads the first line as sent", lines: headerReadCookies, header: "Cookie", assert: answers(`a="x y"`)},
		{name: "Cookie on the walk reads fiber's rebuilt line", keepCase: true, lines: headerReadCookies, header: "Cookie", assert: answers("a=x y; b=2")},
		{
			name: "name in the trailer section reads its header line once the router dropped the section", lines: "X-Trail: header\r\n",
			body: headerReadTrailerBody, header: "X-Trail", assert: answers("header"),
		},
		{
			name: "direct: name in the trailer section is absent", direct: true, lines: "X-Trail: header\r\n", body: headerReadTrailerBody,
			header: "x-trail", assert: answers(""),
		},
		{
			name: "direct: name in the trailer section is absent, names kept as sent", direct: true, keepCase: true, lines: "X-Trail: header\r\n",
			body: headerReadTrailerBody, header: "X-Trail", assert: answers(""),
		},
		{
			name: "direct: header name on a request with a trailer section", direct: true, lines: "x-test: 1\r\n", body: headerReadTrailerBody,
			header: "X-Test", assert: answers("1"),
		},
		{
			name: "direct: empty first line then a value on a request with a trailer section", direct: true, lines: "X-Test:\r\nX-Test: 2\r\n",
			body: headerReadTrailerBody, header: "X-Test", assert: answers("2"),
		},
		{
			name: "direct: absent name on a request with a trailer section", direct: true, lines: "X-Test: 1\r\n", body: headerReadTrailerBody,
			header: "X-Other", assert: answers(""),
		},
		{
			name: "direct: Cookie on a request with a trailer section reads fiber's rebuilt line", direct: true, lines: headerReadCookies,
			body: headerReadTrailerBody, header: "cookie", assert: answers("a=x y; b=2"),
		},
		{
			name: "direct: Cookie on the keyed lookup reads the first line as sent", direct: true, lines: headerReadCookies,
			header: "Cookie", assert: answers(`a="x y"`),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			method, end := http.MethodGet, "\r\n"
			if tc.body != "" {
				method, end = http.MethodPost, tc.body
			}

			wire := []byte(method + " / HTTP/1.1\r\nHost: example.com\r\n" + tc.lines + end)

			if tc.direct {
				app := headerReadApp(tc.keepCase, observeRequestHeader)

				read := func() fiber.Ctx {
					c := wireContext(t, app, wire)
					if tc.set[0] != "" {
						c.Request().Header.Set(tc.set[0], tc.set[1])
					}

					return c
				}

				adapter := fibersec.NewRequest(read()).Header(tc.header)
				fiberGet := read().Get(tc.header)

				tc.assert(t, adapter, fiberGet)

				return
			}

			chain, stageRead := readingChain(t, func(r httpsec.Request) string { return r.Header(tc.header) })

			adapter := serveWire(t, headerReadApp(tc.keepCase, func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) },
				fibersec.Middleware(chain)), wire)
			require.Equal(t, http.StatusNoContent, adapter.status, adapter.body)

			control := serveWire(t, headerReadApp(tc.keepCase, func(c fiber.Ctx) error { return c.SendString(c.Get(tc.header)) }), wire)
			require.Equal(t, http.StatusOK, control.status, control.body)

			tc.assert(t, stageRead(), control.body)
		})
	}
}

// TestHeaderRead_ConcurrentReads pins that concurrent requests each read their
// own header, on both of the read's paths: half go to an app that normalizes
// header names, where the read is fiber's keyed lookup, and half to one that
// keeps them as sent, where the read walks a pooled copy of the header. A
// scratch header shared between two reads, or a value kept as a view into one
// after it went back to the pool, shows up as a wrong answer or, under -race,
// as a data race. Every request also checks its Cookie line reached the route
// as sent.
func TestHeaderRead_ConcurrentReads(t *testing.T) {
	t.Parallel()

	const requests = 200

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		ex.Writer.SetHeader("X-Read", ex.Request.Header("x-id"))

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	route := func(c fiber.Ctx) error {
		raw := c.Request().Header.PeekAll(fiber.HeaderCookie)
		lines := make([]string, len(raw))

		for i, l := range raw {
			lines[i] = string(l)
		}

		return c.SendString(strings.Join(lines, "\x00"))
	}

	normalizing := headerReadApp(false, route, fibersec.Middleware(chain))
	keepCase := headerReadApp(true, route, fibersec.Middleware(chain))

	var wg sync.WaitGroup

	for i := range requests {
		app := normalizing
		if i%2 == 1 {
			app = keepCase
		}

		wg.Go(func() {
			id := strconv.Itoa(i) + "-" + strings.Repeat("x", i)
			cookie := `a="` + id + `"`

			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("X-Id", id)
			req.Header.Set(fiber.HeaderCookie, cookie)

			res, err := app.Test(req, fiber.TestConfig{Timeout: 0, FailOnTimeout: false})
			if !assert.NoError(t, err) {
				return
			}

			var body bytes.Buffer

			_, err = body.ReadFrom(res.Body)
			assert.NoError(t, err)
			assert.NoError(t, res.Body.Close())

			assert.Equal(t, id, res.Header.Get("X-Read"), "request %d read another request's header", i)
			assert.Equal(t, cookie, body.String(), "request %d: the Cookie header changed", i)
		})
	}

	wg.Wait()
}
