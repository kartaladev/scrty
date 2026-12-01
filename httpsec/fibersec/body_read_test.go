package fibersec_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// gzipped returns s compressed with gzip.
func gzipped(t *testing.T, s string) string {
	t.Helper()

	var buf bytes.Buffer

	zw := gzip.NewWriter(&buf)
	_, err := zw.Write([]byte(s))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	return buf.String()
}

// bodyWire builds a POST request whose bytes are exact: headers are lines each
// ending in CRLF, and the body is sent with its Content-Length.
func bodyWire(headers, body string) []byte {
	return []byte(fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: t\r\n%sContent-Length: %d\r\n\r\n%s",
		headers, len(body), body))
}

// TestBodyRead_LeavesRequestUnchanged pins that a body read through the
// framework-neutral request leaves the request header as it is without the
// read. fiber's own body accessor looks the Content-Encoding header up by
// walking every header when the app keeps names as sent, or when the request
// holds a Content-Encoding field, and that walk has fasthttp collect and
// rebuild the Cookie lines in place.
//
// Each row runs a chain stage that reads the body and compares the header the
// route then sees with a no-chain control's.
func TestBodyRead_LeavesRequestUnchanged(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		keepCase bool
		wire     []byte
		assert   func(t *testing.T, withChain, control response)
	}

	assertUnchanged := func(t *testing.T, withChain, control response) {
		t.Helper()

		assert.Contains(t, control.body, "raw=a=\"x y\"\x00b=2\n", "the header must hold the Cookie lines as sent")
		assert.Equal(t, control.body, withChain.body, "the body read changed the request header")
	}

	cases := []testCase{
		{
			name: "plain body on an app that keeps header names as sent", keepCase: true,
			wire:   bodyWire(headerReadCookies, "hello"),
			assert: assertUnchanged,
		},
		{
			name:   "gzip body with a Content-Encoding field",
			wire:   bodyWire("Content-Encoding: gzip\r\n"+headerReadCookies, gzipped(t, "hello")),
			assert: assertUnchanged,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain, _ := readingChain(t, func(r httpsec.Request) string {
				b, err := r.Body(1 << 20)

				return fmt.Sprintf("%q|%v", b, err)
			})

			control := serveWire(t, headerReadApp(tc.keepCase, observeRequestHeader), tc.wire)
			require.Equal(t, http.StatusOK, control.status, control.body)

			withChain := serveWire(t, headerReadApp(tc.keepCase, observeRequestHeader, fibersec.Middleware(chain)), tc.wire)
			require.Equal(t, http.StatusOK, withChain.status, withChain.body)

			tc.assert(t, withChain, control)
		})
	}
}

// bodyRead is what a chain stage and then the handler saw of one request.
type bodyRead struct {
	stage    string
	stageErr error
	// stageNil is whether the stage's read returned a nil slice, which an
	// empty string cannot tell from an empty one.
	stageNil bool
	// later and laterErr are the stage's second read, under a larger limit, in
	// the refusedThenBody order.
	later       string
	laterErr    error
	form        string
	handlerBody string
}

// readOrder says which of Body and FormValue a stage calls first.
type readOrder int

const (
	bodyOnly readOrder = iota
	bodyThenForm
	formThenBody
	// refusedThenForm is multipartStage's alone: a read the limit refuses,
	// then the fields, then the body.
	refusedThenForm
	// refusedThenBody is bodyStage's alone: the body read under the limit,
	// then read again under a limit of 8 MiB.
	refusedThenBody
)

// bodyStage reads in the given order with limit, returning a stage to hand
// readingChain-like code and where it stored what it read.
func bodyStage(limit int64, order readOrder) (func(r httpsec.Request), func() bodyRead) {
	var (
		mu  sync.Mutex
		got bodyRead
	)

	stage := func(r httpsec.Request) {
		var res bodyRead

		readBody := func() {
			b, err := r.Body(limit)
			res.stage, res.stageErr, res.stageNil = string(b), err, b == nil
		}

		switch order {
		case bodyOnly:
			readBody()
		case bodyThenForm:
			readBody()

			res.form = r.FormValue("f")
		case formThenBody:
			res.form = r.FormValue("f")

			readBody()
		case refusedThenBody:
			readBody()

			b, err := r.Body(8 << 20)
			res.later, res.laterErr = string(b), err
		}

		mu.Lock()
		got = res
		mu.Unlock()
	}

	return stage, func() bodyRead {
		mu.Lock()
		defer mu.Unlock()

		return got
	}
}

// readBodyOnFiber sends wire through an app whose chain stage reads as order
// says, and whose handler then reads the body itself.
func readBodyOnFiber(t *testing.T, wire []byte, limit int64, order readOrder) bodyRead {
	t.Helper()

	stage, result := bodyStage(limit, order)

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		stage(ex.Request)

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	var handlerBody string

	app := headerReadApp(false, func(c fiber.Ctx) error {
		handlerBody = string(c.BodyRaw())

		return c.SendStatus(http.StatusOK)
	}, fibersec.Middleware(chain))

	res := serveWire(t, app, wire)
	require.Equal(t, http.StatusOK, res.status, res.body)

	got := result()
	got.handlerBody = handlerBody

	return got
}

// readBodyOnNetHTTP does the same on the net/http adapter, the oracle.
func readBodyOnNetHTTP(t *testing.T, wire []byte, limit int64, order readOrder) bodyRead {
	t.Helper()

	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(wire)))
	require.NoError(t, err)

	stage, result := bodyStage(limit, order)
	stage(httpsec.NewHTTPRequest(req))

	rest, err := io.ReadAll(req.Body)
	require.NoError(t, err)

	got := result()
	got.handlerBody = string(rest)

	return got
}

// TestBodyRead_MatchesNetHTTP pins that the fiber adapter answers a body read
// as the net/http adapter does for the same request bytes: the bytes as
// received, with no content coding undone, the same refusal over the limit,
// and the body still readable by the handler. Body and FormValue in either
// order see the same bytes.
func TestBodyRead_MatchesNetHTTP(t *testing.T) {
	t.Parallel()

	const form = "f=1&g=2"

	gz := gzipped(t, "hello")
	formHeaders := "Content-Type: application/x-www-form-urlencoded\r\n"

	type testCase struct {
		name   string
		wire   []byte
		limit  int64
		order  readOrder
		assert func(t *testing.T, fiberRead, netRead bodyRead)
	}

	// same asserts both adapters answered alike, and that the stage read want.
	same := func(want string) func(t *testing.T, fiberRead, netRead bodyRead) {
		return func(t *testing.T, fiberRead, netRead bodyRead) {
			t.Helper()

			require.NoError(t, netRead.stageErr)
			require.NoError(t, fiberRead.stageErr)
			assert.Equal(t, want, netRead.stage, "net/http")
			assert.Equal(t, want, fiberRead.stage, "fiber")
			assert.Equal(t, netRead.stageNil, fiberRead.stageNil, "a nil body on one adapter only")
			assert.Equal(t, netRead.handlerBody, fiberRead.handlerBody, "the handler's own read")
		}
	}

	// tooLarge asserts the read was refused on both adapters with no body, and
	// that the handler's own read, on both, is the whole body sent. A row
	// that reads again in the stage under a larger limit (refusedThenBody)
	// gets the whole body from that read as well.
	tooLarge := func(sent string) func(t *testing.T, fiberRead, netRead bodyRead) {
		return func(t *testing.T, fiberRead, netRead bodyRead) {
			t.Helper()

			assert.ErrorIs(t, netRead.stageErr, httpsec.ErrRequestTooLarge, "net/http")
			assert.ErrorIs(t, fiberRead.stageErr, httpsec.ErrRequestTooLarge, "fiber")
			assert.Empty(t, netRead.stage, "net/http returns no body over the limit")
			assert.Empty(t, fiberRead.stage, "fiber returns no body over the limit")
			assert.True(t, sent == fiberRead.handlerBody, "fiber's handler read is the whole body sent")
			assert.True(t, sent == netRead.handlerBody, "net/http's handler read is the whole body sent")
			assert.True(t, netRead.handlerBody == fiberRead.handlerBody, "the handlers' reads differ")
		}
	}

	// refusedThenWhole is tooLarge, and the stage's later read under a larger
	// limit returns the whole body on both adapters.
	refusedThenWhole := func(sent string) func(t *testing.T, fiberRead, netRead bodyRead) {
		return func(t *testing.T, fiberRead, netRead bodyRead) {
			t.Helper()

			tooLarge(sent)(t, fiberRead, netRead)

			require.NoError(t, netRead.laterErr, "net/http")
			require.NoError(t, fiberRead.laterErr, "fiber")
			assert.True(t, sent == netRead.later, "net/http's later read is the whole body sent")
			assert.True(t, sent == fiberRead.later, "fiber's later read is the whole body sent")
		}
	}

	const (
		fourMiB    = 4 << 20
		fourKiB    = 4 << 10
		multiBound = "Content-Type: multipart/form-data; boundary=BND\r\n"
	)

	bigPlain := strings.Repeat("x", fourMiB)
	bigMultipart := multipartSized("body", fourMiB)

	bothForms := func(t *testing.T, fiberRead, netRead bodyRead) {
		t.Helper()

		same(form)(t, fiberRead, netRead)
		assert.Equal(t, "1", netRead.form, "net/http")
		assert.Equal(t, "1", fiberRead.form, "fiber")
		assert.Equal(t, form, fiberRead.handlerBody, "the handler can still read the body")
	}

	cases := []testCase{
		{name: "plain body", wire: bodyWire("", "hello"), limit: 100, assert: same("hello")},
		{
			name: "gzip body with Content-Encoding is returned compressed", limit: 1 << 20,
			wire:   bodyWire("Content-Encoding: gzip\r\n", gz),
			assert: same(gz),
		},
		{name: "body exactly at the limit", wire: bodyWire("", "hello"), limit: 5, assert: same("hello")},
		{
			name: "body one byte over the limit", wire: bodyWire("", "hello!"), limit: 5,
			assert: tooLarge("hello!"),
		},
		{name: "empty body", wire: bodyWire("", ""), limit: 5, assert: same("")},
		{name: "empty body at a limit of zero", wire: bodyWire("", ""), limit: 0, assert: same("")},
		{
			name: "empty body under a limit below zero", wire: bodyWire("", ""), limit: -1,
			assert: tooLarge(""),
		},
		{
			name: "a 4 MiB plain body at a 4 KiB limit is refused, then read whole under a larger one",
			wire: bodyWire("", bigPlain), limit: fourKiB, order: refusedThenBody,
			assert: refusedThenWhole(bigPlain),
		},
		{
			name: "a 4 MiB multipart body at a 4 KiB limit is refused, then read whole under a larger one",
			wire: bodyWire(multiBound, bigMultipart), limit: fourKiB, order: refusedThenBody,
			assert: refusedThenWhole(bigMultipart),
		},
		{name: "Body then FormValue", wire: bodyWire(formHeaders, form), limit: 100, order: bodyThenForm, assert: bothForms},
		{name: "FormValue then Body", wire: bodyWire(formHeaders, form), limit: 100, order: formThenBody, assert: bothForms},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			netRead := readBodyOnNetHTTP(t, tc.wire, tc.limit, tc.order)
			fiberRead := readBodyOnFiber(t, tc.wire, tc.limit, tc.order)

			tc.assert(t, fiberRead, netRead)
		})
	}
}

// serveStreamed runs wire against a real listener of an app that streams
// request bodies (app.Test does not stream) under bodyLimit, with a chain stage
// that reads as order says, and returns what the chain stage read and what the
// handler read.
func serveStreamed(t *testing.T, wire string, bodyLimit int, order readOrder, hangUp bool) (bodyRead, int) {
	t.Helper()

	stage, result := bodyStage(1<<20, order)

	reached := make(chan struct{})

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		close(reached)
		stage(ex.Request)

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	var (
		mu          sync.Mutex
		handlerBody string
	)

	handled := make(chan struct{})

	app := fiber.New(fiber.Config{
		StreamRequestBody: true,
		BodyLimit:         bodyLimit,
		ErrorHandler:      fibersec.ErrorHandler,
	})
	app.Use(fibersec.Middleware(chain))
	app.All("/", func(c fiber.Ctx) error {
		mu.Lock()
		handlerBody = string(c.Body()) // fiber's own read: it answers 413 for a stream refused over BodyLimit
		mu.Unlock()

		close(handled)

		return nil
	})

	ln := fasthttputil.NewInmemoryListener()

	served := make(chan error, 1)

	go func() { served <- app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() {
		require.NoError(t, app.Shutdown())
		require.NoError(t, <-served)
	})

	conn, err := ln.Dial()
	require.NoError(t, err)

	defer func() { _ = conn.Close() }()

	_, err = io.WriteString(conn, wire)
	require.NoError(t, err)

	status := 0

	if hangUp {
		// The client leaves with the body unfinished once the chain is running,
		// so the stream fails under the stage's read.
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("the chain was never reached")
		}

		require.NoError(t, conn.Close())

		select {
		case <-handled:
		case <-time.After(5 * time.Second):
			t.Fatal("the handler was never reached")
		}
	} else {
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, err)

		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		status = res.StatusCode
	}

	got := result()

	mu.Lock()
	got.handlerBody = handlerBody
	mu.Unlock()

	return got, status
}

// TestBodyRead_StreamedBody pins the body read on an app that streams request
// bodies under a BodyLimit: a body within the limit is read whole and the
// handler reads it too, and a body over it is refused with
// httpsec.ErrRequestTooLarge and no body, never with fiber's error text. A
// field read (FormValue) buffers the stream through the same bounded read, so
// whichever of the two a stage calls first, a stream over the limit or one that
// fails gives no form and a refused Body, and never reaches either as text.
func TestBodyRead_StreamedBody(t *testing.T) {
	t.Parallel()

	chunked := func(n int) string {
		return "POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n" +
			fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", n, strings.Repeat("x", n))
	}

	sized := func(n int) string {
		return fmt.Sprintf("POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s",
			n, strings.Repeat("x", n))
	}

	// chunkedForm is a URL-encoded form sent chunked, ending its body only when
	// end is set.
	chunkedForm := func(form string, end bool) string {
		s := "POST / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n" +
			"Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n" +
			fmt.Sprintf("%x\r\n%s\r\n", len(form), form)
		if end {
			s += "0\r\n\r\n"
		}

		return s
	}

	const smallForm = "f=1&g=2"

	largeForm := "f=1&pad=" + strings.Repeat("x", 200) // past the app's BodyLimit of 64

	type testCase struct {
		name      string
		wire      string
		bodyLimit int // 0 means the app's BodyLimit of 64
		order     readOrder
		hangUp    bool
		assert    func(t *testing.T, got bodyRead, status int)
	}

	whole := func(n int) func(t *testing.T, got bodyRead, status int) {
		return func(t *testing.T, got bodyRead, status int) {
			t.Helper()

			require.NoError(t, got.stageErr)
			assert.Equal(t, strings.Repeat("x", n), got.stage, "the chain's read")
			assert.Equal(t, strings.Repeat("x", n), got.handlerBody, "the handler's read")
			assert.Equal(t, http.StatusOK, status)
		}
	}

	// refused: the chain's read is refused; a handler that ignores that error
	// and reads the body itself gets fiber's own 413 response, not error text
	// with a 200.
	refused := func(t *testing.T, got bodyRead, status int) {
		t.Helper()

		require.ErrorIs(t, got.stageErr, httpsec.ErrRequestTooLarge, "stage answered %q", got.stage)
		assert.Empty(t, got.stage, "no body is returned, and never error text")
		assert.Equal(t, http.StatusRequestEntityTooLarge, status, "the handler's own read must get fiber's 413 handling")
	}

	// formRefused: the stream is over the limit, whichever read came first. The
	// field read finds no form, Body is refused, and the handler's own read gets
	// fiber's 413 rather than error text with a 200.
	formRefused := func(t *testing.T, got bodyRead, status int) {
		t.Helper()

		assert.Empty(t, got.form, "no form is read from a stream over the limit")
		refused(t, got, status)
	}

	// formFailed: the client hung up mid-body, whichever read came first. The
	// field read finds no form, and Body fails with no body, never the error
	// text of the failed read.
	formFailed := func(t *testing.T, got bodyRead, _ int) {
		t.Helper()

		assert.Empty(t, got.form, "no form is read from a stream that failed")
		require.Error(t, got.stageErr, "Body answered %q", got.stage)
		assert.NotErrorIs(t, got.stageErr, httpsec.ErrRequestTooLarge)
		assert.Empty(t, got.stage, "no body is returned, and never error text")
	}

	// formWhole: a streamed form within the limit is read by both, in either
	// order, and the handler reads the same bytes.
	formWhole := func(t *testing.T, got bodyRead, status int) {
		t.Helper()

		require.NoError(t, got.stageErr)
		assert.Equal(t, "1", got.form)
		assert.Equal(t, smallForm, got.stage, "the chain's read")
		assert.Equal(t, smallForm, got.handlerBody, "the handler's read")
		assert.Equal(t, http.StatusOK, status)
	}

	cases := []testCase{
		{name: "sized body within the limit", wire: sized(32), assert: whole(32)},
		{name: "chunked body within the limit", wire: chunked(32), assert: whole(32)},
		{name: "chunked body over the limit", wire: chunked(128), assert: refused},
		{name: "sized body over the limit", wire: sized(128), assert: refused},
		// One byte past the largest limit does not exist: the read must not
		// overflow into reading nothing.
		{name: "sized body under a limit at the largest integer", wire: sized(5), bodyLimit: math.MaxInt, assert: whole(5)},
		{name: "chunked body under a limit at the largest integer", wire: chunked(5), bodyLimit: math.MaxInt, assert: whole(5)},
		{
			name: "stream that fails before its end", hangUp: true,
			wire: strings.TrimSuffix(chunked(32), "\r\n0\r\n\r\n"),
			assert: func(t *testing.T, got bodyRead, _ int) {
				t.Helper()

				require.Error(t, got.stageErr)
				assert.NotErrorIs(t, got.stageErr, httpsec.ErrRequestTooLarge)
				assert.Contains(t, got.stageErr.Error(), "fibersec: read body")
				assert.Empty(t, got.stage, "no body is returned, and never error text")
			},
		},
		{name: "form then body within the limit", wire: chunkedForm(smallForm, true), order: formThenBody, assert: formWhole},
		{name: "body then form within the limit", wire: chunkedForm(smallForm, true), order: bodyThenForm, assert: formWhole},
		{name: "form then body over the limit", wire: chunkedForm(largeForm, true), order: formThenBody, assert: formRefused},
		{name: "body then form over the limit", wire: chunkedForm(largeForm, true), order: bodyThenForm, assert: formRefused},
		{
			name: "form then body on a stream that fails before its end", hangUp: true,
			wire: chunkedForm(smallForm, false), order: formThenBody, assert: formFailed,
		},
		{
			name: "body then form on a stream that fails before its end", hangUp: true,
			wire: chunkedForm(smallForm, false), order: bodyThenForm, assert: formFailed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			bodyLimit := tc.bodyLimit
			if bodyLimit == 0 {
				bodyLimit = 64
			}

			got, status := serveStreamed(t, tc.wire, bodyLimit, tc.order, tc.hangUp)
			tc.assert(t, got, status)
		})
	}
}

// TestBodyRead_StreamedMultipartForm pins the form read of a streamed
// multipart/form-data body with a declared length: the cap is measured on that
// length before the stream is buffered, so a form declaring more than the 32 MiB
// cap is answered from the query and the stream is left for the handler's own
// read, still a stream and whole, and a form declaring no more is buffered and
// read.
func TestBodyRead_StreamedMultipartForm(t *testing.T) {
	t.Parallel()

	const (
		formCap       = 32 << 20
		urlEncodedCap = 10 << 20
	)

	type streamedRead struct {
		form          string
		stillStream   bool
		handlerLength int
		handlerBody   string
	}

	type testCase struct {
		name string
		// disableStream is fiber's default, which reads the whole body before the
		// chain runs; the rows without it run under StreamRequestBody.
		disableStream bool
		payload       string
		// wire builds the request from payload; nil is multipartWire.
		wire   func(payload string) string
		assert func(t *testing.T, payload string, got streamedRead)
	}

	// chunkedOverCap is a form whose length is over the multipart cap as sent,
	// sent with no declared length.
	chunkedOverCap := func(t *testing.T, _ string, got streamedRead) {
		t.Helper()

		assert.Equal(t, "fromquery", got.form, "a chunked form over the cap is not read as a form")
	}

	cases := []testCase{
		{
			name:          "chunked over the cap on fiber's defaults is not read as a form",
			disableStream: true,
			payload:       multipartFieldAndFile("body", formCap+1<<10),
			wire:          chunkedMultipartWire,
			assert:        chunkedOverCap,
		},
		{
			name:    "chunked over the cap under StreamRequestBody is not read as a form",
			payload: multipartFieldAndFile("body", formCap+1<<10),
			wire:    chunkedMultipartWire,
			assert:  chunkedOverCap,
		},
		{
			name:          "chunked within the cap on fiber's defaults is read as a form",
			disableStream: true,
			payload:       multipartFieldAndFile("body", 1<<20),
			wire:          chunkedMultipartWire,
			assert: func(t *testing.T, _ string, got streamedRead) {
				assert.Equal(t, "body", got.form)
			},
		},
		{
			name:    "chunked within the cap under StreamRequestBody is read as a form",
			payload: multipartFieldAndFile("body", 1<<20),
			wire:    chunkedMultipartWire,
			assert: func(t *testing.T, _ string, got streamedRead) {
				assert.Equal(t, "body", got.form)
			},
		},
		{
			name:    "a field read leaves a streamed body that is not a form unbuffered",
			payload: `{"pad":"` + strings.Repeat("x", 1<<20) + `"}`,
			wire:    jsonWire,
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "fromquery", got.form)
				assert.True(t, got.stillStream, "the form read buffered a stream that is not a form")
				assert.Equal(t, len(payload), got.handlerLength)
				assert.True(t, got.handlerBody == payload, "the handler's read is the whole body as sent")
			},
		},
		{
			name:    "declared over the cap is not buffered by the form read",
			payload: multipartFieldAndFile("body", formCap+1<<20),
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "fromquery", got.form)
				assert.True(t, got.stillStream, "the form read buffered a stream it had refused by its declared length")
				assert.Equal(t, len(payload), got.handlerLength)
				assert.True(t, got.handlerBody == payload, "the handler's read is the whole body as sent")
			},
		},
		{
			name:    "a URL-encoded body declaring one byte over its cap is not buffered",
			payload: urlEncodedSized(urlEncodedCap + 1),
			wire:    urlEncodedWire,
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "fromquery", got.form)
				assert.True(t, got.stillStream,
					"the form read buffered a stream it had refused by its declared length")
				assert.Equal(t, len(payload), got.handlerLength)
				assert.True(t, got.handlerBody == payload, "the handler reads the body as sent")
			},
		},
		{
			name:    "a URL-encoded body declaring its cap is buffered and read",
			payload: urlEncodedSized(urlEncodedCap),
			wire:    urlEncodedWire,
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "body", got.form)
				assert.False(t, got.stillStream, "the form read buffers a stream within the cap")
				assert.True(t, got.handlerBody == payload, "the handler reads the body as sent")
			},
		},
		{
			name:          "a chunked URL-encoded body one byte over its cap is not read as a form",
			disableStream: true,
			payload:       urlEncodedSized(urlEncodedCap + 1),
			wire:          chunkedURLEncodedWire,
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "fromquery", got.form, "measured on the length held")
				assert.True(t, got.handlerBody == payload, "the handler reads the body as sent")
			},
		},
		{
			name:    "a streamed chunked URL-encoded body one byte over its cap is not read as a form",
			payload: urlEncodedSized(urlEncodedCap + 1),
			wire:    chunkedURLEncodedWire,
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "fromquery", got.form, "measured on the length buffered")
				assert.True(t, got.handlerBody == payload, "the handler reads the body as sent")
			},
		},
		{
			name:          "a chunked URL-encoded body at its cap is read as a form",
			disableStream: true,
			payload:       urlEncodedSized(urlEncodedCap),
			wire:          chunkedURLEncodedWire,
			assert: func(t *testing.T, _ string, got streamedRead) {
				assert.Equal(t, "body", got.form)
			},
		},
		{
			name:    "declared at the cap is buffered and read",
			payload: multipartTerse("body", formCap),
			assert: func(t *testing.T, payload string, got streamedRead) {
				assert.Equal(t, "body", got.form)
				assert.False(t, got.stillStream, "the form read buffers a stream within the cap")
				assert.True(t, got.handlerBody == payload, "the handler's read is the whole body as sent")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				mu   sync.Mutex
				form string
			)

			reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
				mu.Lock()
				form = ex.Request.FormValue("f")
				mu.Unlock()

				return next(ex)
			})

			chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
			require.NoError(t, err)

			var got streamedRead

			app := fiber.New(fiber.Config{
				StreamRequestBody: !tc.disableStream,
				BodyLimit:         64 << 20,
				ErrorHandler:      fibersec.ErrorHandler,
			})
			app.Use(fibersec.Middleware(chain))
			app.All("/", func(c fiber.Ctx) error {
				mu.Lock()
				defer mu.Unlock()

				got.stillStream = c.Request().IsBodyStream()
				body := c.Body()
				got.handlerLength = len(body)
				got.handlerBody = string(body)

				return c.SendStatus(http.StatusOK)
			})

			ln := fasthttputil.NewInmemoryListener()

			served := make(chan error, 1)

			go func() { served <- app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

			t.Cleanup(func() {
				require.NoError(t, app.Shutdown())
				require.NoError(t, <-served)
			})

			conn, err := ln.Dial()
			require.NoError(t, err)

			defer func() { _ = conn.Close() }()

			wire := tc.wire
			if wire == nil {
				wire = func(payload string) string { return multipartWire("/?f=fromquery", payload) }
			}

			_, err = io.WriteString(conn, wire(tc.payload))
			require.NoError(t, err)

			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			require.NoError(t, err)

			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
			require.Equal(t, http.StatusOK, res.StatusCode)

			mu.Lock()
			got.form = form
			mu.Unlock()

			tc.assert(t, tc.payload, got)
		})
	}
}

// multipartRead is what a chain stage and then the handler read of one
// multipart request: the stage's first body read and, where the row asks for
// them, further body reads and the fields f and g, then the handler's own
// c.Body().
type multipartRead struct {
	stage    string
	stageErr error
	// refusedErr is the error of the refusedThenForm order's first read.
	refusedErr error
	// again holds the stage's later body reads, after the first and after any
	// field read, each with its error.
	again    []string
	againErr []error
	form     string
	formG    string
	handler  string
	// handlerF is field f of the form the handler then asked fiber for.
	handlerF []string
	// heldForm is the form fasthttp held before the chain ran, taken by a
	// middleware ahead of it, and handlerForm the one the handler then got
	// from c.MultipartForm.
	heldForm    *multipart.Form
	handlerForm *multipart.Form
	// handlerFile is what the handler read of file part "up" through
	// c.FormFile, and handlerFileErr the error of getting or reading it.
	handlerFile    string
	handlerFileErr error
}

// multipartBodyReads is how many times a stage reads the body after its first
// read. A form fasthttp rebuilds with several field names has a different part
// order from one rebuild to the next, so several reads in one request make a
// second rebuild visible every time rather than now and then.
const multipartBodyReads = 10

// multipartStage reads in the given order: bodyOnly reads the body
// 1+multipartBodyReads times; bodyThenForm reads the body, f and g, then the
// body again; formThenBody reads f and g, then the body, then the body again;
// refusedThenForm reads the body under a limit of 8 bytes, then as formThenBody.
func multipartStage(order readOrder) (func(r httpsec.Request), func() multipartRead) {
	var (
		mu  sync.Mutex
		got multipartRead
	)

	stage := func(r httpsec.Request) {
		var res multipartRead

		readFirst := func() {
			b, err := r.Body(1 << 20)
			res.stage, res.stageErr = string(b), err
		}
		readAgain := func(n int) {
			for range n {
				b, err := r.Body(1 << 20)
				res.again = append(res.again, string(b))
				res.againErr = append(res.againErr, err)
			}
		}
		readForm := func() {
			res.form, res.formG = r.FormValue("f"), r.FormValue("g")
		}

		switch order {
		case bodyOnly:
			readFirst()
			readAgain(multipartBodyReads)
		case bodyThenForm:
			readFirst()
			readForm()
			readAgain(multipartBodyReads)
		case formThenBody:
			readForm()
			readFirst()
			readAgain(multipartBodyReads)
		case refusedThenForm:
			_, res.refusedErr = r.Body(8)
			readForm()
			readFirst()
			readAgain(multipartBodyReads)
		}

		mu.Lock()
		got = res
		mu.Unlock()
	}

	return stage, func() multipartRead {
		mu.Lock()
		defer mu.Unlock()

		return got
	}
}

// serveMultipart runs wire against a real listener of an app with
// DisablePreParseMultipartForm as given, so fasthttp's server does what it
// does when it reads a multipart body, and returns what a chain stage read
// through Request.Body and FormValue, in the given order, and what the handler
// then read through c.Body(). A replaceBody other than "" is set as the body
// by a middleware ahead of the chain with SetBody, which leaves the declared
// Content-Length as it was, as a decoding middleware does; a staleLength above
// zero is then declared in its place, a length the replacement body does not
// have and the wire could not send without sending that many bytes.
func serveMultipart(
	t *testing.T, disablePreParse bool, bodyLimit int, order readOrder, wire, replaceBody string,
	staleLength int,
) multipartRead {
	t.Helper()

	stage, result := multipartStage(order)

	reading := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		stage(ex.Request)

		return next(ex)
	})

	chain, err := httpsec.New(httpsec.RegisterInterceptor(reading, httpsec.OrderBearerToken))
	require.NoError(t, err)

	var (
		mu          sync.Mutex
		handler     string
		handlerF    []string
		heldForm    *multipart.Form
		handlerForm *multipart.Form
		handlerFile string
		fileErr     error
	)

	app := fiber.New(fiber.Config{
		DisablePreParseMultipartForm: disablePreParse,
		BodyLimit:                    bodyLimit,
		ErrorHandler:                 fibersec.ErrorHandler,
	})
	// A middleware ahead of the chain that takes fasthttp's parsed form, as a
	// body-size or upload middleware does.
	app.Use(func(c fiber.Ctx) error {
		form, _ := c.Request().MultipartForm()

		mu.Lock()
		heldForm = form
		mu.Unlock()

		return c.Next()
	})
	app.Use(func(c fiber.Ctx) error {
		if replaceBody != "" {
			c.Request().SetBody([]byte(replaceBody))

			if staleLength > 0 {
				c.Request().Header.SetContentLength(staleLength)
			}
		}

		return c.Next()
	})
	app.Use(fibersec.Middleware(chain))
	app.All("/", func(c fiber.Ctx) error {
		body := string(c.Body())

		var (
			f    []string
			form *multipart.Form
		)

		if got, err := c.MultipartForm(); err == nil {
			form = got
			f = slices.Clone(got.Value["f"])
		}

		var (
			file    string
			readErr error
		)

		if fh, err := c.FormFile("up"); err != nil {
			readErr = err
		} else if rc, err := fh.Open(); err != nil {
			readErr = err
		} else {
			b, err := io.ReadAll(rc)
			_ = rc.Close()
			file, readErr = string(b), err
		}

		mu.Lock()
		handler, handlerF, handlerForm, handlerFile, fileErr = body, f, form, file, readErr
		mu.Unlock()

		return c.SendStatus(http.StatusOK)
	})

	ln := fasthttputil.NewInmemoryListener()

	served := make(chan error, 1)

	go func() { served <- app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true}) }()

	t.Cleanup(func() {
		require.NoError(t, app.Shutdown())
		require.NoError(t, <-served)
	})

	conn, err := ln.Dial()
	require.NoError(t, err)

	defer func() { _ = conn.Close() }()

	_, err = io.WriteString(conn, wire)
	require.NoError(t, err)

	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)

	_, _ = io.Copy(io.Discard, res.Body)
	_ = res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)

	got := result()

	mu.Lock()
	got.handler, got.handlerF = handler, handlerF
	got.heldForm, got.handlerForm = heldForm, handlerForm
	got.handlerFile, got.handlerFileErr = handlerFile, fileErr
	mu.Unlock()

	return got
}

// netHTTPFormValue is what the net/http adapter, the oracle, answers for
// FormValue(name) on the same request bytes.
func netHTTPFormValue(t *testing.T, wire, name string) string {
	t.Helper()

	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
	require.NoError(t, err)

	return httpsec.NewHTTPRequest(req).FormValue(name)
}

// multipartPayload is a multipart body with a preamble, an epilogue and a part
// header other than Content-Disposition.
const multipartPayload = "preamble\r\n" +
	"--BND\r\n" +
	"Content-Disposition: form-data; name=\"f\"\r\n" +
	"X-Extra: 1\r\n" +
	"\r\n" +
	"v1\r\n" +
	"--BND--\r\n" +
	"epilogue"

// multipartOneField is a multipart body, boundary BND, whose one field f has the
// given value.
func multipartOneField(value string) string {
	return multipartFields([2]string{"f", value})
}

// multipartFields is a multipart body, boundary BND, with the given fields in
// order, each a name and a value.
func multipartFields(fields ...[2]string) string {
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("--BND\r\nContent-Disposition: form-data; name=\"" + f[0] + "\"\r\n\r\n" + f[1] + "\r\n")
	}

	b.WriteString("--BND--\r\n")

	return b.String()
}

// multipartEightFields is a form with eight field names, f among them: enough
// that two rebuilds of it by fasthttp order the parts differently almost
// every time.
var multipartEightFields = multipartFields(
	[2]string{"f", "1"}, [2]string{"a", "2"}, [2]string{"b", "3"}, [2]string{"c", "4"},
	[2]string{"d", "5"}, [2]string{"e", "6"}, [2]string{"h", "7"}, [2]string{"i", "8"},
)

// multipartFileBody is the bytes of a file part: larger than the 8 KiB
// fasthttp keeps in memory when it parses a form on arrival, so the file is
// on disk.
var multipartFileBody = strings.Repeat("0123456789abcdef", 4096)

// multipartWithFile is a multipart body, boundary BND, with field f and a file
// part "up" holding multipartFileBody.
var multipartWithFile = "--BND\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv1\r\n" +
	"--BND\r\nContent-Disposition: form-data; name=\"up\"; filename=\"up.bin\"\r\n" +
	"Content-Type: application/octet-stream\r\n\r\n" + multipartFileBody + "\r\n--BND--\r\n"

// multipartFieldAndFile is a multipart body, boundary BND, with field f set to
// value and a file part of fileSize bytes.
func multipartFieldAndFile(value string, fileSize int) string {
	return "--BND\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n" + value + "\r\n" +
		"--BND\r\nContent-Disposition: form-data; name=\"up\"; filename=\"up.bin\"\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n" + strings.Repeat("x", fileSize) + "\r\n--BND--\r\n"
}

// multipartSized is a multipart body, boundary BND, of exactly total bytes:
// field f set to value and a file part sized to fill the rest.
func multipartSized(value string, total int) string {
	return multipartFieldAndFile(value, total-len(multipartFieldAndFile(value, 0)))
}

// multipartPadded is a multipart body, boundary BND, of exactly total bytes: a
// preamble of preamble bytes, field f set to value, and a file part sized to
// fill the rest.
func multipartPadded(value string, preamble, total int) string {
	head := strings.Repeat("p", preamble-2) + "\r\n"
	empty := len(multipartFieldAndFile(value, 0))

	return head + multipartFieldAndFile(value, total-len(head)-empty)
}

// multipartTerse is a multipart body, boundary BND, of exactly total bytes with
// terse part headers (lower-case names, no space after the colon, unquoted
// parameters) and no trailing CRLF: field f set to value, then a file part
// sized to fill the rest. fasthttp's rebuild of it is larger than the bytes
// as sent.
func multipartTerse(value string, total int) string {
	const (
		head = "--BND\r\ncontent-disposition:form-data;name=f\r\n\r\n"
		file = "\r\n--BND\r\ncontent-disposition:form-data;name=up;filename=up.bin\r\n\r\n"
		tail = "\r\n--BND--"
	)

	fill := total - len(head) - len(value) - len(file) - len(tail)

	return head + value + file + strings.Repeat("x", fill) + tail
}

// multipartWire is a POST of payload to target as multipart/form-data with
// boundary BND and a declared length.
func multipartWire(target, payload string) string {
	return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"+
		"Content-Type: multipart/form-data; boundary=BND\r\nContent-Length: %d\r\n\r\n%s",
		target, len(payload), payload)
}

// chunkedMultipartWire is a POST of payload to /?f=fromquery as multipart/form-data
// with boundary BND and no declared length: the body is sent chunked.
func chunkedMultipartWire(payload string) string {
	return chunkedWire("multipart/form-data; boundary=BND", payload)
}

// chunkedURLEncodedWire is a POST of payload to /?f=fromquery as
// application/x-www-form-urlencoded with no declared length.
func chunkedURLEncodedWire(payload string) string {
	return chunkedWire("application/x-www-form-urlencoded", payload)
}

// urlEncodedSized is a URL-encoded form of exactly total bytes whose field f
// is "body", padded with field pad.
func urlEncodedSized(total int) string {
	const head = "f=body&pad="

	return head + strings.Repeat("x", total-len(head))
}

// urlEncodedWire is a POST of payload to /?f=fromquery as
// application/x-www-form-urlencoded with a declared length.
func urlEncodedWire(payload string) string {
	return fmt.Sprintf("POST /?f=fromquery HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"+
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s",
		len(payload), payload)
}

// jsonWire is a POST of payload to /?f=fromquery as application/json with a
// declared length.
func jsonWire(payload string) string {
	return fmt.Sprintf("POST /?f=fromquery HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n"+
		"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(payload), payload)
}

// chunkedWire is a POST of payload to /?f=fromquery with the given content
// type, in 64 KiB chunks and with no Content-Length.
func chunkedWire(contentType, payload string) string {
	const chunk = 64 << 10

	var b strings.Builder

	b.WriteString("POST /?f=fromquery HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n" +
		"Content-Type: " + contentType + "\r\nTransfer-Encoding: chunked\r\n\r\n")

	for rest := payload; len(rest) > 0; {
		n := min(chunk, len(rest))
		fmt.Fprintf(&b, "%x\r\n%s\r\n", n, rest[:n])
		rest = rest[n:]
	}

	b.WriteString("0\r\n\r\n")

	return b.String()
}

// TestBodyRead_MultipartAsReceived pins what a chain stage reads of a
// multipart/form-data body with a declared length: the bytes as sent when the
// app sets DisablePreParseMultipartForm, and, with the setting off (fiber's
// default), the body fasthttp's server rebuilds from the form it parsed on
// arrival, which has lost the preamble, the epilogue and any part header but
// Content-Disposition. The rebuilt body is the accepted behaviour, pinned so a
// change in fasthttp is noticed. The first rebuild is kept as the body, so
// every later read, the handler's included, returns the same bytes, however
// many field names the form has.
//
// fasthttp cannot rebuild a form whose field value starts with the boundary
// delimiter or holds it after a line feed, though the value parses: then the
// body read is refused with no body, never fasthttp's error text, and a field
// read answers from the form fasthttp parsed, as the net/http adapter answers
// the same bytes: the posted value first, the query only for a field the form
// does not carry.
func TestBodyRead_MultipartAsReceived(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name            string
		disablePreParse bool
		bodyLimit       int // 0 is fiber's default
		order           readOrder
		target          string
		payload         string
		// replaceBody, when set, is swapped in by a middleware ahead of the
		// chain, behind the declared length of payload.
		replaceBody string
		// staleLength, when above zero, is the Content-Length the middleware
		// declares for replaceBody, which is not that long.
		staleLength int
		// urlEncoded sends payload as application/x-www-form-urlencoded to
		// /?f=fromquery instead of multipart/form-data.
		urlEncoded bool
		assert     func(t *testing.T, wire string, got multipartRead)
	}

	// overCap: the form is over the 32 MiB multipart cap as sent, so no posted
	// form is read and the field is answered from the query, as net/http does.
	overCap := func(t *testing.T, _ string, got multipartRead) {
		t.Helper()

		assert.Equal(t, "fromquery", got.form)
	}

	// sameEveryRead: every body read of the request, the stage's and the
	// handler's, returned the stage's first read, without error.
	sameEveryRead := func(t *testing.T, got multipartRead) {
		t.Helper()

		require.NoError(t, got.stageErr)
		require.Len(t, got.again, multipartBodyReads)

		for i := range got.again {
			require.NoError(t, got.againErr[i], "body read %d", i+2)
			assert.Equal(t, got.stage, got.again[i], "body read %d", i+2)
		}

		assert.Equal(t, got.stage, got.handler, "the handler's c.Body()")
	}

	// unrebuildable: every body read is refused with no body; a field the form
	// carries is answered as the net/http adapter answers it for the same
	// bytes, and a field it does not carry from the query.
	unrebuildable := func(t *testing.T, wire string, got multipartRead) {
		t.Helper()

		require.Error(t, got.stageErr, "Body answered %q", got.stage)
		assert.Contains(t, got.stageErr.Error(), "fibersec: read body")
		assert.Empty(t, got.stage, "no body is returned, and never error text")

		for i := range got.again {
			assert.Error(t, got.againErr[i], "body read %d", i+2)
			assert.Empty(t, got.again[i], "body read %d", i+2)
		}

		assert.Equal(t, netHTTPFormValue(t, wire, "f"), got.form, "f, as the net/http adapter reads it")
		assert.Equal(t, netHTTPFormValue(t, wire, "g"), got.formG, "g, as the net/http adapter reads it")
		assert.Equal(t, "q", got.formG, "a field the posted form lacks is answered from the query")
	}

	const formCap = 32 << 20

	// A form whose one field f is "--BNDx", which fasthttp holds but cannot
	// rebuild, and a file part that takes it past the cap.
	heldOverCap := multipartFieldAndFile("--BNDx", formCap+1<<20)

	// A form of exactly cap+1000 bytes as sent, whose 4 KiB preamble fasthttp's
	// rebuild drops, so the rebuild is under the cap while the wire is over it.
	rebuiltUnderCap := multipartPadded("body", 4096, formCap+1000)

	// A form of exactly the cap as sent, whose terse part headers fasthttp's
	// rebuild writes out longer, so the rebuild is over the cap while the wire
	// is not.
	atCapRebuiltOver := multipartTerse("body", formCap)

	// sameAsNetHTTP: the form is within the cap as sent, so the field is
	// answered from it, as net/http answers the same bytes.
	sameAsNetHTTP := func(t *testing.T, wire string, got multipartRead) {
		t.Helper()

		assert.Equal(t, "body", netHTTPFormValue(t, wire, "f"), "the oracle reads the posted form")
		assert.Equal(t, netHTTPFormValue(t, wire, "f"), got.form, "f, as the net/http adapter reads it")
	}

	// The longest held multipart body a form read parses whatever length was
	// declared: the cap plus an allowance of 2 MiB for fasthttp's rebuild.
	const heldCeiling = formCap + 2<<20

	cases := []testCase{
		{
			name:  "a small multipart body behind a declared length over the cap gives no form",
			order: formThenBody, target: "/?f=fromquery", payload: multipartOneField("small"),
			replaceBody: multipartOneField("body"), staleLength: formCap + 1, assert: overCap,
		},
		{
			name:  "a held URL-encoded body behind a declared length over 10 MiB gives no form",
			order: formThenBody, target: "/?f=fromquery", payload: "f=small", urlEncoded: true,
			replaceBody: "f=body", staleLength: 10<<20 + 1, assert: overCap,
		},
		{
			name:  "a body swapped in past cap and allowance behind a small length gives no form",
			order: formThenBody, target: "/?f=fromquery", payload: multipartOneField("small"),
			replaceBody: multipartSized("body", heldCeiling+1), assert: overCap,
		},
		{
			name:  "a body swapped in at the cap and allowance, behind a small length, is read",
			order: formThenBody, target: "/?f=fromquery", payload: multipartOneField("small"),
			replaceBody: multipartSized("body", heldCeiling),
			assert: func(t *testing.T, _ string, got multipartRead) {
				assert.Equal(t, "body", got.form)
			},
		},
		{
			name:  "a body swapped in under the cap answers its posted field",
			order: formThenBody, target: "/?f=fromquery", payload: multipartOneField("small"),
			replaceBody: multipartOneField("swapped"),
			assert: func(t *testing.T, _ string, got multipartRead) {
				assert.Equal(t, "swapped", got.form)
				require.NoError(t, got.stageErr)
				assert.Equal(t, multipartOneField("swapped"), got.stage, "Body reads it")
			},
		},
		{
			name: "setting off measures a form at the cap as sent, though fasthttp's rebuild is over it", bodyLimit: 64 << 20,
			order: formThenBody, target: "/?f=fromquery", payload: atCapRebuiltOver, assert: sameAsNetHTTP,
		},
		{
			name: "setting on keeps the bytes as sent", disablePreParse: true, target: "/", payload: multipartPayload,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				assert.Equal(t, multipartPayload, got.stage)
				sameEveryRead(t, got)
			},
		},
		{
			name: "setting off reads the rebuilt body", target: "/", payload: multipartPayload,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				assert.NotEqual(t, multipartPayload, got.stage, "fasthttp no longer rebuilds the body: the documented case has changed")
				assert.NotContains(t, got.stage, "preamble")
				assert.NotContains(t, got.stage, "epilogue")
				assert.NotContains(t, got.stage, "X-Extra")
				assert.Contains(t, got.stage, "Content-Disposition: form-data; name=\"f\"")
				assert.Contains(t, got.stage, "v1")
				sameEveryRead(t, got)
				assert.Equal(t, []string{"v1"}, got.handlerF, "the handler's form, the one fasthttp held")
			},
		},
		{
			name: "setting off answers a field from the rebuilt form before the query", order: bodyThenForm,
			target: "/?f=fromquery", payload: multipartPayload,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				assert.Equal(t, "v1", got.form)
			},
		},
		{
			name: "setting off keeps one rebuild of a form with eight fields, body reads only", target: "/",
			payload: multipartEightFields,
			assert: func(t *testing.T, _ string, got multipartRead) {
				sameEveryRead(t, got)
				assert.Equal(t, []string{"1"}, got.handlerF, "the handler's form, the one fasthttp held")
			},
		},
		{
			name: "setting off keeps one rebuild of a form with eight fields, body first", order: bodyThenForm,
			target: "/?f=fromquery&g=q", payload: multipartEightFields,
			assert: func(t *testing.T, _ string, got multipartRead) {
				sameEveryRead(t, got)
				assert.Equal(t, "1", got.form)
				assert.Equal(t, "q", got.formG)
			},
		},
		{
			name: "setting off keeps one rebuild of a form with eight fields, form first", order: formThenBody,
			target: "/?f=fromquery&g=q", payload: multipartEightFields,
			assert: func(t *testing.T, _ string, got multipartRead) {
				sameEveryRead(t, got)
				assert.Equal(t, "1", got.form)
				assert.Equal(t, "q", got.formG)
			},
		},
		{
			name:  "setting off keeps one rebuild of a form with eight fields after a refused read",
			order: refusedThenForm, target: "/?f=fromquery&g=q", payload: multipartEightFields,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.ErrorIs(t, got.refusedErr, httpsec.ErrRequestTooLarge)
				sameEveryRead(t, got)
				assert.Equal(t, "1", got.form)
				assert.Equal(t, "q", got.formG)
			},
		},
		{
			name:  "setting on reads the bytes as sent after a refused read",
			order: refusedThenForm, disablePreParse: true, target: "/?f=fromquery&g=q",
			payload: multipartEightFields,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.ErrorIs(t, got.refusedErr, httpsec.ErrRequestTooLarge)
				require.NoError(t, got.stageErr)
				assert.Equal(t, multipartEightFields, got.stage)
				sameEveryRead(t, got)
				assert.Equal(t, "1", got.form)
				assert.Equal(t, "q", got.formG)
			},
		},
		{
			name: "setting off keeps the form fasthttp held, body first", order: bodyThenForm, target: "/",
			payload: multipartWithFile,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				sameEveryRead(t, got)
				require.NotNil(t, got.heldForm, "a middleware ahead of the chain gets fasthttp's parsed form")
				assert.Same(t, got.heldForm, got.handlerForm, "the handler's form is the one fasthttp held, not a new parse")
			},
		},
		{
			name: "setting off keeps the form fasthttp held, form first", order: formThenBody, target: "/",
			payload: multipartWithFile,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				sameEveryRead(t, got)
				require.NotNil(t, got.heldForm)
				assert.Same(t, got.heldForm, got.handlerForm)
			},
		},
		{
			name: "setting off leaves a file part on disk readable by the handler", target: "/",
			payload: multipartWithFile,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				require.NoError(t, got.handlerFileErr)
				assert.Equal(t, multipartFileBody, got.handlerFile, "the file the handler reads is the bytes sent")
				assert.Equal(t, []string{"v1"}, got.handlerF)
			},
		},
		{
			name: "setting on reads a file part from the bytes as sent", disablePreParse: true, target: "/",
			payload: multipartWithFile,
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				assert.Equal(t, multipartWithFile, got.stage)
				require.NoError(t, got.handlerFileErr)
				assert.Equal(t, multipartFileBody, got.handlerFile)
			},
		},
		{
			name: "setting off refuses a body whose value starts with the boundary, body first", order: bodyThenForm,
			target: "/?f=fromquery&g=q", payload: multipartOneField("--BNDx"), assert: unrebuildable,
		},
		{
			name: "setting off refuses a body whose value starts with the boundary, form first", order: formThenBody,
			target: "/?f=fromquery&g=q", payload: multipartOneField("--BNDx"), assert: unrebuildable,
		},
		{
			name:  "setting off refuses a body whose value holds the boundary after a line feed, body first",
			order: bodyThenForm, target: "/?f=fromquery&g=q", payload: multipartOneField("a\n--BNDb"),
			assert: unrebuildable,
		},
		{
			name:  "setting off refuses a body whose value holds the boundary after a line feed, form first",
			order: formThenBody, target: "/?f=fromquery&g=q", payload: multipartOneField("a\n--BNDb"),
			assert: unrebuildable,
		},
		{
			name: "setting off answers a held form over the cap from the query", bodyLimit: 64 << 20,
			order: formThenBody, target: "/?f=fromquery", payload: heldOverCap, assert: overCap,
		},
		{
			name: "setting off measures the cap on the bytes as sent, not on fasthttp's rebuild", bodyLimit: 64 << 20,
			order: formThenBody, target: "/?f=fromquery", payload: rebuiltUnderCap, assert: overCap,
		},
		{
			name: "setting on keeps a value that starts with the boundary", disablePreParse: true, order: bodyThenForm,
			target: "/?f=fromquery", payload: multipartOneField("--BNDx"),
			assert: func(t *testing.T, _ string, got multipartRead) {
				require.NoError(t, got.stageErr)
				assert.Equal(t, multipartOneField("--BNDx"), got.stage)
				assert.Equal(t, "--BNDx", got.form)
				sameEveryRead(t, got)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			wire := multipartWire(tc.target, tc.payload)
			if tc.urlEncoded {
				wire = urlEncodedWire(tc.payload)
			}

			got := serveMultipart(t, tc.disablePreParse, tc.bodyLimit, tc.order, wire,
				tc.replaceBody, tc.staleLength)
			tc.assert(t, wire, got)
		})
	}
}

// TestBodyRead_RefusesBeforeCopying pins that Body compares a body held as
// bytes with the caller's limit before it copies anything: a 4 MiB POST to an
// endpoint that reads 4 KiB, the login endpoint's read, is refused with
// ErrRequestTooLarge for far less than the body's size. Each row holds the
// body as bytes a different way, and a later read within the limit still
// returns the whole body.
//
// The allocation count is the process's own, so this test and its rows do not
// run in parallel: a parallel test's allocations would be counted here too.
func TestBodyRead_RefusesBeforeCopying(t *testing.T) {
	const (
		size  = 4 << 20
		limit = 4 << 10
		reads = 8
		// ceiling is far below one copy of the body, and above the few small
		// allocations a refusal makes.
		ceiling = 64 << 10
	)

	type refusal struct {
		perRead uint64
		errs    []error
		later   []byte
		laterOK error
	}

	type testCase struct {
		name string
		// limit is the refused reads' limit; zero is 4 KiB.
		limit int64
		// hold sets the request's body up and returns the bytes it holds.
		hold   func(t *testing.T, r httpsec.Request, req *fasthttp.Request) []byte
		assert func(t *testing.T, want []byte, got refusal)
	}

	plain := bytes.Repeat([]byte("x"), size)
	form := []byte(multipartFieldAndFile("v", size))

	holdPlain := func(_ *testing.T, _ httpsec.Request, req *fasthttp.Request) []byte {
		req.SetBody(plain)

		return plain
	}

	holdForm := func(_ *testing.T, _ httpsec.Request, req *fasthttp.Request) []byte {
		req.Header.SetContentType("multipart/form-data; boundary=BND")
		req.SetBody(form)

		return form
	}

	refusedWithoutCopy := func(t *testing.T, want []byte, got refusal) {
		t.Helper()

		for i, err := range got.errs {
			assert.ErrorIs(t, err, httpsec.ErrRequestTooLarge, "read %d", i)
		}

		assert.Less(t, got.perRead, uint64(ceiling),
			"a refused read allocated %d bytes for a %d byte body", got.perRead, len(want))
		require.NoError(t, got.laterOK, "a read within the limit after the refusals")
		assert.True(t, bytes.Equal(want, got.later), "a later read returns the whole body")
	}

	cases := []testCase{
		{name: "plain body", hold: holdPlain, assert: refusedWithoutCopy},
		{
			// Refused by the copy's own check, before the length check after it.
			name: "plain body one byte over the limit", limit: size - 1,
			hold: holdPlain, assert: refusedWithoutCopy,
		},
		{
			name:  "multipart body held as bytes, one byte over the limit, not yet kept",
			limit: int64(len(form)) - 1, hold: holdForm, assert: refusedWithoutCopy,
		},
		{
			name: "multipart body already kept",
			hold: func(t *testing.T, r httpsec.Request, req *fasthttp.Request) []byte {
				t.Helper()

				req.Header.SetContentType("multipart/form-data; boundary=BND")
				req.SetBody(form)

				kept, err := r.Body(1 << 30)
				require.NoError(t, err)

				return kept
			},
			assert: refusedWithoutCopy,
		},
		{
			// How a multipart body sent with DisablePreParseMultipartForm, sent
			// chunked, or set by a middleware is held: bytes, no parsed form.
			name:   "multipart body held as bytes, not yet kept",
			hold:   holdForm,
			assert: refusedWithoutCopy,
		},
		{
			name: "multipart body set raw, not yet kept",
			hold: func(_ *testing.T, _ httpsec.Request, req *fasthttp.Request) []byte {
				req.Header.SetContentType("multipart/form-data; boundary=BND")
				req.SetBodyRaw(form)

				return form
			},
			assert: refusedWithoutCopy,
		},
		{
			name: "streamed body already buffered",
			hold: func(t *testing.T, r httpsec.Request, req *fasthttp.Request) []byte {
				t.Helper()

				req.SetBodyStream(bytes.NewReader(plain), len(plain))

				buffered, err := r.Body(1 << 30)
				require.NoError(t, err)

				return buffered
			},
			assert: refusedWithoutCopy,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := fiber.New()
			rctx := new(fasthttp.RequestCtx)
			rctx.Request.Header.SetMethod(http.MethodPost)
			rctx.Request.SetRequestURI("/")

			c := app.AcquireCtx(rctx)
			defer app.ReleaseCtx(c)

			r := fibersec.NewRequest(c)
			want := tc.hold(t, r, &rctx.Request)

			var (
				got           refusal
				before, after runtime.MemStats
			)

			runtime.GC()
			runtime.ReadMemStats(&before)

			refuseAt := int64(limit)
			if tc.limit != 0 {
				refuseAt = tc.limit
			}

			for range reads {
				_, err := r.Body(refuseAt)
				got.errs = append(got.errs, err)
			}

			runtime.ReadMemStats(&after)
			got.perRead = (after.TotalAlloc - before.TotalAlloc) / reads
			got.later, got.laterOK = r.Body(size + 1<<20)

			tc.assert(t, want, got)
		})
	}
}

// writeCount counts the writes made to it.
type writeCount int

func (w *writeCount) Write(b []byte) (int, error) {
	*w++

	return len(b), nil
}

// TestBodyRead_PresizeFollowsBodyNotDeclaredLength pins that the buffer a
// multipart body is kept in is sized from a declared length no larger than the
// smaller of 64 MiB and BodyLimit, so a stale or forged Content-Length cannot
// make a read allocate more than the body can hold. A middleware ahead of the
// chain that replaces the body leaves the declared length as it was; a request
// declaring 1 GiB cannot be sent without sending 1 GiB, so the stale length is
// set on the request directly.
//
// The allocation count is the process's own, so this test and its rows do not
// run in parallel.
func TestBodyRead_PresizeFollowsBodyNotDeclaredLength(t *testing.T) {
	const declared = 1 << 30

	type testCase struct {
		name      string
		bodyLimit int
		// rebuild parses the form as fasthttp's server does on arrival, which
		// leaves it with a form and no body bytes, so a body read rebuilds it
		// and sizes the buffer from the declared length. Otherwise the body is
		// held as bytes, set with SetBody, and measured.
		rebuild bool
		assert  func(t *testing.T, want []byte, body []byte, err error, alloc uint64)
	}

	form := []byte(multipartOneField("small"))

	// within: the read returns the body, allocating at most twice bound, plus
	// slack for the read's small allocations. bytes.Buffer.Grow can allocate a
	// buffer of the size asked twice (it does under the race detector), and
	// twice the bound is still far below a buffer sized from the declared
	// length.
	within := func(bound uint64) func(*testing.T, []byte, []byte, error, uint64) {
		ceiling := 2*bound + 64<<10

		return func(t *testing.T, want, body []byte, err error, alloc uint64) {
			t.Helper()

			require.NoError(t, err)
			assert.Equal(t, want, body)
			assert.LessOrEqual(t, alloc, ceiling,
				"a %d byte body behind a declared length of %d allocated %d bytes",
				len(want), declared, alloc)
		}
	}

	cases := []testCase{
		{
			name:      "a held body is sized from its own length, not the declared one",
			bodyLimit: math.MaxInt,
			assert:    within(uint64(len(form))),
		},
		{
			name:      "a rebuild at a limit at the largest integer is bounded by 64 MiB",
			bodyLimit: math.MaxInt,
			rebuild:   true,
			assert:    within(64 << 20),
		},
		{
			name:      "a rebuild at a limit under 64 MiB is bounded by the limit",
			bodyLimit: 1 << 20,
			rebuild:   true,
			assert:    within(1 << 20),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := fiber.New(fiber.Config{BodyLimit: tc.bodyLimit})
			require.Equal(t, tc.bodyLimit, app.Config().BodyLimit)

			rctx := new(fasthttp.RequestCtx)
			if tc.rebuild {
				wire := multipartWire("/", string(form))
				require.NoError(t, rctx.Request.Read(bufio.NewReader(strings.NewReader(wire))))

				// A form held with no body bytes is written in several writes,
				// a body held as bytes in one.
				var writes writeCount
				require.NoError(t, rctx.Request.BodyWriteTo(&writes))
				require.Greater(t, int(writes), 1, "this row needs a form held with no body bytes")
			} else {
				rctx.Request.Header.SetMethod(http.MethodPost)
				rctx.Request.SetRequestURI("/")
				rctx.Request.Header.SetContentType("multipart/form-data; boundary=BND")
				rctx.Request.SetBody(form)
			}

			rctx.Request.Header.SetContentLength(declared)
			require.Equal(t, declared, rctx.Request.Header.ContentLength())

			c := app.AcquireCtx(rctx)
			defer app.ReleaseCtx(c)

			r := fibersec.NewRequest(c)

			var before, after runtime.MemStats

			runtime.GC()
			runtime.ReadMemStats(&before)

			body, err := r.Body(1 << 30)

			runtime.ReadMemStats(&after)

			tc.assert(t, form, body, err, after.TotalAlloc-before.TotalAlloc)
		})
	}
}
