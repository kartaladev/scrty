package fibersec_test

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// cookieReadRequest is the wire form of a GET with headers header lines in all,
// Host and Cookie among them, whose one Cookie line, sent under the header name
// cookieHeader, carries cookies cookies. With no cookies it sends no Cookie line,
// and headers-1 lines in all.
func cookieReadRequest(headers, cookies int, cookieHeader string) []byte {
	var b strings.Builder

	b.WriteString("GET /reports?page=2 HTTP/1.1\r\nHost: app.example.com\r\n")

	for i := range headers - 2 {
		b.WriteString("X-Header-" + strconv.Itoa(i) + ": value-" + strconv.Itoa(i) + "-" + strings.Repeat("h", 24) + "\r\n")
	}

	if cookies == 0 {
		b.WriteString("\r\n")

		return []byte(b.String())
	}

	b.WriteString(cookieHeader + ": ")

	for i := range cookies {
		if i > 0 {
			b.WriteString("; ")
		}

		b.WriteString("c" + strconv.Itoa(i) + "=" + strings.Repeat("v", 32))
	}

	b.WriteString("\r\n\r\n")

	return []byte(b.String())
}

// BenchmarkCookieRead measures Request.Cookie on the requests the design
// measured. Every iteration starts from a request no read has touched, by
// parsing the header again from its wire bytes, so a read that did parse the
// request's cookies in place could not hide that cost behind a header already
// parsed. The parse-only variant is that parse alone, to be subtracted from the
// read variant's.
//
// The no-header and lower-case cases take the read's fallback, a pooled copy of
// the header whose cookies are collected: the first sends no Cookie line, the
// second sends its line as "cookie" on a header that keeps names as sent, as
// fiber's DisableHeaderNormalizing does.
func BenchmarkCookieRead(b *testing.B) {
	cases := []struct {
		name    string
		headers int
		cookies int
		// cookieHeader is the name the Cookie line is sent under, "Cookie" when empty.
		cookieHeader string
		read         []string
	}{
		{name: "typical", headers: 15, cookies: 5, read: []string{"c3"}},
		{name: "heavy", headers: 40, cookies: 30, read: []string{"c7", "c22"}},
		{name: "absent", headers: 15, cookies: 5, read: []string{"missing"}},
		{name: "no-header", headers: 15, cookies: 0, read: []string{"missing"}},
		{name: "lower-case", headers: 15, cookies: 5, cookieHeader: "cookie", read: []string{"c3"}},
	}

	app := fiber.New()

	for _, bc := range cases {
		cookieHeader := bc.cookieHeader
		if cookieHeader == "" {
			cookieHeader = fiber.HeaderCookie
		}

		keepCase := cookieHeader != fiber.HeaderCookie
		raw := cookieReadRequest(bc.headers, bc.cookies, cookieHeader)

		for _, variant := range []struct {
			name string
			read bool
		}{{"parse-only", false}, {"read", true}} {
			b.Run(bc.name+"/"+variant.name, func(b *testing.B) {
				rctx := new(fasthttp.RequestCtx)
				c := app.AcquireCtx(rctx)
				defer app.ReleaseCtx(c)

				r := fibersec.NewRequest(c)
				src := bytes.NewReader(raw)
				br := bufio.NewReaderSize(src, 16<<10)

				b.ReportAllocs()

				for b.Loop() {
					src.Reset(raw)
					br.Reset(src)
					rctx.Request.Header.Reset()

					if keepCase {
						// Reset turns normalizing back on.
						rctx.Request.Header.DisableNormalizing()
					}

					if err := rctx.Request.Header.Read(br); err != nil {
						b.Fatal(err)
					}

					if !variant.read {
						continue
					}

					for _, name := range bc.read {
						v, ok := r.Cookie(name)
						if ok == (name == "missing") || (ok && len(v) != 32) {
							b.Fatalf("Cookie(%q) = %q, %v", name, v, ok)
						}
					}
				}
			})
		}
	}
}
