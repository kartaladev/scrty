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

// headerReadRequest is the wire form of a typical GET: 15 header lines, a
// User-Agent and a Cookie line of 5 cookies among them, and, when trailer is
// set, a Trailer line announcing a trailer section.
func headerReadRequest(trailer bool) []byte {
	var b strings.Builder

	b.WriteString("GET /reports?page=2 HTTP/1.1\r\nHost: app.example.com\r\nUser-Agent: bench-agent/1.0\r\n")

	for i := range 12 {
		b.WriteString("X-Header-" + strconv.Itoa(i) + ": value-" + strconv.Itoa(i) + "-" + strings.Repeat("h", 24) + "\r\n")
	}

	if trailer {
		b.WriteString("Trailer: X-Trail\r\n")
	}

	b.WriteString("Cookie: ")

	for i := range 5 {
		if i > 0 {
			b.WriteString("; ")
		}

		b.WriteString("c" + strconv.Itoa(i) + "=" + strings.Repeat("v", 32))
	}

	b.WriteString("\r\n\r\n")

	return []byte(b.String())
}

// BenchmarkHeaderRead measures Request.Header reading User-Agent, as the chain
// does on every request, on each of its paths: fiber's keyed lookup on an app
// that normalizes names, and the walk over a pooled header copy on an app with
// DisableHeaderNormalizing and on a request announcing a trailer section.
//
// Every iteration starts from a request no read has touched, by parsing the
// header again from its wire bytes, because fiber's own walk parses the
// request's cookies in place and would otherwise pay that only once. The
// parse-only variant is that parse alone, to be subtracted from the others;
// fiber-get is fiber's own Get on the same request, the read Header replaces.
func BenchmarkHeaderRead(b *testing.B) {
	cases := []struct {
		name     string
		keepCase bool
		trailer  bool
	}{
		{name: "keyed"},
		{name: "copy-keep-case", keepCase: true},
		{name: "copy-trailer", trailer: true},
	}

	for _, bc := range cases {
		app := fiber.New(fiber.Config{DisableHeaderNormalizing: bc.keepCase})
		raw := headerReadRequest(bc.trailer)

		for _, variant := range []string{"parse-only", "read", "fiber-get"} {
			b.Run(bc.name+"/"+variant, func(b *testing.B) {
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

					if bc.keepCase {
						// Reset turns normalizing back on.
						rctx.Request.Header.DisableNormalizing()
					}

					if err := rctx.Request.Header.Read(br); err != nil {
						b.Fatal(err)
					}

					var v string

					switch variant {
					case "read":
						v = r.Header("User-Agent")
					case "fiber-get":
						v = c.Get("User-Agent")
					default:
						continue
					}

					if v != "bench-agent/1.0" {
						b.Fatalf("User-Agent read %q", v)
					}
				}
			})
		}
	}
}
