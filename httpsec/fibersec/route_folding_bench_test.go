package fibersec_test

import (
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// foldingRequestFor returns fibersec's request over a context of app whose
// request line targets path, and releases the context when the test ends.
func foldingRequestFor(tb testing.TB, app *fiber.App, path string) httpsec.Request {
	tb.Helper()

	rctx := new(fasthttp.RequestCtx)
	rctx.Request.SetRequestURI(path)

	c := app.AcquireCtx(rctx)
	tb.Cleanup(func() { app.ReleaseCtx(c) })

	return fibersec.NewRequest(c)
}

// BenchmarkRequest_FoldsRoutes measures what a path matcher pays to learn the
// folding of fibersec's request, and a folded exact match on a path with no
// trailing slash and on one with a literal trailing slash, where the matcher
// also reads EscapedPath.
func BenchmarkRequest_FoldsRoutes(b *testing.B) {
	app := fiber.New()
	exact := httpsec.RequestWithPath("/api/v1/orders/42")

	b.Run("folds-routes", func(b *testing.B) {
		rf, ok := foldingRequestFor(b, app, "/API/V1/Orders/42").(httpsec.RouteFolding)
		if !ok {
			b.Fatal("fibersec's request does not declare RouteFolding")
		}

		b.ReportAllocs()

		var fold httpsec.RouteFold

		for b.Loop() {
			fold = rf.FoldsRoutes()
		}

		if !fold.Case || !fold.TrailingSlash || fold.DecodedPath {
			b.Fatalf("fiber's defaults declared %+v", fold)
		}
	})

	for _, target := range []struct{ name, path string }{
		{name: "match-no-trailing-slash", path: "/API/V1/Orders/42"},
		{name: "match-trailing-slash", path: "/API/V1/Orders/42/"},
	} {
		b.Run(target.name, func(b *testing.B) {
			req := foldingRequestFor(b, app, target.path)

			b.ReportAllocs()

			var got bool

			for b.Loop() {
				got = exact(req)
			}

			if !got {
				b.Fatalf("the folded exact matcher did not match %q", target.path)
			}
		})
	}
}

// TestRequest_FoldsRoutesAllocatesNothing pins that reading fibersec's
// declared folding costs no allocation: the matchers ask for it on every call.
// It is not parallel, because testing.AllocsPerRun refuses to run in a parallel
// test.
func TestRequest_FoldsRoutesAllocatesNothing(t *testing.T) {
	rf, ok := foldingRequestFor(t, fiber.New(), "/x").(httpsec.RouteFolding)
	if !ok {
		t.Fatal("fibersec's request does not declare RouteFolding")
	}

	allocs := testing.AllocsPerRun(100, func() { _ = rf.FoldsRoutes() })

	if allocs != 0 {
		t.Fatalf("FoldsRoutes allocated %v times per call, want 0", allocs)
	}
}
