package fibersec_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/httpsec/fibersec"
)

// foldReport is what one request's chain saw when it asked the request for its
// route folding.
type foldReport struct {
	declared bool
	fold     httpsec.RouteFold
}

// foldProbe is a chain whose interceptor records, per request id, the folding
// the request declares as the chain sees it.
type foldProbe struct {
	mu      sync.Mutex
	reports map[string]foldReport
}

func (p *foldProbe) chain(t *testing.T) *httpsec.Chain {
	t.Helper()

	p.reports = map[string]foldReport{}

	probe := httpsec.InterceptorFunc(func(ex *httpsec.Exchange, next httpsec.Next) error {
		var rep foldReport

		if rf, ok := ex.Request.(httpsec.RouteFolding); ok {
			rep.declared = true
			rep.fold = rf.FoldsRoutes()
		}

		p.mu.Lock()
		p.reports[strings.Clone(ex.Request.Query("id"))] = rep
		p.mu.Unlock()

		return next(ex)
	})

	return newChain(t, httpsec.RegisterInterceptor(probe, httpsec.OrderBearerToken))
}

func (p *foldProbe) report(id string) foldReport {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.reports[id]
}

// Reports the two apps the tests run requests on: fiber's defaults fold both
// ways, and an app with both strict settings folds nothing.
var (
	foldsBoth    = foldReport{declared: true, fold: httpsec.RouteFold{Case: true, TrailingSlash: true}}
	foldsNothing = foldReport{declared: true}
)

func appWith(cfg fiber.Config, mw fiber.Handler) *fiber.App {
	app := fiber.New(cfg)
	app.Use(mw)
	app.Get("/*", func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })

	return app
}

func call(t *testing.T, app *fiber.App, id string) {
	t.Helper()

	res := serve(t, app, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x?id="+id, nil))
	require.Equal(t, http.StatusNoContent, res.status)
}

// callStatus sends one request and returns its status. It takes no testing.T,
// so goroutines can use it: they report through the return value and the test
// goroutine asserts.
func callStatus(ctx context.Context, app *fiber.App, id string) (int, error) {
	res, err := app.Test(httptest.NewRequestWithContext(ctx, http.MethodGet, "/x?id="+id, nil))
	if err != nil {
		return 0, err
	}

	defer func() { _ = res.Body.Close() }()

	if _, err := io.Copy(io.Discard, res.Body); err != nil {
		return 0, err
	}

	return res.StatusCode, nil
}

type callResult struct {
	status int
	err    error
}

func TestRequest_FoldsRoutesFollowsServingApp(t *testing.T) {
	t.Run("the settings of the serving app", func(t *testing.T) {
		type testCase struct {
			name   string
			cfg    fiber.Config
			assert func(t *testing.T, got foldReport)
		}

		declares := func(want httpsec.RouteFold) func(t *testing.T, got foldReport) {
			return func(t *testing.T, got foldReport) {
				require.True(t, got.declared, "the request must implement httpsec.RouteFolding")
				assert.Equal(t, want, got.fold)
			}
		}

		cases := []testCase{
			{name: "defaults fold both", cfg: fiber.Config{}, assert: declares(httpsec.RouteFold{Case: true, TrailingSlash: true})},
			{name: "case sensitive folds slashes only", cfg: fiber.Config{CaseSensitive: true}, assert: declares(httpsec.RouteFold{TrailingSlash: true})},
			{name: "strict routing folds case only", cfg: fiber.Config{StrictRouting: true}, assert: declares(httpsec.RouteFold{Case: true})},
			{name: "both strict folds nothing", cfg: fiber.Config{CaseSensitive: true, StrictRouting: true}, assert: declares(httpsec.RouteFold{})},
			{name: "unescape path routes on the decoded path", cfg: fiber.Config{UnescapePath: true}, assert: declares(httpsec.RouteFold{Case: true, TrailingSlash: true, DecodedPath: true})},
			{name: "unescape path under strict settings", cfg: fiber.Config{CaseSensitive: true, StrictRouting: true, UnescapePath: true}, assert: declares(httpsec.RouteFold{DecodedPath: true})},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var p foldProbe

				app := appWith(tc.cfg, fibersec.Middleware(p.chain(t)))
				call(t, app, "r")
				tc.assert(t, p.report("r"))
			})
		}
	})

	t.Run("one middleware on two apps reports each app's own settings", func(t *testing.T) {
		var p foldProbe

		mw := fibersec.Middleware(p.chain(t))
		lax := appWith(fiber.Config{}, mw)
		strict := appWith(fiber.Config{CaseSensitive: true, StrictRouting: true}, mw)

		call(t, lax, "lax")
		call(t, strict, "strict")

		assert.Equal(t, foldsBoth, p.report("lax"))
		assert.Equal(t, foldsNothing, p.report("strict"))
	})

	t.Run("a mounted sub-app follows the app serving the request", func(t *testing.T) {
		var p foldProbe

		sub := fiber.New(fiber.Config{CaseSensitive: true})
		sub.Use(fibersec.Middleware(p.chain(t)))
		sub.Get("/*", func(c fiber.Ctx) error { return c.SendStatus(http.StatusNoContent) })

		parent := fiber.New()
		parent.Use("/sub", sub)

		res := serve(t, parent, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/sub/x?id=m", nil))
		require.Equal(t, http.StatusNoContent, res.status)

		assert.Equal(t, foldsBoth, p.report("m"))
	})

	t.Run("concurrent requests on two apps keep their own answers", func(t *testing.T) {
		var p foldProbe

		mw := fibersec.Middleware(p.chain(t))
		lax := appWith(fiber.Config{}, mw)
		strict := appWith(fiber.Config{CaseSensitive: true, StrictRouting: true}, mw)

		const n = 20

		laxID := func(i int) string { return fmt.Sprintf("lax%d", i) }
		strictID := func(i int) string { return fmt.Sprintf("strict%d", i) }

		var (
			wg           sync.WaitGroup
			laxResults   = make([]callResult, n)
			strictResult = make([]callResult, n)
		)

		for i := range n {
			wg.Add(2)

			go func() {
				defer wg.Done()

				laxResults[i].status, laxResults[i].err = callStatus(t.Context(), lax, laxID(i))
			}()

			go func() {
				defer wg.Done()

				strictResult[i].status, strictResult[i].err = callStatus(t.Context(), strict, strictID(i))
			}()
		}

		wg.Wait()

		for i := range n {
			require.NoError(t, laxResults[i].err, "lax request %d", i)
			require.Equal(t, http.StatusNoContent, laxResults[i].status, "lax request %d", i)
			require.NoError(t, strictResult[i].err, "strict request %d", i)
			require.Equal(t, http.StatusNoContent, strictResult[i].status, "strict request %d", i)
		}

		for i := range n {
			assert.Equal(t, foldsBoth, p.report(laxID(i)))
			assert.Equal(t, foldsNothing, p.report(strictID(i)))
		}
	})
}

// TestFiber_EncodedTrailingSlashIsNotFolded pins that an exact permit selects
// only what fiber routes to the permitted route. fiber folds a trailing slash
// written literally, and keeps an encoded one ("%2F") inside the last segment,
// so "/public%2F" routes to "/:doc", and the permit for "/public" must not
// select it. Targets are sent as written over a real connection.
func TestFiber_EncodedTrailingSlashIsNotFolded(t *testing.T) {
	t.Parallel()

	rules := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithPath("/public"), Require: authorize.PermitAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.DenyAll()},
	}

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, r rawTargetResult)
	}

	public := func(t *testing.T, r rawTargetResult) {
		t.Helper()
		assert.Equal(t, http.StatusOK, r.status)
		assert.Equal(t, "public", r.body)
		assert.False(t, r.reached, "the /:doc handler ran")
	}
	refused := func(t *testing.T, r rawTargetResult) {
		t.Helper()
		assert.Equal(t, http.StatusForbidden, r.status, "the /public permit selected a request fiber routes to /:doc")
		assert.False(t, r.reached, "the /:doc handler ran (body %q)", r.body)
	}

	cases := []testCase{
		{name: "control: the permitted path", target: "/public", assert: public},
		{name: "control: a literal trailing slash folds to the permitted route", target: "/public/", assert: public},
		{name: "encoded trailing slash", target: "/public%2F", assert: refused},
		{name: "lower-case encoded trailing slash", target: "/public%2f", assert: refused},
		// Decoded, this holds an empty segment, which the chain refuses before
		// any rule reads it.
		{name: "literal slash after an encoded one", target: "/public%2F/", assert: badRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), rules...))

			var reached atomic.Bool

			app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
			app.Use(fibersec.Middleware(chain))
			app.Get("/public", func(c fiber.Ctx) error { return c.SendString("public") })
			app.Get("/:doc", func(c fiber.Ctx) error { reached.Store(true); return c.SendString("doc " + c.Params("doc")) })

			tc.assert(t, sendRawTarget(t, app, &reached, http.MethodGet, tc.target, ""))
		})
	}
}

// TestFiber_UnescapePathFoldsEncodedTrailingSlash pins that a deny on an exact
// path selects every request fiber routes to it when the app sets
// UnescapePath. fiber then decodes the path before it trims trailing slashes,
// so "/admin%2F" is routed to "/admin", and the deny must select it. Targets
// are sent as written over a real connection.
func TestFiber_UnescapePathFoldsEncodedTrailingSlash(t *testing.T) {
	t.Parallel()

	rules := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithPath("/admin"), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, r rawTargetResult)
	}

	denied := func(t *testing.T, r rawTargetResult) {
		t.Helper()
		assert.False(t, r.reached, "the /admin handler ran (status %d)", r.status)
		assert.Equal(t, http.StatusForbidden, r.status, "the /admin deny did not select a request fiber routes to /admin")
	}

	cases := []testCase{
		{name: "control: the denied path", target: "/admin", assert: denied},
		{name: "control: a literal trailing slash", target: "/admin/", assert: denied},
		{name: "encoded trailing slash", target: "/admin%2F", assert: denied},
		{name: "lower-case encoded trailing slash", target: "/admin%2f", assert: denied},
		{name: "encoded trailing slash in capitals", target: "/ADMIN%2F", assert: denied},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), rules...))

			var reached atomic.Bool

			app := fiber.New(fiber.Config{UnescapePath: true, ErrorHandler: fibersec.ErrorHandler})
			app.Use(fibersec.Middleware(chain))
			app.Get("/admin", func(c fiber.Ctx) error { reached.Store(true); return c.SendString("admin") })

			tc.assert(t, sendRawTarget(t, app, &reached, http.MethodGet, tc.target, ""))
		})
	}
}

// TestFiber_StarPatternFoldsEncodedTrailingSlash pins that a deny on a pattern
// ending in "*" selects every request fiber routes to the ":param" route it
// protects. With fiber's defaults an encoded trailing slash ("%2F") stays
// inside the last segment, so "/admin/x%2F" is routed to "/admin/:id" with the
// id "x%2F", and the deny must select it as it selects "/admin/x". Targets are
// sent as written over a real connection.
func TestFiber_StarPatternFoldsEncodedTrailingSlash(t *testing.T) {
	t.Parallel()

	rules := []authorize.Rule[httpsec.Request]{
		{Match: httpsec.RequestWithPathPattern("/admin/*"), Require: authorize.DenyAll()},
		{Match: httpsec.AnyRequest(), Require: authorize.PermitAll()},
	}

	type testCase struct {
		name   string
		target string
		assert func(t *testing.T, r rawTargetResult)
	}

	denied := func(t *testing.T, r rawTargetResult) {
		t.Helper()
		assert.False(t, r.reached, "the /admin/:id handler ran (body %q)", r.body)
		assert.Equal(t, http.StatusForbidden, r.status, "the /admin/* deny did not select a request fiber routes to /admin/:id")
	}

	cases := []testCase{
		{name: "control: one segment", target: "/admin/x", assert: denied},
		{name: "literal trailing slash", target: "/admin/x/", assert: denied},
		{name: "encoded trailing slash", target: "/admin/x%2F", assert: denied},
		{name: "lower-case encoded trailing slash", target: "/admin/x%2f", assert: denied},
		{name: "encoded trailing slash in capitals", target: "/ADMIN/x%2F", assert: denied},
		// Decoded, this holds an empty segment, which the chain refuses before
		// any rule reads it.
		{name: "a segment made only of an encoded slash", target: "/admin/%2F", assert: badRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			chain := newChain(t, httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), rules...))

			var reached atomic.Bool

			app := fiber.New(fiber.Config{ErrorHandler: fibersec.ErrorHandler})
			app.Use(fibersec.Middleware(chain))
			app.Get("/admin/:id", func(c fiber.Ctx) error { reached.Store(true); return c.SendString("admin " + c.Params("id")) })

			tc.assert(t, sendRawTarget(t, app, &reached, http.MethodGet, tc.target, ""))
		})
	}
}
