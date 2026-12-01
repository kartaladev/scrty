package httpsec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// ExampleRequestMatcher writes a rule set with the built-in matchers: reports
// are read-only and open, the admin area is closed, and a trailing rule opts
// the rest out of the deny-by-default.
func ExampleRequestMatcher() {
	rules, err := authorize.NewRules(
		authorize.Rule[httpsec.Request]{
			Match:   httpsec.RequestWithMethod("GET").And(httpsec.RequestWithPathPattern("/reports/**")),
			Require: authorize.PermitAll(),
		},
		authorize.Rule[httpsec.Request]{
			Match:   httpsec.RequestWithPathPrefix("/admin/"),
			Require: authorize.DenyAll(),
		},
		authorize.Rule[httpsec.Request]{
			Match:   httpsec.AnyRequest(),
			Require: authorize.PermitAll(),
		},
	)
	if err != nil {
		fmt.Println("rules:", err)

		return
	}

	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/reports/q1"},
		{http.MethodGet, "/admin/users"},
		{http.MethodPost, "/orders"},
	} {
		req := httpsec.NewHTTPRequest(httptest.NewRequestWithContext(context.Background(), target.method, target.path, nil))
		err := rules.Evaluate(context.Background(), req)

		fmt.Printf("%s %s allowed: %t\n", target.method, target.path, err == nil)
	}

	// Output:
	// GET /reports/q1 allowed: true
	// GET /admin/users allowed: false
	// POST /orders allowed: true
}
