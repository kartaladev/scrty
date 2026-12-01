package httpsec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// ExampleWithSessionBearerRequests confines session references to the chain's
// own endpoints and to the consumer's API under /api/v1.
//
// A reference handed to a page script, such as an OpenID Provider's login
// page, then works on the built-in session listing and on the API, and is
// refused everywhere else, before any store is asked.
func ExampleWithSessionBearerRequests() {
	sessions, err := session.New()
	if err != nil {
		panic(err)
	}

	users := exampleUserLoader{details: &identity.Details{ID: "u-1", Username: "ada", Active: true}}

	chain, err := httpsec.New(
		httpsec.EnableSessionBearer(
			httpsec.SessionBearerDeps{Sessions: sessions, Users: users},
			httpsec.WithSessionBearerRequests(httpsec.RequestWithPathPrefix("/api/v1")),
		),
		httpsec.EnableSessionManagement(),
	)
	if err != nil {
		panic(err)
	}

	live, err := sessions.Create(context.Background(), "u-1")
	if err != nil {
		panic(err)
	}

	mux := http.NewServeMux()
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.Handle("GET /api/v1/vessels", ok)
	mux.Handle("GET /internal/jobs", ok)

	app := chain.Middleware()(mux)

	for _, path := range []string{"/sessions", "/api/v1/vessels", "/internal/jobs"} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+live.ID)

		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)

		fmt.Println(path, rec.Code)
	}

	// Output:
	// /sessions 200
	// /api/v1/vessels 200
	// /internal/jobs 401
}
