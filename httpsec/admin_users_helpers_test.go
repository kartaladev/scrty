package httpsec_test

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// adminUsersWorld is a cookie chain serving the administration endpoints with
// their real user handlers, over a user service whose store, target checker
// and session store are strict doubles the test programs. The caller is a
// super administrator signed in just now, unless the setup names another.
type adminUsersWorld struct {
	chain *httpsec.Chain

	// store is the user store, checker its write-guard checker, and sessions
	// the session store the service's revocations end sessions through.
	store    *MockAdminUserStore
	checker  *MockAdminTargetChecker
	sessions *MockStore

	// events records the chain's events: its own (AdminAccessDenied) and the
	// user service's (UserArchived, UserDeleted, ...), which a service reports
	// through the chain on a request whose chain reports events.
	events *eventRecorder
}

// adminUsersSetup is what a users world is built with: the caller (the super
// administrator when nil), how long ago it signed in (just now when zero), the
// endpoints' options, and options of the user service on top of session
// revocation.
type adminUsersSetup struct {
	principal *identity.Principal
	signedIn  time.Duration
	admin     []httpsec.AdminOption
	users     []admin.UsersOption
}

func newAdminUsersWorld(t *testing.T, setup adminUsersSetup) *adminUsersWorld {
	t.Helper()

	ctrl := gomock.NewController(t)
	w := &adminUsersWorld{
		store:    NewMockAdminUserStore(ctrl),
		checker:  NewMockAdminTargetChecker(ctrl),
		sessions: NewMockStore(ctrl),
		events:   &eventRecorder{},
	}

	revoker, err := session.New(session.WithStore(w.sessions))
	require.NoError(t, err)

	opts := []admin.UsersOption{admin.WithSessionRevocation(revoker)}
	opts = append(opts, setup.users...)

	users, err := admin.NewUsers(adminUserStore{
		UserStore:     w.store,
		GuardReporter: adminReporter(t, true),
		TargetChecker: w.checker,
		AuditInTx:     NewMockAdminAuditInTx(ctrl),
	}, opts...)
	require.NoError(t, err)

	deps := adminDeps(t)
	deps.Users = users

	principal := setup.principal
	if principal == nil {
		principal = adminSuperPrincipal()
	}

	clk := clockwork.NewFakeClockAt(adminSignedIn)
	s := adminSessionOf(principal, clk.Now().Add(-setup.signedIn))

	chainOpts := []httpsec.Option{
		httpsec.WithClock(clk),
		httpsec.WithLogger(slog.New(&capturingHandler{})),
		httpsec.EnableSecurityEvents(w.events.sink),
		httpsec.RegisterInterceptor(adminSessionCarrier{s: s, principal: principal}, httpsec.OrderBearerToken),
	}
	chainOpts = append(chainOpts, adminCookieChain()...)
	chainOpts = append(chainOpts, httpsec.EnableAdminEndpoints(deps, setup.admin...))

	c, err := httpsec.New(chainOpts...)
	require.NoError(t, err)

	w.chain = c

	return w
}

// adminUsersRequest is one request to the user routes: its method and path,
// a JSON body when body is not empty (sent as application/json unless
// contentType names another type), and its If-Match lines.
type adminUsersRequest struct {
	method, path string
	body         string
	contentType  string
	ifMatch      []string
}

// adminUsersOutcome is a user route's answer: the error the chain refused it
// with, the status that error or the handler answered, the headers and the
// body written.
type adminUsersOutcome struct {
	err    error
	status int
	header http.Header
	body   []byte
}

// send runs r through the world's chain as the world's caller.
func (w *adminUsersWorld) send(t *testing.T, r adminUsersRequest) adminUsersOutcome {
	t.Helper()

	req := adminRequest(t.Context(), r.method, r.path)
	if r.body != "" {
		req = httptest.NewRequestWithContext(t.Context(), r.method, r.path, strings.NewReader(r.body))
		req.RemoteAddr = "203.0.113.7:51000"
		req.Header.Set(httpsec.DefaultCSRFTokenHeader, adminCSRFToken)

		contentType := r.contentType
		if contentType == "" {
			contentType = "application/json"
		}

		req.Header.Set("Content-Type", contentType)
	}

	for _, line := range r.ifMatch {
		req.Header.Add("If-Match", line)
	}

	out := serve(t, w.chain, req)

	status := out.rec.Code
	if out.err != nil {
		status = httpsec.StatusForError(out.err)
	}

	return adminUsersOutcome{err: out.err, status: status, header: out.rec.Header(), body: out.rec.Body.Bytes()}
}

// adminUserDoc is a user as the user routes answer it.
type adminUserDoc struct {
	ID              string            `json:"id"`
	Username        string            `json:"username"`
	Name            string            `json:"name"`
	Email           string            `json:"email"`
	EmailVerifiedAt *time.Time        `json:"email_verified_at"`
	Active          bool              `json:"active"`
	Attributes      map[string]string `json:"attributes"`
	Organization    *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"organization"`
	Roles []struct {
		ID        string     `json:"id"`
		Role      string     `json:"role"`
		Primary   bool       `json:"primary"`
		SuperRole bool       `json:"super_role"`
		Start     *time.Time `json:"start"`
		End       *time.Time `json:"end"`
	} `json:"roles"`
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// adminUserPageDoc is a page of users as the list route answers it.
type adminUserPageDoc struct {
	Users []adminUserDoc `json:"users"`
	Next  string         `json:"next"`
}

// userDoc decodes the outcome's body as one user, after asserting it is a
// JSON answer.
func (o adminUsersOutcome) userDoc(t *testing.T) adminUserDoc {
	t.Helper()

	assert.Equal(t, "application/json", o.header.Get("Content-Type"))

	var doc adminUserDoc
	require.NoError(t, json.Unmarshal(o.body, &doc), "body: %s", o.body)

	return doc
}

// pageDoc decodes the outcome's body as a page of users.
func (o adminUsersOutcome) pageDoc(t *testing.T) adminUserPageDoc {
	t.Helper()

	assert.Equal(t, "application/json", o.header.Get("Content-Type"))

	var doc adminUserPageDoc
	require.NoError(t, json.Unmarshal(o.body, &doc), "body: %s", o.body)

	return doc
}

// The users the tests administer: ada, the target, and the caller's own
// identifier, adminSuperPrincipal's.
const (
	adminAda  = identity.UserID("u-ada")
	adminSelf = identity.UserID("u-admin")
)

// adminAdaAt is ada as stored at version, active or not.
func adminAdaAt(version int64, active bool) admin.User {
	created := adminSignedIn.Add(-24 * time.Hour)

	return admin.User{
		ID:              adminAda,
		Username:        "ada",
		Name:            "Ada Lovelace",
		Email:           "ada@example.com",
		EmailVerifiedAt: created,
		Active:          active,
		Attributes:      map[string]string{"team": "engines"},
		Roles: []*identity.AssignedRole{
			{ID: "g-ops", Name: "ops", Primary: true, StartDate: created},
		},
		Organization: &identity.Organization{ID: "o-1", Name: "Analytical"},
		Version:      version,
		CreatedAt:    created,
		UpdatedAt:    created,
	}
}

// adminDeniedEvents is every AdminAccessDenied the chain emitted.
func (w *adminUsersWorld) deniedEvents() []event.Event {
	return w.events.named(event.AdminAccessDenied)
}

// assertNoStore asserts the answer is never cached.
func assertNoStore(t *testing.T, out adminUsersOutcome) {
	t.Helper()

	assert.Equal(t, "no-store", out.header.Get("Cache-Control"))
}

// adminStoreOutage is a store that cannot be reached.
var adminStoreOutage = adminUserStoreDown{}

// adminUserStoreDown is the error of a store that cannot be reached; its text
// stands for a driver's, which may carry a host name.
type adminUserStoreDown struct{}

func (adminUserStoreDown) Error() string { return "dial tcp db.internal:5432: connection refused" }
