package httpsec_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/token/onetime"
)

// exampleResetUsers adds the email lookup and the write a reset needs to the
// example's one-user loader. A real application passes one of scrty's identity
// stores, which record when a user's email changed (apply the store migration
// first), so the 24-hour cool-down can hold.
type exampleResetUsers struct{ exampleUserLoader }

func (u exampleResetUsers) LoadByEmail(context.Context, string) (*identity.Details, error) {
	return nil, identity.ErrUserNotFound
}

func (u exampleResetUsers) Update(context.Context, string, ...identity.UserOption) (*identity.Details, error) {
	return u.details, nil
}

// exampleQueuedSender stands in for a notify.QueuedSender: Trigger refuses a
// sender that blocks, so the example declares that it does not.
type exampleQueuedSender struct{}

func (exampleQueuedSender) NonBlocking() bool                          { return true }
func (exampleQueuedSender) Send(context.Context, notify.Message) error { return nil }

// ExampleWithAdminPasswordReset serves POST /admin/users/{id}/password-reset,
// with which a super administrator queues a user's password reset. One
// passwordreset.Resets does both jobs: it is the route's trigger, and its
// EmailChangeNotifier is given to admin.NewUsers, so the previous address of
// an account hears when an administrator changes its email. EnableAdminEndpoints
// refuses the route without that notice, because the 24-hour cool-down protects
// an account only if its owner hears of the change. The budgets are in memory
// and per process by default; behind several replicas pass shared chargers
// (passwordreset.WithTriggerActorLimit, WithTriggerTargetLimit). An anonymous
// caller, shown here, gets 401.
func ExampleWithAdminPasswordReset() {
	policy, err := password.NewPolicy()
	if err != nil {
		panic(err)
	}

	tokens, err := onetime.NewMemoryStore()
	if err != nil {
		panic(err)
	}

	sessions, err := session.New()
	if err != nil {
		panic(err)
	}

	loader := exampleResetUsers{exampleUserLoader{
		details: &identity.Details{ID: "u-1", Username: "grace@example.com", Active: true},
	}}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      loader,
		Policy:     policy,
		Tokens:     tokens,
		Sender:     exampleQueuedSender{},
		LinkOrigin: "https://app.example.com",
		Sessions:   sessions,
	}, passwordreset.WithoutGrantRevocation())
	if err != nil {
		panic(err)
	}

	store := exampleAdminStore{}

	users, err := admin.NewUsers(struct {
		admin.UserStore
		admin.GuardReporter
		admin.TargetChecker
	}{store, store, store},
		admin.WithSessionRevocation(sessions),
		admin.WithEmailChangeNotice(resets.EmailChangeNotifier()),
	)
	if err != nil {
		panic(err)
	}

	deps := exampleAdminDeps(sessions)
	deps.Users = users

	chain, err := httpsec.New(
		httpsec.EnableCSRFProtection(),
		httpsec.EnableSessionCookie(httpsec.SessionBearerDeps{Sessions: sessions, Users: loader}),
		httpsec.EnableSecurityHeaders(),
		httpsec.EnableAdminEndpoints(deps, httpsec.WithAdminPasswordReset(resets)),
	)
	if err != nil {
		panic(err)
	}

	handler := chain.Middleware()(http.NotFoundHandler())

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodPost,
		"https://app.example.com/admin/users/u-1/password-reset", nil))

	fmt.Println("anonymous trigger:", rec.Code)

	// Output:
	// anonymous trigger: 401
}
