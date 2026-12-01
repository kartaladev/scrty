package passwordreset_test

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/token/onetime"
)

// A user who forgot their password asks for a link, opens it, and sets a new
// password. The token travels in the link's fragment; the consumer's page
// reads it and posts it, with the new password, to Redeem (in an application,
// through httpsec.EnablePasswordReset).
func ExampleNew() {
	ctx := context.Background()

	users := newExampleUsers([]byte("old-hash"))
	sender := &exampleSender{}
	sessions := &exampleSessions{}

	policy, err := password.NewPolicy()
	if err != nil {
		panic(err)
	}

	store, err := onetime.NewMemoryStore()
	if err != nil {
		panic(err)
	}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      users,
		Policy:     policy,
		Tokens:     store,
		Sender:     sender,
		LinkOrigin: "https://app.example",
		Sessions:   sessions,
	}, passwordreset.WithoutGrantRevocation())
	if err != nil {
		panic(err)
	}

	// Request answers nothing, whether or not the address has an account.
	resets.Request(ctx, "nobody@example.com")
	resets.Request(ctx, "ada@example.com")
	fmt.Println("messages after two requests:", len(sender.all()))

	body := sender.all()[0].TextBody
	fmt.Println("link opens the page:", strings.Contains(body, "https://app.example/password-reset/confirm#token="))

	token := tokenIn(body)

	res, err := resets.Redeem(ctx, token, "correct horse battery staple")
	fmt.Println("redeemed:", res.Username, err)
	fmt.Println("sessions ended for:", sessions.ended)

	_, err = resets.Redeem(ctx, token, "another long passphrase here")
	fmt.Println("second redeem is refused:", errors.Is(err, passwordreset.ErrInvalidReset))

	// Output:
	// messages after two requests: 1
	// link opens the page: true
	// redeemed: ada <nil>
	// sessions ended for: [u-1]
	// second redeem is refused: true
}

// An administrator invites a user created without a password. The user sets
// the first password through the same page and endpoint as a reset.
func ExampleResets_Invite() {
	ctx := context.Background()

	users := newExampleUsers(nil)
	sender := &exampleSender{}

	policy, err := password.NewPolicy()
	if err != nil {
		panic(err)
	}

	store, err := onetime.NewMemoryStore()
	if err != nil {
		panic(err)
	}

	resets, err := passwordreset.New(passwordreset.Deps{
		Users:      users,
		Policy:     policy,
		Tokens:     store,
		Sender:     sender,
		LinkOrigin: "https://app.example",
		Sessions:   &exampleSessions{},
	}, passwordreset.WithoutGrantRevocation())
	if err != nil {
		panic(err)
	}

	if err := resets.Invite(ctx, "u-1"); err != nil {
		panic(err)
	}

	msg := sender.all()[0]
	fmt.Println("sent to the verified email:", msg.To)

	res, err := resets.Redeem(ctx, tokenIn(msg.TextBody), "correct horse battery staple")
	fmt.Println("first password set for:", res.Username, err)

	// A user who now has a password is not invited again.
	err = resets.Invite(ctx, "u-1")
	fmt.Println("invite again refused:", errors.Is(err, passwordreset.ErrInvitationNotAllowed))

	// Output:
	// sent to the verified email: ada@example.com
	// first password set for: ada <nil>
	// invite again refused: true
}
