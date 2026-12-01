package passwordreset_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"time"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

// newExampleResets wires Resets over the example fakes with default policy and
// an in-memory token store. ExampleNew spells the same wiring out.
func newExampleResets(users *exampleUsers, sender *exampleSender, sessions *exampleSessions) *passwordreset.Resets {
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

	return resets
}

// exampleUsers is a one-user store for the examples. Real code passes one of
// the library's identity stores.
type exampleUsers struct {
	mu   sync.Mutex
	user identity.Details
}

func newExampleUsers(password []byte) *exampleUsers {
	return &exampleUsers{user: identity.Details{
		ID:              "u-1",
		Username:        "ada",
		Email:           "ada@example.com",
		EmailVerifiedAt: time.Now().Add(-24 * time.Hour),
		Active:          true,
		Password:        password,
	}}
}

func (u *exampleUsers) snapshot() *identity.Details {
	c := u.user
	c.Password = bytes.Clone(u.user.Password)

	return &c
}

func (u *exampleUsers) LoadByUsername(_ context.Context, username string) (*identity.Details, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if username != u.user.Username {
		return nil, identity.ErrUserNotFound
	}

	return u.snapshot(), nil
}

func (u *exampleUsers) LoadByUserID(_ context.Context, id identity.UserID) (*identity.Details, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if id != u.user.ID {
		return nil, identity.ErrUserNotFound
	}

	return u.snapshot(), nil
}

func (u *exampleUsers) LoadByEmail(_ context.Context, email string) (*identity.Details, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if !strings.EqualFold(email, u.user.Email) {
		return nil, identity.ErrUserNotFound
	}

	return u.snapshot(), nil
}

func (u *exampleUsers) Update(_ context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if username != u.user.Username {
		return nil, identity.ErrUserNotFound
	}

	change := identity.ApplyUserOptions(opts...)
	if expected, ok := change.ExpectedPassword(); ok && !bytes.Equal(expected, u.user.Password) {
		return nil, identity.ErrNotUpdated
	}

	if change.IsSet(identity.FieldPassword) {
		u.user.Password = bytes.Clone(change.Password)
	}

	if change.IsSet(identity.FieldPasswordChangedAt) {
		u.user.PasswordChangedAt = change.PasswordChangedAt
	}

	return u.snapshot(), nil
}

// exampleSessions records whose sessions were ended.
type exampleSessions struct{ ended []identity.UserID }

func (s *exampleSessions) DeleteByUser(_ context.Context, user identity.UserID) error {
	s.ended = append(s.ended, user)

	return nil
}

// exampleSender keeps the messages it is given. It reports NonBlocking, as the
// library requires of a sender that does not wait for delivery.
type exampleSender struct {
	mu   sync.Mutex
	sent []notify.Message
}

func (s *exampleSender) NonBlocking() bool { return true }

func (s *exampleSender) Send(_ context.Context, msg notify.Message) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sent = append(s.sent, msg)

	return nil
}

func (s *exampleSender) all() []notify.Message {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]notify.Message(nil), s.sent...)
}

// tokenIn returns the token in the fragment of the first link in body.
func tokenIn(body string) string {
	_, rest, _ := strings.Cut(body, "#token=")
	token, _, _ := strings.Cut(rest, "\n")
	token, _, _ = strings.Cut(token, " ")

	return strings.TrimSpace(token)
}
