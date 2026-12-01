package passwordreset_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/authenticate/passwordreset"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/notify"
	"github.com/kartaladev/scrty/token/onetime"
)

const (
	testOrigin = "https://app.example"
	adaEmail   = "ada@example.com"
	adaID      = identity.UserID("u-ada")
	adaName    = "ada"

	// goodPassword passes the default policy.
	goodPassword = "correct horse battery staple"
)

// epoch is where every fake clock in these tests starts.
var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

// nonBlockingSender declares it does not wait for delivery, as
// notify.QueuedSender does.
type nonBlockingSender struct {
	*MockSender
	*MockNonBlocking
}

func newNonBlockingSender(ctrl *gomock.Controller) nonBlockingSender {
	nb := NewMockNonBlocking(ctrl)
	nb.EXPECT().NonBlocking().Return(true).AnyTimes()

	return nonBlockingSender{MockSender: NewMockSender(ctrl), MockNonBlocking: nb}
}

// syncBuffer is a log destination safe for the concurrent writes of -race
// tests.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// fixture holds the ports of one Resets under test.
type fixture struct {
	ctrl     *gomock.Controller
	users    *MockUsers
	sender   nonBlockingSender
	sessions *MockSessionEnder
	grants   *MockGrantRevoker
	store    *onetime.MemoryStore
	// tokens is the store Deps.Tokens is given; store unless a test replaces it.
	tokens onetime.Store
	clock  *clockwork.FakeClock
	policy *password.Policy
	logs   *syncBuffer
	// origin is Deps.LinkOrigin; testOrigin unless a test replaces it.
	origin string
}

func newFixture(t *testing.T, policyOpts ...password.PolicyOption) *fixture {
	t.Helper()

	ctrl := gomock.NewController(t)
	clk := clockwork.NewFakeClockAt(epoch)

	store, err := onetime.NewMemoryStore(onetime.WithMemoryStoreClock(clk))
	require.NoError(t, err)

	policy, err := password.NewPolicy(append([]password.PolicyOption{password.WithClock(clk)}, policyOpts...)...)
	require.NoError(t, err)

	return &fixture{
		ctrl:     ctrl,
		users:    NewMockUsers(ctrl),
		sender:   newNonBlockingSender(ctrl),
		sessions: NewMockSessionEnder(ctrl),
		grants:   NewMockGrantRevoker(ctrl),
		store:    store,
		tokens:   store,
		clock:    clk,
		policy:   policy,
		logs:     &syncBuffer{},
		origin:   testOrigin,
	}
}

func (f *fixture) deps() passwordreset.Deps {
	return passwordreset.Deps{
		Users:      f.users,
		Policy:     f.policy,
		Tokens:     f.tokens,
		Sender:     f.sender,
		LinkOrigin: f.origin,
		Sessions:   f.sessions,
	}
}

// opts is the fixture's clock and logger, followed by extra.
func (f *fixture) opts(extra ...passwordreset.Option) []passwordreset.Option {
	base := []passwordreset.Option{
		passwordreset.WithClock(f.clock),
		passwordreset.WithLogger(slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))),
	}

	return append(base, extra...)
}

func (f *fixture) resets(t *testing.T, extra ...passwordreset.Option) *passwordreset.Resets {
	t.Helper()

	r, err := passwordreset.New(f.deps(), f.opts(extra...)...)
	require.NoError(t, err)

	return r
}

// ada is an active user with a verified email and a password.
func ada(t *testing.T) *identity.Details {
	t.Helper()

	return &identity.Details{
		ID:              adaID,
		Username:        adaName,
		Email:           adaEmail,
		EmailVerifiedAt: epoch.Add(-24 * time.Hour),
		Active:          true,
		Password:        []byte("$old-hash"),
	}
}

// tokenFromLink returns the token a link carries in its fragment.
func tokenFromLink(t *testing.T, link string) string {
	t.Helper()

	_, token, ok := strings.Cut(link, "#token=")
	require.True(t, ok, "link %q carries no #token= fragment", link)

	return token
}

// linkIn returns the link inside a default-rendered message body.
func linkIn(t *testing.T, msg notify.Message) string {
	t.Helper()

	for _, line := range strings.Split(msg.TextBody, "\n") {
		if strings.HasPrefix(line, "https://") || strings.HasPrefix(line, "http://") {
			return line
		}
	}

	require.Failf(t, "no link", "message body carries no link: %q", msg.TextBody)

	return ""
}

// capture records the messages a sender is given.
type capture struct {
	mu   sync.Mutex
	msgs []notify.Message
}

func (c *capture) send(_ context.Context, msg notify.Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.msgs = append(c.msgs, msg)

	return nil
}

func (c *capture) all() []notify.Message {
	c.mu.Lock()
	defer c.mu.Unlock()

	return append([]notify.Message(nil), c.msgs...)
}

// userRow is one stored user behind the Users mock: loads return a copy, and
// Update is a compare-and-swap on the stored hash, as the shipped stores do it.
type userRow struct {
	mu      sync.Mutex
	details identity.Details
	writes  int
	// expected is the hash the last conditional Update named.
	expected []byte
}

func (u *userRow) load() *identity.Details {
	u.mu.Lock()
	defer u.mu.Unlock()

	return cloneUser(&u.details)
}

func (u *userRow) set(change func(d *identity.Details)) {
	u.mu.Lock()
	defer u.mu.Unlock()

	change(&u.details)
}

func (u *userRow) update(ctx context.Context, username string, opts ...identity.UserOption) (*identity.Details, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	if username != u.details.Username {
		return nil, identity.ErrUserNotFound
	}

	change := identity.ApplyUserOptions(opts...)
	if expected, ok := change.ExpectedPassword(); ok {
		u.expected = expected
		if !bytes.Equal(expected, u.details.Password) {
			return nil, identity.ErrNotUpdated
		}
	}

	if change.IsSet(identity.FieldPassword) {
		u.details.Password = bytes.Clone(change.Password)
	}
	if change.IsSet(identity.FieldPasswordChangedAt) {
		u.details.PasswordChangedAt = change.PasswordChangedAt
	}
	u.writes++

	return cloneUser(&u.details), nil
}

func cloneUser(d *identity.Details) *identity.Details {
	c := *d
	c.Password = bytes.Clone(d.Password)

	return &c
}

// storeUser serves d from the Users mock, by reference and by email, with a
// compare-and-swap Update.
func (f *fixture) storeUser(d *identity.Details) *userRow {
	row := &userRow{details: *cloneUser(d)}

	f.users.EXPECT().LoadByUserID(gomock.Any(), d.ID).
		DoAndReturn(func(context.Context, identity.UserID) (*identity.Details, error) { return row.load(), nil }).
		AnyTimes()
	f.users.EXPECT().LoadByEmail(gomock.Any(), d.Email).
		DoAndReturn(func(context.Context, string) (*identity.Details, error) { return row.load(), nil }).
		AnyTimes()
	f.users.EXPECT().Update(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(row.update).AnyTimes()

	return row
}

// issue mints a token of purpose for subject in the fixture's store, as a
// manager sharing it would, with the reset lifetime.
func (f *fixture) issue(t *testing.T, purpose string, subject identity.UserID) string {
	t.Helper()

	m, err := onetime.New(purpose, onetime.WithStore(f.store), onetime.WithClock(f.clock),
		onetime.WithTokenTTL(30*time.Minute))
	require.NoError(t, err)

	presented, _, err := m.Issue(t.Context(), string(subject))
	require.NoError(t, err)

	return presented
}
