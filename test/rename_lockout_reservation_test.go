package test_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/httpsec"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/session"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/test"
)

// This file holds one scenario, so it is a single test and not a table: the
// steps share one database, one chain and one clock, and each depends on the
// one before it.

const (
	rlrReservation = time.Hour

	// rlrStreakLimit is the consecutive failures that hold the account. It is
	// above the lockout's default wait threshold (5), as the policy requires.
	rlrStreakLimit = 6

	rlrOldName = "ada"
	rlrNewName = "ada.lovelace"

	// Both pass the default password policy.
	rlrHolderPassword    = "correct horse battery staple 1" //nolint:gosec // a fixture credential
	rlrNewHolderPassword = "tr1ck3d stapler horse battery"  //nolint:gosec // a fixture credential
	rlrWrongPassword     = "not the password at all 42"     //nolint:gosec // a fixture credential
)

// rlrWiring names the two halves the scenario depends on, so a red step can
// switch each off in the test and watch the scenario notice. The zero value is
// the real wiring.
type rlrWiring struct {
	// hideResolver wraps the password authenticator so the chain cannot see
	// its identifier resolver, and keys the lockout on the identifier as typed.
	hideResolver bool

	// noReservation builds the admin service without a username reservation.
	noReservation bool
}

// rlrCountingAuthenticator counts every password check. It embeds the
// concrete authenticator, so it still exposes the identifier resolver.
type rlrCountingAuthenticator struct {
	*authenticate.UsernamePasswordAuthenticator

	calls *atomic.Int64
}

func (a rlrCountingAuthenticator) Authenticate(
	ctx context.Context, c identity.Credentials,
) (*authenticate.Authentication, error) {
	a.calls.Add(1)

	return a.UsernamePasswordAuthenticator.Authenticate(ctx, c)
}

// rlrOpaqueAuthenticator counts every password check and exposes nothing but
// Authenticate, so the chain finds no identifier resolver on it.
type rlrOpaqueAuthenticator struct {
	next  authenticate.Authenticator
	calls *atomic.Int64
}

func (a rlrOpaqueAuthenticator) Authenticate(
	ctx context.Context, c identity.Credentials,
) (*authenticate.Authentication, error) {
	a.calls.Add(1)

	return a.next.Authenticate(ctx, c)
}

// rlrLogin sends one form login through the chain and returns the status and
// the refusal the chain's error handler saw (nil when it let the login in).
type rlrLogin func(t *testing.T, username, password string) (status int, refusal error)

// rlrRecorder takes the scenario's assertions in place of the real test, so a
// negative control can run the scenario broken and observe that it fails. Its
// FailNow ends only the goroutine that calls it (runtime.Goexit, as
// testing.T's does), so the scenario runs under rlrRunRecorded.
type rlrRecorder struct {
	failures []string
}

func (r *rlrRecorder) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *rlrRecorder) FailNow() { runtime.Goexit() }

// rlrRunRecorded runs f on its own goroutine and waits for it, so a FailNow
// inside f ends that goroutine and not the real test.
func rlrRunRecorded(f func()) {
	done := make(chan struct{})

	go func() {
		defer close(done)

		f()
	}()

	<-done
}

// TestRenameKeepsLockoutAndReservesName runs the scenario once as wired, and
// once with each half it depends on switched off. The two controls are the
// scenario's red steps, kept runnable: each must fail, at the step that needs
// the half it lost.
func TestRenameKeepsLockoutAndReservesName(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		wiring rlrWiring
		assert func(t *testing.T, failures []string)
	}

	cases := []testCase{
		{
			name: "as wired, every step holds",
			assert: func(t *testing.T, failures []string) {
				assert.Empty(t, failures)
			},
		},
		{
			name:   "an authenticator with no resolver leaves the hold behind",
			wiring: rlrWiring{hideResolver: true},
			assert: func(t *testing.T, failures []string) {
				require.NotEmpty(t, failures, "the scenario passed without the identifier resolver")
				assert.Contains(t, strings.Join(failures, "\n"), "the rename lifted the account's hold")
			},
		},
		{
			name:   "no reservation hands the old username out at once",
			wiring: rlrWiring{noReservation: true},
			assert: func(t *testing.T, failures []string) {
				require.NotEmpty(t, failures, "the scenario passed without the reservation")
				assert.Contains(t, strings.Join(failures, "\n"), "the reserved username was handed out at once")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &rlrRecorder{}

			rlrRunRecorded(func() { rlrRenameScenario(t, rec, tc.wiring) })
			tc.assert(t, rec.failures)
		})
	}
}

func rlrRenameScenario(t *testing.T, chk require.TestingT, w rlrWiring) {
	t.Helper()

	// One controlled clock for every component: a reservation is stamped by
	// the admin service and ended by the store, and a skew between them would
	// move its end.
	clk := clockwork.NewFakeClockAt(time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC))

	ss, is := migrate.SecurityState(), migrate.Identity()
	conn := test.RunTestPostgres(t,
		test.WithTestPostgresMigrations(ss.FS(), ss.Dir, ss.VersionTable),
		test.WithTestPostgresMigrations(is.FS(), is.Dir, is.VersionTable),
	)

	cfg, err := pgxpool.ParseConfig(conn.DSN)
	require.NoError(t, err)

	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	identities, err := pgxstore.NewIdentityStore(pool, pgxstore.WithClock(clk))
	require.NoError(t, err)

	attempts, err := pgxstore.NewAttemptStore(pool)
	require.NoError(t, err)

	usersOpts := []admin.UsersOption{admin.WithClock(clk)}
	if !w.noReservation {
		usersOpts = append(usersOpts, admin.WithUsernameReservation(rlrReservation))
	}

	users, err := admin.NewUsers(identities, usersOpts...)
	require.NoError(t, err)

	ctx := admin.WithSystemActor(t.Context(), "rename-lockout-reservation-test")

	create := func(username, name string) (admin.User, error) {
		return users.Create(ctx, admin.NewUser{Username: username, Name: name})
	}

	// 1. The chain: a form login over the stored accounts, a lockout that
	// holds an account at a failure streak, both reading the shared clock.
	lockoutPolicy, err := lockout.New(
		lockout.WithAttemptStore(attempts),
		lockout.WithFailureStreakLimit(rlrStreakLimit),
		lockout.WithClock(clk),
	)
	require.NoError(t, err)

	engine, err := policy.NewEngine(lockoutPolicy)
	require.NoError(t, err)

	sessions, err := session.New(
		session.WithStore(must.Must(session.NewMemoryStore())), session.WithClock(clk))
	require.NoError(t, err)

	checker, err := authenticate.NewUsernamePasswordAuthenticator(identities)
	require.NoError(t, err)

	var checks atomic.Int64

	var authenticator authenticate.Authenticator = rlrCountingAuthenticator{
		UsernamePasswordAuthenticator: checker, calls: &checks,
	}
	if w.hideResolver {
		authenticator = rlrOpaqueAuthenticator{next: checker, calls: &checks}
	}

	var refusal error

	chain, err := httpsec.New(
		httpsec.WithClock(clk),
		httpsec.WithPolicyEngine(engine),
		httpsec.WithErrorHandler(func(rw http.ResponseWriter, _ *http.Request, err error) {
			refusal = err

			rw.WriteHeader(httpsec.StatusForError(err))
		}),
		httpsec.EnableFormLogin(httpsec.FormLoginDeps{
			Authenticator: authenticator,
			Sessions:      sessions,
			Tokens:        fixedTokens{},
			Attempts:      lockoutPolicy.Attempts(),
		}),
	)
	require.NoError(t, err)

	handler := chain.Middleware()(http.NewServeMux())

	var login rlrLogin = func(t *testing.T, username, password string) (int, error) {
		t.Helper()

		refusal = nil

		form := url.Values{"username": {username}, "password": {password}}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, httpsec.DefaultLoginPath,
			strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "192.0.2.10:54321"

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		return rec.Code, refusal
	}

	// 2. ada exists and is held: wrong passwords until the streak limit. Each
	// attempt is spaced past the longest wait, so every one is checked and
	// counted rather than refused for waiting.
	ada, err := create(rlrOldName, "Ada")
	require.NoError(chk, err)

	ada, err = users.SetPassword(ctx, ada.ID, ada.Version, []byte(rlrHolderPassword))
	require.NoError(chk, err)

	for range rlrStreakLimit {
		clk.Advance(2 * time.Hour)

		_, refused := login(t, rlrOldName, rlrWrongPassword)
		require.ErrorIs(chk, refused, authenticate.ErrAuthenticationFailed, "a wrong password is a plain failure")
	}

	checksAtHold := checks.Load()
	require.EqualValues(chk, rlrStreakLimit, checksAtHold, "every wrong password was checked")

	status, refused := login(t, rlrOldName, rlrHolderPassword)
	require.ErrorIs(chk, refused, lockout.ErrAccountHeld, "the account is held after the streak limit")
	require.Equal(chk, http.StatusUnauthorized, status)
	require.Equal(chk, checksAtHold, checks.Load(), "a held account's password is not checked")

	// 3. An administrator renames the held account.
	renamedAt := clk.Now()

	renamed, err := users.Update(ctx, ada.ID, ada.Version, admin.UserChange{Username: rlrPtr(rlrNewName)})
	require.NoError(chk, err)
	require.Equal(chk, ada.ID, renamed.ID, "a rename keeps the account")

	// 4. The hold followed the account: the right password is not even checked.
	status, refused = login(t, rlrNewName, rlrHolderPassword)
	assert.ErrorIs(chk, refused, lockout.ErrAccountHeld, "the rename lifted the account's hold")
	assert.Equal(chk, http.StatusUnauthorized, status)
	assert.Equal(chk, checksAtHold, checks.Load(), "the renamed account's password was checked")

	// 5. The old username is reserved: nobody can take it, and the refusal
	// names the field, never the value.
	assertTaken := func(when string) {
		_, err := create(rlrOldName, "Ada II")

		var exists admin.AlreadyExistsError

		require.ErrorAs(chk, err, &exists, when)
		assert.Equal(chk, admin.FieldUsername, exists.Field, when)
		assert.ErrorIs(chk, err, admin.ErrAlreadyExists, when)
		assert.NotContains(chk, err.Error(), rlrOldName, when)
		assert.NotContains(chk, err.Error(), rlrNewName, when)
		// The store wraps the refusal with context; the refusal's own text, which
		// names the field alone, ends the message.
		assert.ErrorContains(chk, err, admin.AlreadyExistsError{Field: admin.FieldUsername}.Error(), when)
	}

	assertTaken("the reserved username was handed out at once")

	clk.Advance(rlrReservation - time.Second)
	assertTaken("the reservation ended before its time")

	// 6. One second past the reservation's end the username is free. Its new
	// holder is a different account, so she starts clean.
	clk.Advance(2 * time.Second)
	require.True(chk, clk.Now().After(renamedAt.Add(rlrReservation)))

	newAda, err := create(rlrOldName, "Ada II")
	require.NoError(chk, err, "the reservation outlived its end")

	_, err = users.SetPassword(ctx, newAda.ID, newAda.Version, []byte(rlrNewHolderPassword))
	require.NoError(chk, err)

	status, refused = login(t, rlrOldName, rlrNewHolderPassword)
	require.NoError(chk, refused, "the new holder of the username inherited the old holder's hold")
	assert.Equal(chk, http.StatusOK, status)

	// The renamed account is still held: the new holder's success did not
	// clear it.
	_, refused = login(t, rlrNewName, rlrHolderPassword)
	assert.ErrorIs(chk, refused, lockout.ErrAccountHeld, "the new holder's login cleared the renamed account's hold")
}

func rlrPtr[T any](v T) *T { return &v }
