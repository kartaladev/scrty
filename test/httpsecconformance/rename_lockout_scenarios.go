package httpsecconformance

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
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

const (
	// renamedUsername is what an administrator renames the held account to.
	renamedUsername = "ada.lovelace"

	// renameHolderPassword is the password the held account keeps through its
	// rename, and renameNewHolderPassword the one the new holder of the old
	// username signs in with. Both pass the default password policy.
	renameHolderPassword    = "correct horse battery staple 1" //nolint:gosec // a fixture credential
	renameNewHolderPassword = "tr1ck3d stapler horse battery"  //nolint:gosec // a fixture credential
)

// renameLockoutScenarios is what a rename must not do to the lockout of the
// account, or of the username it frees, identical on every adapter.
func renameLockoutScenarios() []Scenario {
	return []Scenario{
		heldAccountRenamed(), newHolderOfOldUsername(), unknownAndKnownStillLookAlike(), identifierShapedLikeAnAccountKey(),
	}
}

// renameFixture is the administered accounts the rename scenarios sign in
// against: real users in the identity store, a form login that checks their
// stored hashes, and the admin service that renames them.
type renameFixture struct {
	users *admin.Users
	ada   admin.User
}

// countingAuthenticator counts every password check into calls, then defers to
// next. It forwards next's identifier resolution (authenticate.IdentifierResolver)
// and decoy verification, as a consumer's wrapper must: a wrapper that hid them
// would keep the chain on identifier keying, and a rename would leave the
// account's lockout behind.
type countingAuthenticator struct {
	next   *authenticate.UsernamePasswordAuthenticator
	calls  *atomic.Int64
	decoys *atomic.Int64
}

// VerifyDecoy counts the decoy verification and spends it on next, as the
// provider itself would, so a lock concealed behind a decoy is counted.
func (a countingAuthenticator) VerifyDecoy(ctx context.Context, c identity.Credentials) bool {
	a.decoys.Add(1)

	return a.next.VerifyDecoy(ctx, c)
}

// ResolveIdentifier forwards to next, so the chain judges the account.
func (a countingAuthenticator) ResolveIdentifier(
	ctx context.Context, identifier string,
) (authenticate.ResolvedIdentifier, error) {
	return a.next.ResolveIdentifier(ctx, identifier)
}

// EmailLogin forwards to next.
func (a countingAuthenticator) EmailLogin() bool { return a.next.EmailLogin() }

func (a countingAuthenticator) Authenticate(
	ctx context.Context, c identity.Credentials,
) (*authenticate.Authentication, error) {
	a.calls.Add(1)

	return a.next.Authenticate(ctx, c)
}

// newRenameChain builds the chain of the rename scenarios: the identity store
// on a freshly migrated database, ada created through the admin service with
// renameHolderPassword, a failure-streak cap with ada's account already held,
// and a form login over the stored accounts.
func newRenameChain(t *testing.T) (ChainSpec, *renameFixture) {
	t.Helper()

	return newAccountsChain(t, true)
}

// newAccountsChain is the chain over the stored accounts, with ada's account
// held when held, and with the default lockout, no cap and nothing held,
// otherwise.
func newAccountsChain(t *testing.T, held bool) (ChainSpec, *renameFixture) {
	t.Helper()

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

	store, err := pgxstore.NewIdentityStore(pool)
	require.NoError(t, err)

	users, err := admin.NewUsers(store)
	require.NoError(t, err)

	fx := &renameFixture{users: users}
	fx.ada = fx.createUser(t, Username, renameHolderPassword)

	checker, err := authenticate.NewUsernamePasswordAuthenticator(store)
	require.NoError(t, err)

	// The authenticator below exposes an identifier resolver, so the chain
	// judges the account's key and the hold is seeded under it.
	var lockoutPolicy *lockout.Policy
	if held {
		lockoutPolicy = heldLockoutUnder(t, policy.AccountKey(fx.ada.ID))
	} else {
		lockoutPolicy, err = lockout.New(lockout.WithAttemptStore(must.Must(lockout.NewMemoryAttemptStore())))
		require.NoError(t, err)
	}

	engine, err := policy.NewEngine(lockoutPolicy)
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(mustMemorySessions(t)))
	require.NoError(t, err)

	effects := &Effects{Sessions: sessions, Attempts: lockoutPolicy.Attempts()}

	return ChainSpec{
		Options: []httpsec.Option{
			httpsec.WithPolicyEngine(engine),
			httpsec.EnableFormLogin(httpsec.FormLoginDeps{
				Authenticator: countingAuthenticator{next: checker, calls: &effects.authCalls, decoys: &effects.decoyCalls},
				Sessions:      sessions,
				Tokens:        fixtureTokens{},
				Attempts:      lockoutPolicy.Attempts(),
			}),
		},
		Effects: effects,
	}, fx
}

func mustMemorySessions(t *testing.T) *session.MemoryStore {
	t.Helper()

	store, err := session.NewMemoryStore()
	require.NoError(t, err)

	return store
}

// createUser makes an active account through the admin service and gives it a
// password.
func (fx *renameFixture) createUser(t *testing.T, username, password string) admin.User {
	t.Helper()

	ctx := admin.WithSystemActor(t.Context(), "httpsecconformance")

	u, err := fx.users.Create(ctx, admin.NewUser{Username: username, Name: "Ada"})
	require.NoError(t, err)

	u, err = fx.users.SetPassword(ctx, u.ID, u.Version, []byte(password))
	require.NoError(t, err)

	return u
}

// rename renames the account through the admin service, as an administrator
// does, never through a store.
func (fx *renameFixture) rename(t *testing.T, to string) {
	t.Helper()

	ctx := admin.WithSystemActor(t.Context(), "httpsecconformance")

	u, err := fx.users.Update(ctx, fx.ada.ID, fx.ada.Version, admin.UserChange{Username: &to})
	require.NoError(t, err)

	fx.ada = u
}

// heldAccountRenamed pins spec http-security-chain "Held account renamed": the
// hold follows the account through a rename, so the renamed account is
// refused as held and its password is not checked.
func heldAccountRenamed() Scenario {
	var fx *renameFixture

	return Scenario{
		Name: "a held account stays held after an administrator renames it",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			var spec ChainSpec
			spec, fx = newRenameChain(t)

			return spec
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			held := send(formBody("username=" + Username + "&password=" + renameHolderPassword))
			require.ErrorIs(t, held.Refusal, lockout.ErrAccountHeld, "the account starts held")
			require.Zero(t, spec.Effects.AuthenticatorCalls(), "a held account's password is not checked")

			fx.rename(t, renamedUsername)

			res := send(formBody("username=" + renamedUsername + "&password=" + renameHolderPassword))
			require.ErrorIs(t, res.Refusal, lockout.ErrAccountHeld, "the rename lifted the hold")
			assert.Equal(t, http.StatusUnauthorized, res.Status)
			assert.Zero(t, spec.Effects.AuthenticatorCalls(), "the renamed account's password was checked")
		},
	}
}

// newHolderOfOldUsername pins spec http-security-chain "New holder of the old
// username": after a rename frees the username, a new account created under
// it signs in with its password, carrying nothing of the old holder's hold.
func newHolderOfOldUsername() Scenario {
	var fx *renameFixture

	return Scenario{
		Name: "a new holder of a renamed account's old username is not held",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			var spec ChainSpec
			spec, fx = newRenameChain(t)

			return spec
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			// The old holder is held before the rename, so a hold that was never
			// seeded fails here instead of passing the new holder's login for
			// want of anything to be refused by.
			held := send(formBody("username=" + Username + "&password=" + renameHolderPassword))
			require.ErrorIs(t, held.Refusal, lockout.ErrAccountHeld, "the old holder starts held")
			require.Zero(t, spec.Effects.AuthenticatorCalls(), "a held account's password is not checked")

			fx.rename(t, renamedUsername)
			fx.createUser(t, Username, renameNewHolderPassword)

			res := send(formBody("username=" + Username + "&password=" + renameNewHolderPassword))
			require.NoError(t, res.Refusal, "the new holder inherited the old holder's hold")
			assert.Equal(t, http.StatusOK, res.Status)
		},
	}
}

// unknownAndKnownStillLookAlike pins spec http-security-chain "Unknown and
// known still look alike": with the identifier resolved before the lockout,
// the sixth wrong password within the first wait is refused identically for an
// account's username and for one that names no account, each concealed behind
// one decoy verification and neither checking a password.
func unknownAndKnownStillLookAlike() Scenario {
	const unknown = "nobody"

	return Scenario{
		Name: "an unknown identifier is still locked exactly like an account's username",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			spec, _ := newAccountsChain(t, false)

			return spec
		},
		Steps: func(t *testing.T, spec ChainSpec, send func(RequestSpec) Result) {
			sixth := map[string]Result{}

			for i, user := range []string{Username, unknown} {
				for range 5 {
					res := send(formBody("username=" + user + "&password=wrong"))
					require.ErrorIs(t, res.Refusal, authenticate.ErrAuthenticationFailed)
					require.NotErrorIs(t, res.Refusal, lockout.ErrAccountLocked, "five failures are still free")
				}

				sixth[user] = send(formBody("username=" + user + "&password=wrong"))
				assert.Equal(t, i+1, spec.Effects.DecoyVerifications(), "the lock was concealed behind one decoy")
			}

			known, other := sixth[Username], sixth[unknown]
			assert.Equal(t, known.Status, other.Status)
			assert.Equal(t, http.StatusUnauthorized, other.Status)
			require.ErrorIs(t, known.Refusal, lockout.ErrAccountLocked)
			require.ErrorIs(t, other.Refusal, lockout.ErrAccountLocked)
			assert.Equal(t, known.Refusal.Error(), other.Refusal.Error())
			assert.Equal(t, 10, spec.Effects.AuthenticatorCalls(),
				"the sixth request of each was refused before any password was checked")
		},
	}
}

// identifierShapedLikeAnAccountKey pins spec http-security-chain "Identifier
// shaped like an account key": an identifier typed in the shape of an account's
// key is only an identifier. It is counted apart, under its own key, so five
// wrong passwords lock it and never the account it imitates, whose own login
// still goes through.
func identifierShapedLikeAnAccountKey() Scenario {
	var fx *renameFixture

	return Scenario{
		Name: "an identifier shaped like an account key never reaches the account",
		Build: func(t *testing.T) ChainSpec {
			t.Helper()

			var spec ChainSpec
			spec, fx = newAccountsChain(t, false)

			return spec
		},
		Steps: func(t *testing.T, _ ChainSpec, send func(RequestSpec) Result) {
			shaped := policy.AccountKeyPrefix + string(fx.ada.ID)

			for range 5 {
				res := send(formBody("username=" + shaped + "&password=wrong"))
				require.ErrorIs(t, res.Refusal, authenticate.ErrAuthenticationFailed)
				require.NotErrorIs(t, res.Refusal, lockout.ErrAccountLocked, "five failures are still free")
			}

			res := send(formBody("username=" + shaped + "&password=wrong"))
			require.ErrorIs(t, res.Refusal, lockout.ErrAccountLocked, "the imitation locks itself")

			res = send(formBody("username=" + Username + "&password=" + renameHolderPassword))
			require.NoError(t, res.Refusal, "the account it imitates was never counted")
			assert.Equal(t, http.StatusOK, res.Status)
		},
	}
}
