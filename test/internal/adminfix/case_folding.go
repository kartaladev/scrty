package adminfix

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/oidc"
	"github.com/kartaladev/scrty/identity"
)

// The cases of usernames unique ignoring case, as the database's lower()
// compares them, deleted users included: an administrative creation, rename
// or import, and a just-in-time provisioning, of a case variant of a taken
// username is refused as the username's collision, decided before the write
// and backed by the folded unique index. Lookup stays exact; these cases do
// not load by username.

// capitalised is s with its first byte upper-cased: "alice…" becomes
// "Alice…". The names uniq makes start with an ASCII letter.
func capitalised(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// usersFolded counts the users, live or deleted, whose username equals name
// ignoring case, as the database's lower() compares them.
func usersFolded(t *testing.T, h Harness, name string) int {
	t.Helper()

	return count(t, h.DB, `SELECT count(*) FROM scrty_users WHERE lower(username) = lower($1)`, name)
}

// runCaseFolding runs the case-folding cases.
func runCaseFolding(t *testing.T, h Harness) {
	t.Run("Admin", func(t *testing.T) { runCaseFoldingAdmin(t, h) })
	t.Run("Provision", func(t *testing.T) { runCaseFoldingProvision(t, h) })
	t.Run("Racing", func(t *testing.T) { runCaseFoldingRacing(t, h) })
}

// runCaseFoldingAdmin checks the administrative writes: each act writes a
// username that differs only in case from one another user holds, and returns
// the username it tried and the write's error.
func runCaseFoldingAdmin(t *testing.T, h Harness) {
	t.Parallel()

	type testCase struct {
		name   string
		act    func(t *testing.T) (string, error)
		assert func(t *testing.T, tried string, err error)
	}

	// refused asserts the username's already-exists error, carrying no
	// username, and that no user holds tried exactly.
	refused := func(t *testing.T, tried string, err error) {
		t.Helper()
		requireExists(t, err, admin.FieldUsername)
		noValues(t, err, tried, strings.ToLower(tried))
		assert.Equal(t, 0, usersNamed(t, h.DB, tried), "the case variant is not stored")
	}

	cases := []testCase{
		{
			name: "create Alice beside alice",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				tried := capitalised(alice.Username)
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: tried})
				return tried, err
			},
			assert: refused,
		},
		{
			name: "create ALICE beside a deleted alice",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				require.NoError(t, h.Users.DeleteUser(ctx, alice.ID, alice.Version))
				tried := strings.ToUpper(alice.Username)
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: tried})
				return tried, err
			},
			assert: refused,
		},
		{
			name: "rename bob to ALICE",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				bob := create(t, h, admin.NewUser{Username: uniq("bob")})
				tried := strings.ToUpper(alice.Username)
				_, renamed, err := h.Users.UpdateUser(ctx, bob.ID, bob.Version,
					admin.UserChange{Username: &tried}, admin.UsernameRelease{})
				assert.False(t, renamed, "a refused rename renames nothing")
				got, gerr := h.Users.GetUser(ctx, bob.ID)
				require.NoError(t, gerr)
				assert.Equal(t, bob.Username, got.Username, "bob keeps his username")
				return tried, err
			},
			assert: refused,
		},
		{
			name: "import a new identifier as Alice",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				tried := capitalised(alice.Username)
				in := admin.ImportedUser{ID: newID(t), Username: tried, Name: "Imported", Active: true}
				_, err := h.Imports.ImportUser(ctx, in, admin.UsernameRelease{})
				assert.Equal(t, 0, count(t, h.DB, `SELECT count(*) FROM scrty_users WHERE id = $1`, string(in.ID)),
					"the refused import creates no user")
				return tried, err
			},
			assert: refused,
		},
		{
			name: "rename bob to another live user's email in another case",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				email := uniq("carol") + "@example.com"
				create(t, h, admin.NewUser{Username: uniq("carol"), Email: email})
				bob := create(t, h, admin.NewUser{Username: uniq("bob")})
				tried := strings.ToUpper(email)
				_, _, err := h.Users.UpdateUser(ctx, bob.ID, bob.Version,
					admin.UserChange{Username: &tried}, admin.UsernameRelease{})
				return tried, err
			},
			assert: refused,
		},
		{
			// U+0130 lowers to more bytes than it takes, under every ctype
			// that folds it. Whatever lower() makes of it, the name it makes
			// is refused as the username's collision: the pre-check and the
			// index compare the same fold.
			name: "create the database's fold of a username holding U+0130",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				dotted := create(t, h, admin.NewUser{Username: strings.Repeat("İ", 110) + uniq("i")})
				var tried string
				require.NoError(t, h.DB.QueryRowContext(ctx, `SELECT lower($1)`, dotted.Username).Scan(&tried))
				_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: newID(t), Username: tried})
				return tried, err
			},
			assert: func(t *testing.T, tried string, err error) {
				t.Helper()
				requireExists(t, err, admin.FieldUsername)
				assert.Equal(t, 1, usersFolded(t, h, tried), "only the original holds the folded name")
			},
		},
		{
			name: "rename ada to Ada",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				ada := create(t, h, admin.NewUser{Username: uniq("ada")})
				tried := capitalised(ada.Username)
				got, renamed, err := h.Users.UpdateUser(ctx, ada.ID, ada.Version,
					admin.UserChange{Username: &tried}, liveRelease())
				if err == nil {
					assert.True(t, renamed, "a change of case is a rename")
					assert.Equal(t, tried, got.Username, "the typed case is stored")
				}
				return tried, err
			},
			assert: func(t *testing.T, tried string, err error) {
				t.Helper()
				require.NoError(t, err, "the folded name is the user's own")
				assert.Equal(t, 1, usersFolded(t, h, tried))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tried, err := tc.act(t)
			tc.assert(t, tried, err)
		})
	}
}

// runCaseFoldingProvision checks just-in-time provisioning through the
// default identity store, directly and through the OIDC broker: a case
// variant of a taken username is identity.ErrUserExists, which the broker
// answers as its provisioning refusal, never a server failure.
func runCaseFoldingProvision(t *testing.T, h Harness) {
	t.Parallel()

	prov := provisioner(t, h)

	type testCase struct {
		name   string
		act    func(t *testing.T) (string, error)
		assert func(t *testing.T, tried string, err error)
	}

	refused := func(t *testing.T, tried string, err error) {
		t.Helper()
		require.ErrorIs(t, err, identity.ErrUserExists)
		noValues(t, err, tried, strings.ToLower(tried))
		assert.Equal(t, 0, usersNamed(t, h.DB, tried), "a refused provisioning creates no user")
	}

	cases := []testCase{
		{
			name: "Alice beside alice",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				tried := capitalised(alice.Username)
				d, err := prov.Provision(ctx, tried)
				assert.Nil(t, d)
				return tried, err
			},
			assert: refused,
		},
		{
			name: "ALICE beside a deleted alice",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				alice := create(t, h, admin.NewUser{Username: uniq("alice")})
				require.NoError(t, h.Users.DeleteUser(ctx, alice.ID, alice.Version))
				tried := strings.ToUpper(alice.Username)
				d, err := prov.Provision(ctx, tried)
				assert.Nil(t, d)
				return tried, err
			},
			assert: refused,
		},
		{
			// A database trigger raises the unique violation for this
			// username alone, standing in for a collision the pre-check did
			// not see.
			name: "a unique violation that escapes the pre-check",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				tried := uniq("escaped")
				failUserInsert(t, h, tried)
				d, err := prov.Provision(ctx, tried)
				assert.Nil(t, d)
				return tried, err
			},
			assert: refused,
		},
		{
			name: "the OIDC broker provisions a case variant",
			act: func(t *testing.T) (string, error) {
				ctx := t.Context()
				const provider = "corp"
				alice := create(t, h, admin.NewUser{Username: uniq("alice") + "@corp.example"})
				loader, ok := h.Users.(identity.UserLoader)
				require.True(t, ok, "the identity store implements identity.UserLoader")
				broker, err := oidc.NewBroker(oidc.NewMemoryLinkStore(), loader,
					oidc.WithBrokerProvisioner(prov), oidc.WithBrokerJIT(provider),
					oidc.WithBrokerLogger(slog.New(slog.DiscardHandler)))
				require.NoError(t, err)

				tried := capitalised(alice.Username)
				p, err := broker.Broker(ctx, oidc.ExternalIdentity{
					Provider: provider, Issuer: "https://idp.corp.example", Subject: uniq("sub"),
					Email: tried, EmailVerified: true,
				})
				assert.Nil(t, p)
				return tried, err
			},
			assert: func(t *testing.T, tried string, err error) {
				t.Helper()
				require.ErrorIs(t, err, oidc.ErrProvisioningRefused, "a taken username is a refusal, not a failure")
				assert.Equal(t, 0, usersNamed(t, h.DB, tried))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tried, err := tc.act(t)
			tc.assert(t, tried, err)
		})
	}
}

// runCaseFoldingRacing checks writers of case variants racing: they serialise
// on the identifier lock, which already folds, and the folded index backs
// that, so exactly one wins and every other is the username's collision.
func runCaseFoldingRacing(t *testing.T, h Harness) {
	t.Parallel()

	prov := provisioner(t, h)

	type testCase struct {
		name string
		// run races the writers over base and returns each one's error.
		run func(t *testing.T, base string) []error
	}

	cases := []testCase{
		{
			name: "eight provisions and creations of bob, Bob and BOB",
			run: func(t *testing.T, base string) []error {
				ctx := t.Context()
				const writers = 8
				variants := []string{base, capitalised(base), strings.ToUpper(base)}
				ids := make([]identity.UserID, writers)
				for i := range ids {
					ids[i] = newID(t)
				}
				return race(writers, func(i int) error {
					name := variants[i%len(variants)]
					if i%2 == 0 {
						_, err := prov.Provision(ctx, name)
						return err
					}
					_, err := h.Users.CreateUser(ctx, admin.NewUser{ID: ids[i], Username: name})
					return err
				})
			},
		},
		{
			name: "two users renamed to Bob and BOB",
			run: func(t *testing.T, base string) []error {
				ctx := t.Context()
				users := []admin.User{
					create(t, h, admin.NewUser{Username: uniq("ren")}),
					create(t, h, admin.NewUser{Username: uniq("ren")}),
				}
				targets := []string{capitalised(base), strings.ToUpper(base)}
				return race(2, func(i int) error {
					_, _, err := h.Users.UpdateUser(ctx, users[i].ID, users[i].Version,
						admin.UserChange{Username: &targets[i]}, admin.UsernameRelease{})
					return err
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base := uniq("bob")
			errs := tc.run(t, base)

			// Exactly one writer wins; every other one is the username's
			// collision, as the port it called reports one.
			won := 0
			for _, err := range errs {
				switch {
				case err == nil:
					won++
				case errors.Is(err, identity.ErrUserExists):
				default:
					requireExists(t, err, admin.FieldUsername)
				}
			}
			assert.Equal(t, 1, won, "exactly one writer wins: %v", errs)
			assert.Equal(t, 1, usersFolded(t, h, base), "one user holds the folded name")
		})
	}
}

// failUserInsert installs a trigger that raises unique_violation for an
// insert into scrty_users of exactly username, and removes it in t's cleanup.
func failUserInsert(t *testing.T, h Harness, username string) {
	t.Helper()
	require.NotContains(t, username, "\x00")

	ctx := t.Context()
	// A name of the case's own, never from input: lower-case base32.
	name := "adminfix_dup_" + strings.ToLower(rand.Text())
	stmts := []string{
		fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $fault$
BEGIN
RAISE EXCEPTION 'adminfix: forced unique violation' USING ERRCODE = 'unique_violation';
END
$fault$`, name),
		fmt.Sprintf(`CREATE TRIGGER %s BEFORE INSERT ON scrty_users FOR EACH ROW
WHEN (NEW.username = %s) EXECUTE FUNCTION %s()`, name, quoteLiteral(username), name),
	}

	tx, err := h.DB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range stmts {
		_, err := tx.ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	require.NoError(t, tx.Commit())

	cleanupCtx := context.WithoutCancel(ctx)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(cleanupCtx, 30*time.Second)
		defer cancel()
		for _, stmt := range []string{
			fmt.Sprintf(`DROP TRIGGER IF EXISTS %s ON scrty_users`, name),
			fmt.Sprintf(`DROP FUNCTION IF EXISTS %s()`, name),
		} {
			if _, err := h.DB.ExecContext(ctx, stmt); err != nil {
				t.Errorf("adminfix: remove the forced unique violation: %v", err)
			}
		}
	})
}
