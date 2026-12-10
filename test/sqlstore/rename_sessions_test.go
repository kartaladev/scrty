package sqlstore_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/session"
)

// TestRename_RevokesSessionsWhenOptedIn renames a user, over the database/sql
// identity store, whose two sessions are live, with the session manager given
// as the revoker, and asserts both sessions are gone afterwards.
func TestRename_RevokesSessionsWhenOptedIn(t *testing.T) {
	t.Parallel()

	ctx := admin.WithSystemActor(t.Context(), "rename-test")

	conn := migratedIdentityDB(t)
	identityStore := newIdentityStore(t, conn.DB)

	memory, err := session.NewMemoryStore()
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(memory))
	require.NoError(t, err)

	users, err := admin.NewUsers(identityStore, admin.WithSessionRevocation(sessions))
	require.NoError(t, err)

	ada, err := users.Create(ctx, admin.NewUser{Username: "ada", Name: "Ada"})
	require.NoError(t, err)

	laptop, err := sessions.Create(ctx, ada.ID)
	require.NoError(t, err)

	phone, err := sessions.Create(ctx, ada.ID)
	require.NoError(t, err)

	for _, s := range []*session.Session{laptop, phone} {
		_, err := sessions.Load(ctx, s.ID)
		require.NoError(t, err, "the session must load before the rename")
	}

	newName := "ada.lovelace"

	renamed, err := users.Update(ctx, ada.ID, ada.Version, admin.UserChange{Username: &newName})
	require.NoError(t, err)
	require.Equal(t, newName, renamed.Username)

	for _, s := range []*session.Session{laptop, phone} {
		_, err := sessions.Load(ctx, s.ID)
		require.ErrorIs(t, err, session.ErrNotFound)
	}
}

// TestImport_RenameEndsNoSession imports a user under a new username, over the
// same store a revoking Users uses, and asserts the user's session survives:
// an import never revokes sessions, whatever it changes.
func TestImport_RenameEndsNoSession(t *testing.T) {
	t.Parallel()

	ctx := admin.WithSystemActor(t.Context(), "import-rename-test")

	conn := migratedIdentityDB(t)
	identityStore := newIdentityStore(t, conn.DB)

	memory, err := session.NewMemoryStore()
	require.NoError(t, err)

	sessions, err := session.New(session.WithStore(memory))
	require.NoError(t, err)

	users, err := admin.NewUsers(identityStore, admin.WithSessionRevocation(sessions))
	require.NoError(t, err)

	ada, err := users.Create(ctx, admin.NewUser{Username: "ada", Name: "Ada"})
	require.NoError(t, err)

	live, err := sessions.Create(ctx, ada.ID)
	require.NoError(t, err)

	_, err = sessions.Load(ctx, live.ID)
	require.NoError(t, err, "the session must load before the import")

	bcrypt, err := password.NewBcryptEncoder()
	require.NoError(t, err)

	importer, err := admin.NewImporter(identityStore, bcrypt)
	require.NoError(t, err)

	out, err := importer.Import(ctx, admin.ImportedUser{
		ID: ada.ID, Username: "ada.lovelace", Name: ada.Name, Email: ada.Email,
		EmailVerifiedAt: ada.EmailVerifiedAt, Active: ada.Active,
	})
	require.NoError(t, err)
	require.Equal(t, admin.ImportUpdated, out.Outcome)

	renamed, err := users.Get(ctx, ada.ID)
	require.NoError(t, err)
	require.Equal(t, "ada.lovelace", renamed.Username, "the import must have renamed the user")

	_, err = sessions.Load(ctx, live.ID)
	require.NoError(t, err, "an import that changes the username ends no session")
}

// TestImport_EndsSessionsOnPasswordOrDeactivationWhenOptedIn imports ada over
// the database/sql identity store, starts a session for her, and imports her
// again with one change. The store reports what changed; an importer given
// the session manager as revoker ends her session only for a new password
// hash or a deactivation, and an importer without one ends nothing.
func TestImport_EndsSessionsOnPasswordOrDeactivationWhenOptedIn(t *testing.T) {
	t.Parallel()

	bcrypt, err := password.NewBcryptEncoder()
	require.NoError(t, err)

	first, err := bcrypt.Encode("correct horse battery staple")
	require.NoError(t, err)

	second, err := bcrypt.Encode("a different passphrase entirely")
	require.NoError(t, err)

	type testCase struct {
		name string
		// optIn gives the importer the session manager as revoker.
		optIn  bool
		change func(u *admin.ImportedUser)
		assert func(t *testing.T, res admin.ImportResult, loadErr error)
	}

	ended := func(changed admin.ImportChanges, deactivated bool) func(*testing.T, admin.ImportResult, error) {
		return func(t *testing.T, res admin.ImportResult, loadErr error) {
			t.Helper()
			assert.Equal(t, admin.ImportResult{Outcome: admin.ImportUpdated, Changed: changed, Deactivated: deactivated}, res)
			require.ErrorIs(t, loadErr, session.ErrNotFound, "the import must have ended the session")
		}
	}
	survives := func(changed admin.ImportChanges) func(*testing.T, admin.ImportResult, error) {
		return func(t *testing.T, res admin.ImportResult, loadErr error) {
			t.Helper()
			assert.Equal(t, admin.ImportResult{Outcome: admin.ImportUpdated, Changed: changed}, res)
			require.NoError(t, loadErr, "the session must still load")
		}
	}

	cases := []testCase{
		{
			name: "a new hash with the revoker ends the session", optIn: true,
			change: func(u *admin.ImportedUser) { u.PasswordHash = []byte(second) },
			assert: ended(admin.ImportChangedPasswordHash, false),
		},
		{
			name: "a deactivation with the revoker ends the session", optIn: true,
			change: func(u *admin.ImportedUser) { u.Active = false },
			assert: ended(admin.ImportChangedActive, true),
		},
		{
			name:   "a new hash without the revoker leaves the session",
			change: func(u *admin.ImportedUser) { u.PasswordHash = []byte(second) },
			assert: survives(admin.ImportChangedPasswordHash),
		},
		{
			name: "a new display name with the revoker leaves the session", optIn: true,
			change: func(u *admin.ImportedUser) { u.Name = "Augusta Ada" },
			assert: survives(0),
		},
		{
			name: "a rename with the revoker leaves the session", optIn: true,
			change: func(u *admin.ImportedUser) { u.Username = "ada.lovelace" },
			assert: survives(admin.ImportChangedUsername),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := admin.WithSystemActor(t.Context(), "import-revocation-test")

			conn := migratedIdentityDB(t)
			identityStore := newIdentityStore(t, conn.DB)

			memory, err := session.NewMemoryStore()
			require.NoError(t, err)

			sessions, err := session.New(session.WithStore(memory))
			require.NoError(t, err)

			var opts []admin.ImporterOption
			if tc.optIn {
				opts = append(opts, admin.WithImportSessionRevocation(sessions))
			}

			importer, err := admin.NewImporter(identityStore, bcrypt, opts...)
			require.NoError(t, err)

			ada := admin.ImportedUser{
				ID: identity.UserID(freshID(t)), Username: "ada", Name: "Ada",
				PasswordHash: []byte(first), Active: true,
			}

			res, err := importer.Import(ctx, ada)
			require.NoError(t, err)
			require.Equal(t, admin.ImportResult{Outcome: admin.ImportCreated}, res)

			live, err := sessions.Create(ctx, ada.ID)
			require.NoError(t, err)

			changed := ada
			tc.change(&changed)

			res, err = importer.Import(ctx, changed)
			require.NoError(t, err)

			_, loadErr := sessions.Load(ctx, live.ID)
			tc.assert(t, res, loadErr)
		})
	}
}
