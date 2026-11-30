package sqlstore_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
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
	require.Equal(t, admin.ImportUpdated, out)

	renamed, err := users.Get(ctx, ada.ID)
	require.NoError(t, err)
	require.Equal(t, "ada.lovelace", renamed.Username, "the import must have renamed the user")

	_, err = sessions.Load(ctx, live.ID)
	require.NoError(t, err, "an import that changes the username ends no session")
}
