package admintest

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// The contract that every user store compares usernames ignoring letter case:
// a username equal to another user's ignoring case, deleted users included,
// is that user's, and a creation, a rename or an import of it is refused as
// the username's collision. The store's case mapping must fold at least ASCII
// letters; these cases use ASCII letters only, so a store whose Unicode
// mapping is narrower or wider is not failed for it.

// recased is name with every ASCII letter upper-cased: another spelling of
// the names username returns, which hold lower-case letters.
func recased(name string) string { return strings.ToUpper(name) }

// runUsernameCaseCases checks creations of a case variant of a username
// another user holds, live or deleted. The renames are among the rename cases
// (runRenameCases): onto a case variant of another user's username, refused,
// and one that only changes the user's own username's case, applied.
func runUsernameCaseCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// act makes the creation under test and returns the identifier it
		// tried, the username it tried, and the error.
		act    func(ctx context.Context, t *testing.T, f Fixture) (identity.UserID, string, error)
		assert func(ctx context.Context, t *testing.T, f Fixture, id identity.UserID, tried string, err error)
	}

	createVariant := func(deleted bool) func(context.Context, *testing.T, Fixture) (identity.UserID, string, error) {
		return func(ctx context.Context, t *testing.T, f Fixture) (identity.UserID, string, error) {
			held := mustCreateUser(ctx, t, f, admin.NewUser{ID: newUserID(t), Username: username(t, 0), Name: "Ada"})
			if deleted {
				require.NoError(t, f.Users().DeleteUser(ctx, held.ID, held.Version),
					"the case could not delete the user it needs")
			}

			id, tried := newUserID(t), recased(held.Username)
			_, err := f.Users().CreateUser(ctx, admin.NewUser{ID: id, Username: tried, Name: "Taker"})

			return id, tried, err
		}
	}

	refusedUnwritten := func(ctx context.Context, t *testing.T, f Fixture, id identity.UserID, tried string, err error) {
		t.Helper()
		requireAlreadyExists(t, err, admin.FieldUsername, "a username another user holds in another case")
		assert.NotContains(t, strings.ToLower(err.Error()), strings.ToLower(tried), "error text never contains a username")

		r, rerr := f.UserResidue(ctx, id)
		require.NoError(t, rerr)
		assert.False(t, r.Exists, "a refused creation must write nothing")
	}

	cases := []testCase{
		{
			name:   "Create beside a live user",
			act:    createVariant(false),
			assert: refusedUnwritten,
		},
		{
			name:   "Create beside a deleted user",
			act:    createVariant(true),
			assert: refusedUnwritten,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)

			id, tried, err := tc.act(ctx, t, f)
			tc.assert(ctx, t, f, id, tried, err)
		})
	}
}

// runImportUsernameCaseCase checks that an import of a new identifier under a
// case variant of another user's username is refused as the username's
// collision and writes nothing. Both users are written through the import
// port, which the import part alone requires.
func runImportUsernameCaseCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)

	held := admin.ImportedUser{ID: newUserID(t), Username: username(t, 0), Name: "Ada", Active: true}
	_, err := f.Importer().ImportUser(ctx, held, admin.UsernameRelease{})
	require.NoError(t, err, "the case could not import the user it needs (reason matched: %s)", reasonOf(err))

	in := admin.ImportedUser{ID: newUserID(t), Username: recased(held.Username), Name: "Taker", Active: true}
	_, err = f.Importer().ImportUser(ctx, in, admin.UsernameRelease{})

	requireAlreadyExists(t, err, admin.FieldUsername, "an import under another user's username in another case")
	assert.NotContains(t, strings.ToLower(err.Error()), strings.ToLower(in.Username), "error text never contains a username")

	r, rerr := f.UserResidue(ctx, in.ID)
	require.NoError(t, rerr)
	assert.False(t, r.Exists, "a refused import must write nothing")
}
