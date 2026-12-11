package admintest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// The email-change contract: every identity store records when a user's email
// last changed by more than ASCII letter case, on the store's own clock, and
// returns it with the user's details. A password reset an administrator
// triggers holds back while that time is recent, so a store that stamps too
// rarely lets an edit-then-reset takeover through, and one that stamps a
// re-sent address or a letter-case edit locks the owner out of recovery for
// nothing. A user whose email never changed, and a user created with one, read
// as unknown (the zero time).
//
// The instants the email-change cases place the store's clock at. Both are
// whole seconds, so a store that keeps less than a second still returns them
// exactly.
var (
	emailChangeFirst  = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	emailChangeSecond = emailChangeFirst.Add(36 * time.Hour)
)

// unicodeFoldVariants are edits of an address to one that Unicode case
// folding calls the same (PostgreSQL's lower() under a UTF-8 ctype, Go's
// strings.ToLower) while the bytes differ beyond ASCII letter case: IDNA maps
// the edited domain to a different one, so the mail goes elsewhere. Every
// store judges an email change with the ASCII-only fold, so each of these is
// a change: stamped, and the old address's verification not inherited.
var unicodeFoldVariants = []struct {
	// label names the character in the case's name, in ASCII.
	label string
	// stored and changed are the domains before and after the edit.
	stored, changed string
}{
	{label: "dotted capital I", stored: "icorp.example", changed: "\u0130corp.example"},
	{label: "Kelvin sign", stored: "kcorp.example", changed: "\u212Acorp.example"},
}

// emailAt returns an address unique to the case and run, at domain.
func emailAt(t *testing.T, domain string) string {
	t.Helper()

	return "m-" + tag(t) + "-0@" + domain
}

// emailChangeCase is one row of the email-change tables: act arranges the user
// and makes the write under test, returning the user's identifier, and assert
// reads the details the loader returns for it.
type emailChangeCase struct {
	name   string
	act    func(ctx context.Context, t *testing.T, f Fixture) identity.UserID
	assert func(t *testing.T, d *identity.Details)
}

// requireEmailChangedAt requires the details' email change time to be want, or
// unknown when want is zero.
func requireEmailChangedAt(t *testing.T, d *identity.Details, want time.Time) {
	t.Helper()

	if want.IsZero() {
		assert.True(t, d.EmailChangedAt.IsZero(), "the email change time must read as unknown; got %v", d.EmailChangedAt)

		return
	}

	assert.True(t, d.EmailChangedAt.Equal(want), "the email change time must be the store clock's %v; got %v",
		want, d.EmailChangedAt)
}

// runEmailChangedAtCases checks the user port: which writes stamp the time and
// which leave it, and that it is the store's clock that stamps it.
func runEmailChangedAtCases(t *testing.T, newFixture Factory) {
	t.Helper()

	// created makes a user holding an email, verified, or one with none.
	created := func(ctx context.Context, t *testing.T, f Fixture, withEmail bool) admin.User {
		t.Helper()

		nu := admin.NewUser{Username: username(t, 0), Name: "Ada"}
		if withEmail {
			nu.Email, nu.EmailVerifiedAt = email(t, 0), verifiedAt
		}

		return mustCreateUser(ctx, t, f, nu)
	}

	// changeAt writes change to the user as the store reads it, with the
	// store's clock standing at at.
	changeAt := func(ctx context.Context, t *testing.T, f Fixture, id identity.UserID, at time.Time,
		change admin.UserChange) (admin.User, error) {
		t.Helper()

		ports, err := f.PortsAt(at)
		require.NoError(t, err, "the case could not place the store's clock")

		u := mustGetUser(ctx, t, f, id)
		out, _, err := ports.Users.UpdateUser(ctx, id, u.Version, change, admin.UsernameRelease{})

		return out, err
	}

	setEmail := func(addr string) admin.UserChange { return admin.UserChange{Email: &addr} }

	// stampedAtFirst is a user holding an email whose address was changed with
	// the clock at emailChangeFirst.
	stampedAtFirst := func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
		t.Helper()

		u := created(ctx, t, f, true)
		_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(email(t, 1)))
		require.NoError(t, err, "the case could not change the email it needs changed")

		return u.ID
	}

	cases := []emailChangeCase{
		{
			name: "a user created with an email reads as unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				return created(ctx, t, f, true).ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.NotEmpty(t, d.Email)
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
		{
			name: "a user created with no email reads as unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				return created(ctx, t, f, false).ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, time.Time{}) },
		},
		{
			name: "a different email stamps the store clock's time",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				return stampedAtFirst(ctx, t, f)
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, email(t, 1), d.Email)
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "a second change moves the time to the second change",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				id := stampedAtFirst(ctx, t, f)
				_, err := changeAt(ctx, t, f, id, emailChangeSecond, setEmail(email(t, 2)))
				require.NoError(t, err)

				return id
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, emailChangeSecond) },
		},
		{
			name: "adding an email to a user with none stamps",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, false)
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(email(t, 1)))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, emailChangeFirst) },
		},
		{
			name: "removing the email stamps",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, true)
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(""))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Empty(t, d.Email)
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "a change of letter case only leaves an unknown time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, true)
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(strings.ToUpper(email(t, 0))))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, strings.ToUpper(email(t, 0)), d.Email, "the new spelling is stored")
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
		{
			name: "a change of letter case only leaves a recorded time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				id := stampedAtFirst(ctx, t, f)
				_, err := changeAt(ctx, t, f, id, emailChangeSecond, setEmail(strings.ToUpper(email(t, 1))))
				require.NoError(t, err)

				return id
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, strings.ToUpper(email(t, 1)), d.Email, "the new spelling is stored")
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "the same address re-sent leaves an unknown time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, true)
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(email(t, 0)))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, time.Time{}) },
		},
		{
			name: "the same address re-sent leaves a recorded time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				id := stampedAtFirst(ctx, t, f)
				_, err := changeAt(ctx, t, f, id, emailChangeSecond, setEmail(email(t, 1)))
				require.NoError(t, err)

				return id
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, emailChangeFirst) },
		},
		{
			name: "clearing an email the user does not hold leaves the time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, false)
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(""))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, time.Time{}) },
		},
		{
			name: "a write naming no email leaves a recorded time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				id := stampedAtFirst(ctx, t, f)
				name := "Ada Lovelace"
				_, err := changeAt(ctx, t, f, id, emailChangeSecond, admin.UserChange{Name: &name})
				require.NoError(t, err)

				return id
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, "Ada Lovelace", d.Name)
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "an email change the store refuses leaves the time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := created(ctx, t, f, true)
				other := mustCreateUser(ctx, t, f, admin.NewUser{Username: username(t, 1), Email: email(t, 1)})
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(other.Email))
				requireAlreadyExists(t, err, admin.FieldEmail, "an email another live user holds")

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, email(t, 0), d.Email)
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
	}

	for _, v := range unicodeFoldVariants {
		cases = append(cases, emailChangeCase{
			name: "a Unicode variant that folds to the same address (" + v.label + ") is a change",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				u := mustCreateUser(ctx, t, f, admin.NewUser{
					Username: username(t, 0), Name: "Ada", Email: emailAt(t, v.stored), EmailVerifiedAt: verifiedAt,
				})
				_, err := changeAt(ctx, t, f, u.ID, emailChangeFirst, setEmail(emailAt(t, v.changed)))
				require.NoError(t, err)

				return u.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, emailAt(t, v.changed), d.Email, "the new spelling is stored")
				requireEmailChangedAt(t, d, emailChangeFirst)
				assert.True(t, d.EmailVerifiedAt.IsZero(),
					"the edited address must not inherit the old one's verification; got %v", d.EmailVerifiedAt)
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)

			id := tc.act(ctx, t, f)

			d, err := f.Loader().LoadByUserID(ctx, id)
			require.NoError(t, err)
			tc.assert(t, d)
		})
	}
}

// runImportEmailChangedAtCases checks the import port: an import that changes
// an existing user's email beyond letter case stamps the store clock's time,
// and an import that creates a user, re-sends the same address, changes only
// its case, or changes other fields leaves it.
func runImportEmailChangedAtCases(t *testing.T, newFixture Factory) {
	t.Helper()

	// imported imports in as it stands, then returns it.
	imported := func(ctx context.Context, t *testing.T, f Fixture) admin.ImportedUser {
		t.Helper()

		in := importedUser(t, 0)
		out, err := f.Importer().ImportUser(ctx, cloneImport(in), admin.UsernameRelease{})
		require.NoError(t, err)
		require.Equal(t, admin.ImportCreated, out.Outcome)

		return in
	}

	// reimportAt imports changed over the existing user with the store's clock
	// at at, and requires it to update the user.
	reimportAt := func(ctx context.Context, t *testing.T, f Fixture, at time.Time, changed admin.ImportedUser) {
		t.Helper()

		ports, err := f.PortsAt(at)
		require.NoError(t, err, "the case could not place the store's clock")
		require.NotNil(t, ports.Importer, "the import part requires an importer at every clock")

		out, err := ports.Importer.ImportUser(ctx, cloneImport(changed), admin.UsernameRelease{})
		require.NoError(t, err)
		require.True(t, out.Outcome == admin.ImportUpdated || out.Outcome == admin.ImportUnchanged, "the re-import was refused: %v", out.Outcome)
	}

	cases := []emailChangeCase{
		{
			name: "an import that creates the user leaves the time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				return imported(ctx, t, f).ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, email(t, 0), d.Email)
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
		{
			name: "an import with a different email stamps the store clock's time",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Email = email(t, 1)
				reimportAt(ctx, t, f, emailChangeFirst, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, email(t, 1), d.Email)
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "an import with the email removed stamps",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Email, in.EmailVerifiedAt = "", time.Time{}
				reimportAt(ctx, t, f, emailChangeFirst, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Empty(t, d.Email)
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		},
		{
			name: "an import changing the email of case only leaves the time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Email = strings.ToUpper(in.Email)
				reimportAt(ctx, t, f, emailChangeFirst, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, strings.ToUpper(email(t, 0)), d.Email, "the new spelling is stored")
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
		{
			name: "an import changing other fields only leaves the time unknown",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Name = "Renamed " + in.Name
				reimportAt(ctx, t, f, emailChangeFirst, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Contains(t, d.Name, "Renamed")
				requireEmailChangedAt(t, d, time.Time{})
			},
		},
		{
			name: "re-importing the same values leaves a recorded time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Email = email(t, 1)
				reimportAt(ctx, t, f, emailChangeFirst, in)
				reimportAt(ctx, t, f, emailChangeSecond, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, emailChangeFirst) },
		},
		{
			name: "an import changing only a recorded user's other fields leaves the time as it was",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := imported(ctx, t, f)
				in.Email = email(t, 1)
				reimportAt(ctx, t, f, emailChangeFirst, in)
				in.Name = "Renamed " + in.Name
				reimportAt(ctx, t, f, emailChangeSecond, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) { requireEmailChangedAt(t, d, emailChangeFirst) },
		},
	}

	for _, v := range unicodeFoldVariants {
		cases = append(cases, emailChangeCase{
			name: "an import with a Unicode variant that folds to the same address (" + v.label + ") stamps",
			act: func(ctx context.Context, t *testing.T, f Fixture) identity.UserID {
				in := importedUser(t, 0)
				in.Email = emailAt(t, v.stored)
				out, err := f.Importer().ImportUser(ctx, cloneImport(in), admin.UsernameRelease{})
				require.NoError(t, err)
				require.Equal(t, admin.ImportCreated, out.Outcome)

				in.Email = emailAt(t, v.changed)
				reimportAt(ctx, t, f, emailChangeFirst, in)

				return in.ID
			},
			assert: func(t *testing.T, d *identity.Details) {
				assert.Equal(t, emailAt(t, v.changed), d.Email, "the new spelling is stored")
				requireEmailChangedAt(t, d, emailChangeFirst)
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)

			id := tc.act(ctx, t, f)

			d, err := f.Loader().LoadByUserID(ctx, id)
			require.NoError(t, err)
			tc.assert(t, d)
		})
	}
}
