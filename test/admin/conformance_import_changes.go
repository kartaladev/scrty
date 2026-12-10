package admintest

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
)

// runImportChangedFieldsCases checks the change report of an update: the
// result names exactly the security-relevant fields (password hash, active
// flag, username, email) whose stored value differed, compared byte for byte,
// and reports a deactivation only for active going to inactive. The importer
// ends sign-ins on that report, so a store that leaves a change out of it
// leaves the user's sessions alive after a new hash or a deactivation.
func runImportChangedFieldsCases(t *testing.T, newFixture Factory) {
	t.Helper()

	type testCase struct {
		name string
		// stored changes the payload of the first import; nil keeps it.
		stored func(in *admin.ImportedUser)
		// change changes the stored payload into the second import's.
		change func(t *testing.T, in *admin.ImportedUser)
		assert func(t *testing.T, res admin.ImportResult)
	}

	reports := func(outcome admin.ImportOutcome, changed admin.ImportChanges, deactivated bool) func(*testing.T, admin.ImportResult) {
		return func(t *testing.T, res admin.ImportResult) {
			t.Helper()
			assert.Equal(t, outcome, res.Outcome, "outcome")
			assert.Equal(t, changed, res.Changed,
				"the import reported %v as changed, want %v", res.Changed.Fields(), changed.Fields())
			assert.Equal(t, deactivated, res.Deactivated, "deactivated")
		}
	}

	cases := []testCase{
		{
			name: "a new hash and a new email name both",
			change: func(t *testing.T, in *admin.ImportedUser) {
				in.PasswordHash = slices.Clone(importHashes[1])
				in.Email = email(t, 50)
			},
			assert: reports(admin.ImportUpdated, admin.ImportChangedPasswordHash|admin.ImportChangedEmail, false),
		},
		{
			name:   "equal values name none",
			change: func(*testing.T, *admin.ImportedUser) {},
			assert: reports(admin.ImportUnchanged, 0, false),
		},
		{
			name:   "a new display name with the hash already stored names none",
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Name = "Renamed upstream" },
			assert: reports(admin.ImportUpdated, 0, false),
		},
		{
			name:   "a removed hash names the hash",
			change: func(_ *testing.T, in *admin.ImportedUser) { in.PasswordHash = nil },
			assert: reports(admin.ImportUpdated, admin.ImportChangedPasswordHash, false),
		},
		{
			name: "a hash given to a user without one names the hash",
			stored: func(in *admin.ImportedUser) {
				in.PasswordHash = nil
			},
			change: func(_ *testing.T, in *admin.ImportedUser) { in.PasswordHash = slices.Clone(importHashes[0]) },
			assert: reports(admin.ImportUpdated, admin.ImportChangedPasswordHash, false),
		},
		{
			name:   "a username in another letter case names the username",
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Username = strings.ToUpper(in.Username) },
			assert: reports(admin.ImportUpdated, admin.ImportChangedUsername, false),
		},
		{
			name:   "an email in another letter case names the email",
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Email = strings.ToUpper(in.Email) },
			assert: reports(admin.ImportUpdated, admin.ImportChangedEmail, false),
		},
		{
			name: "a removed email names the email",
			change: func(_ *testing.T, in *admin.ImportedUser) {
				in.Email, in.EmailVerifiedAt = "", time.Time{}
			},
			assert: reports(admin.ImportUpdated, admin.ImportChangedEmail, false),
		},
		{
			name:   "a deactivation names the flag and reports the deactivation",
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Active = false },
			assert: reports(admin.ImportUpdated, admin.ImportChangedActive, true),
		},
		{
			name:   "a reactivation names the flag and reports no deactivation",
			stored: func(in *admin.ImportedUser) { in.Active = false },
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Active = true },
			assert: reports(admin.ImportUpdated, admin.ImportChangedActive, false),
		},
		{
			name: "an inactive user imported inactive again names nothing",
			stored: func(in *admin.ImportedUser) {
				in.Active = false
			},
			change: func(_ *testing.T, in *admin.ImportedUser) { in.Name = "Still away" },
			assert: reports(admin.ImportUpdated, 0, false),
		},
		{
			name: "every security-relevant field at once names all four",
			change: func(t *testing.T, in *admin.ImportedUser) {
				in.PasswordHash = slices.Clone(importHashes[1])
				in.Active = false
				in.Username = username(t, 60)
				in.Email = email(t, 60)
			},
			assert: reports(admin.ImportUpdated, admin.ImportChangedPasswordHash|admin.ImportChangedActive|
				admin.ImportChangedUsername|admin.ImportChangedEmail, true),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)

			in := importedUser(t, 0)
			if tc.stored != nil {
				tc.stored(&in)
			}

			res, err := f.Importer().ImportUser(ctx, cloneImport(in), admin.UsernameRelease{})
			require.NoError(t, err, "the case could not import the user it needs (reason matched: %s)", reasonOf(err))
			require.Equal(t, admin.ImportResult{Outcome: admin.ImportCreated}, res,
				"a creation names no changed field and reports no deactivation")

			changed := cloneImport(in)
			tc.change(t, &changed)

			res, err = f.Importer().ImportUser(ctx, cloneImport(changed), admin.UsernameRelease{})
			require.NoError(t, err, "the second import was refused (reason matched: %s)", reasonOf(err))
			tc.assert(t, res)
			requireImported(ctx, t, f, changed)

			res, err = f.Importer().ImportUser(ctx, cloneImport(changed), admin.UsernameRelease{})
			require.NoError(t, err)
			assert.Equal(t, admin.ImportResult{Outcome: admin.ImportUnchanged}, res,
				"re-importing what is stored names no changed field")
		})
	}
}

// runImportChangeRaceCase checks that the change report describes the write
// it comes with, under concurrency: several imports of one existing user,
// each with the same new hash and a deactivation, race. Exactly one writes,
// and it alone names the hash and the flag and reports the deactivation;
// every other finds the values stored and names nothing. A store that
// compares against a value read outside the lock it writes under reports the
// change more than once, and the importer would then end the user's sign-ins
// once per report. The race repeats over a fresh user each round.
func runImportChangeRaceCase(t *testing.T, newFixture Factory) {
	t.Helper()
	t.Parallel()

	const importers = 4

	ctx := t.Context()
	f := newFixture(t)

	for round := range raceRounds {
		in := importedUser(t, round)

		res, err := f.Importer().ImportUser(ctx, cloneImport(in), admin.UsernameRelease{})
		require.NoError(t, err, "round %d: the case could not import the user it needs (reason matched: %s)",
			round, reasonOf(err))
		require.Equal(t, admin.ImportCreated, res.Outcome)

		changed := cloneImport(in)
		changed.PasswordHash = slices.Clone(importHashes[1])
		changed.Active = false

		results := make([]admin.ImportResult, importers)
		errs := together(t, importers, func(i int) error {
			r, err := f.Importer().ImportUser(ctx, cloneImport(changed), admin.UsernameRelease{})
			results[i] = r

			return err
		})

		reported := 0

		for i, err := range errs {
			require.NoError(t, err, "round %d: a concurrent import of the same user must not fail "+
				"(reason matched: %s)", round, reasonOf(err))

			switch results[i] {
			case admin.ImportResult{
				Outcome: admin.ImportUpdated, Changed: admin.ImportChangedPasswordHash | admin.ImportChangedActive,
				Deactivated: true,
			}:
				reported++
			case admin.ImportResult{Outcome: admin.ImportUnchanged}:
			default:
				t.Errorf("round %d: import %d reported %v changing %v (deactivated %v), want the change "+
					"reported once and every other import unchanged", round, i, results[i].Outcome,
					results[i].Changed.Fields(), results[i].Deactivated)
			}
		}

		require.Equal(t, 1, reported, "round %d: exactly one concurrent import reports the change", round)
		requireImported(ctx, t, f, changed)
	}
}
