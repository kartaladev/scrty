package admin_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// policyFunc is a consumer username policy written as a function.
type policyFunc func(username string) error

func (f policyFunc) CheckUsername(username string) error { return f(username) }

// countingPolicy is a consumer policy that refuses every username and counts
// how often it was asked.
type countingPolicy struct{ calls atomic.Int32 }

func (p *countingPolicy) CheckUsername(string) error {
	p.calls.Add(1)

	return errors.New("refused")
}

// bannedNameError is a consumer policy's own error type, which quotes the
// username it refused.
type bannedNameError struct{ name string }

func (e *bannedNameError) Error() string { return fmt.Sprintf("username %q is banned", e.name) }

// expectRenameRead expects the read Users.Update makes before a change that
// names a username, to tell a re-sent username from a new one: it answers
// adaBefore, stored as ada, under userID at version.
func expectRenameRead(s *MockUserStore, userID identity.UserID, version int64) {
	stored := adaBefore
	stored.ID, stored.Version = userID, version
	s.EXPECT().GetUser(gomock.Any(), userID).Return(stored, nil)
}

// The usernames of the policy tests. zwspName holds U+200B ZERO WIDTH SPACE,
// which the default policy refuses.
const (
	policyName = "alice"
	zwspName   = policyName + "\u200b"
)

func TestDefaultUsernamePolicy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		username string
		assert   func(t *testing.T, err error)
	}

	ok := func(t *testing.T, err error) { require.NoError(t, err) }
	refused := func(t *testing.T, err error) {
		require.ErrorIs(t, err, admin.ErrInvalidInput)
		assert.NotContains(t, err.Error(), policyName, "a refusal never quotes the username")
	}

	cases := []testCase{
		{name: "ASCII", username: policyName, assert: ok},
		{name: "precomposed accent U+00E9", username: "jos\u00e9", assert: ok},
		{name: "Devanagari in NFC with combining marks", username: "\u0928\u092e\u0938\u094d\u0924\u0947", assert: ok},
		{name: "combining mark with no precomposed form", username: "q\u0307", assert: ok},
		{name: "U+3164 HANGUL FILLER is not Cf, a documented gap", username: "ali\u3164ce", assert: ok},
		{name: "U+200B ZERO WIDTH SPACE at the end", username: zwspName, assert: refused},
		{name: "U+FEFF inside", username: "ali\ufeffce", assert: refused},
		{name: "U+200D ZERO WIDTH JOINER inside", username: "ali\u200dce", assert: refused},
		{name: "U+2060 WORD JOINER", username: "alice\u2060", assert: refused},
		{name: "U+00AD SOFT HYPHEN inside", username: "ali\u00adce", assert: refused},
		{name: "decomposed accent is not NFC", username: "jose\u0301", assert: refused},
		{name: "invalid UTF-8", username: "alice\xff", assert: refused},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.assert(t, admin.DefaultUsernamePolicy().CheckUsername(tc.username))
		})
	}
}

func TestUsers_UsernamePolicyApplies(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// policy replaces the default policy when set.
		policy admin.UsernamePolicy
		setup  func(s *MockUserStore, im *MockImportStore)
		run    func(t *testing.T, u *admin.Users, im *admin.Importer) error
		assert func(t *testing.T, err error)
	}

	stored := func(username string, version int64) admin.User {
		return admin.User{ID: eventUser, Username: username, Active: true, Version: version}
	}
	create := func(username string) func(*testing.T, *admin.Users, *admin.Importer) error {
		return func(t *testing.T, u *admin.Users, _ *admin.Importer) error {
			_, err := u.Create(actorCtx(t), admin.NewUser{Username: username})

			return err
		}
	}
	rename := func(username string) func(*testing.T, *admin.Users, *admin.Importer) error {
		return func(t *testing.T, u *admin.Users, _ *admin.Importer) error {
			_, err := u.Update(actorCtx(t), eventUser, 4, admin.UserChange{Username: ptr(username)})

			return err
		}
	}
	refusedNoWrite := func(t *testing.T, err error) {
		require.ErrorIs(t, err, admin.ErrInvalidInput)
		assert.NotContains(t, err.Error(), policyName, "a refusal never quotes the username")
	}

	cases := []testCase{
		{
			name:   "create with U+200B is refused before the store",
			setup:  func(*MockUserStore, *MockImportStore) {},
			run:    create(zwspName),
			assert: refusedNoWrite,
		},
		{
			name: "create with an accepted name reaches the store",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().CreateUser(gomock.Any(), gomock.Any()).Return(stored(policyName, 1), nil)
			},
			run:    create(policyName),
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "rename to a refused name is refused before the write",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored("ada", 4), nil)
			},
			run:    rename(zwspName),
			assert: refusedNoWrite,
		},
		{
			name: "rename to a refused name differing from the stored one only in case is refused",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored("Alice\u200b", 4), nil)
			},
			run:    rename(zwspName),
			assert: refusedNoWrite,
		},
		{
			name: "re-sent stored name the default policy refuses succeeds",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored(zwspName, 4), nil)
				s.EXPECT().
					UpdateUser(gomock.Any(), eventUser, int64(4), admin.UserChange{Username: ptr(zwspName)}, admin.UsernameRelease{}).
					Return(stored(zwspName, 5), false, nil)
			},
			run:    rename(zwspName),
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name:   "re-sent stored name does not consult the policy",
			policy: &countingPolicy{},
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored(policyName, 4), nil)
				s.EXPECT().UpdateUser(gomock.Any(), eventUser, int64(4), gomock.Any(), admin.UsernameRelease{}).
					Return(stored(policyName, 5), false, nil)
			},
			run:    rename(policyName),
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "a concurrent rename between the read and the write is the version conflict",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				// The read sees version 4; another caller renames the user
				// before the write, which the store's version check refuses.
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored(zwspName, 4), nil)
				s.EXPECT().UpdateUser(gomock.Any(), eventUser, int64(4), gomock.Any(), admin.UsernameRelease{}).
					Return(admin.User{}, false, admin.ErrStaleUpdate)
			},
			run: rename(zwspName),
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, err, admin.ErrInvalidInput)
			},
		},
		{
			name: "a read at another version is the version conflict before the policy and the write",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(stored(zwspName, 5), nil)
			},
			run: rename(zwspName),
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, admin.ErrStaleUpdate)
				assert.NotErrorIs(t, err, admin.ErrInvalidInput)
			},
		},
		{
			name: "a failed read fails the rename and writes nothing",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().GetUser(gomock.Any(), eventUser).Return(admin.User{}, admin.ErrNotFound)
			},
			run:    rename(policyName),
			assert: func(t *testing.T, err error) { require.ErrorIs(t, err, admin.ErrNotFound) },
		},
		{
			name: "an update naming no username reads nothing for the policy",
			setup: func(s *MockUserStore, _ *MockImportStore) {
				s.EXPECT().UpdateUser(gomock.Any(), eventUser, int64(4), gomock.Any(), admin.UsernameRelease{}).
					Return(stored(policyName, 5), false, nil)
			},
			run: func(t *testing.T, u *admin.Users, _ *admin.Importer) error {
				_, err := u.Update(actorCtx(t), eventUser, 4, admin.UserChange{Name: ptr("Alice")})

				return err
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
		{
			name: "import with U+200B is not checked by the policy",
			setup: func(_ *MockUserStore, im *MockImportStore) {
				im.EXPECT().ImportUser(gomock.Any(), gomock.Any(), admin.UsernameRelease{}).Return(admin.ImportResult{Outcome: admin.ImportCreated}, nil)
			},
			run: func(t *testing.T, _ *admin.Users, im *admin.Importer) error {
				u := importedAda()
				u.Username = zwspName
				_, err := im.Import(actorCtx(t), u)

				return err
			},
			assert: func(t *testing.T, err error) { require.NoError(t, err) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store, imports, rec := NewMockUserStore(ctrl), NewMockImportStore(ctrl), NewMockRecognizer(ctrl)
			rec.EXPECT().Recognizes(gomock.Any()).Return(true).AnyTimes()
			tc.setup(store, imports)

			var opts []admin.UsersOption
			if tc.policy != nil {
				opts = append(opts, admin.WithUsernamePolicy(tc.policy))
			}

			im, err := admin.NewImporter(imports, rec)
			require.NoError(t, err)

			tc.assert(t, tc.run(t, newUsers(t, store, opts...), im))

			if p, ok := tc.policy.(*countingPolicy); ok {
				assert.Zero(t, p.calls.Load(), "the policy was consulted")
			}
		})
	}
}

func TestWithUsernamePolicy(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name     string
		opts     []admin.UsersOption
		username string
		setup    func(s *MockUserStore)
		// assert receives NewUsers' error, or Create's when NewUsers succeeded.
		assert func(t *testing.T, constructed bool, err error)
	}

	errBanned := errors.New("banned")
	acceptAll := policyFunc(func(string) error { return nil })
	created := func(s *MockUserStore) {
		s.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
			DoAndReturn(func(_ context.Context, nu admin.NewUser) (admin.User, error) {
				return admin.User{ID: nu.ID, Username: nu.Username, Active: true, Version: 1}, nil
			})
	}
	configError := func(t *testing.T, constructed bool, err error) {
		assert.False(t, constructed)
		require.ErrorIs(t, err, admin.ErrConfig)
	}
	redacted := func(t *testing.T, constructed bool, err error) {
		require.True(t, constructed)
		require.ErrorIs(t, err, admin.ErrInvalidInput)
		assert.NotContains(t, err.Error(), policyName, "a refusal never quotes the username")

		for _, other := range []error{
			admin.ErrAlreadyExists, admin.ErrNotFound, admin.ErrStaleUpdate, admin.ErrConfig, errBanned,
		} {
			assert.NotErrorIs(t, err, other, "a refusal matches ErrInvalidInput only")
		}

		var exists admin.AlreadyExistsError
		assert.False(t, errors.As(err, &exists), "a refusal is never an AlreadyExistsError")
	}

	cases := []testCase{
		{name: "nil", opts: []admin.UsersOption{admin.WithUsernamePolicy(nil)}, setup: func(*MockUserStore) {}, assert: configError},
		{
			name: "typed nil", opts: []admin.UsersOption{admin.WithUsernamePolicy((*countingPolicy)(nil))},
			setup: func(*MockUserStore) {}, assert: configError,
		},
		{
			name:  "given twice",
			opts:  []admin.UsersOption{admin.WithUsernamePolicy(acceptAll), admin.WithUsernamePolicy(admin.DefaultUsernamePolicy())},
			setup: func(*MockUserStore) {}, assert: configError,
		},
		{
			name:     "a consumer policy allowing U+200D creates the user",
			opts:     []admin.UsersOption{admin.WithUsernamePolicy(acceptAll)},
			username: "ali\u200dce",
			setup:    created,
			assert: func(t *testing.T, constructed bool, err error) {
				require.True(t, constructed)
				require.NoError(t, err)
			},
		},
		{
			name:     "an accept-all policy keeps the fixed checks",
			opts:     []admin.UsersOption{admin.WithUsernamePolicy(acceptAll)},
			username: " alice",
			setup:    func(*MockUserStore) {},
			assert: func(t *testing.T, constructed bool, err error) {
				require.True(t, constructed)
				require.ErrorIs(t, err, admin.ErrInvalidInput)
			},
		},
		{
			name:     "an accept-all policy cannot relax case-insensitive uniqueness",
			opts:     []admin.UsersOption{admin.WithUsernamePolicy(acceptAll)},
			username: "ADA",
			setup: func(s *MockUserStore) {
				// The store holds ada and refuses ADA ignoring case.
				s.EXPECT().CreateUser(gomock.Any(), gomock.Any()).
					Return(admin.User{}, admin.AlreadyExistsError{Field: admin.FieldUsername})
			},
			assert: func(t *testing.T, constructed bool, err error) {
				require.True(t, constructed)

				var exists admin.AlreadyExistsError
				require.ErrorAs(t, err, &exists)
				assert.Equal(t, admin.FieldUsername, exists.Field)
			},
		},
		{
			name: "a policy error quoting the username is redacted and reachable by errors.As",
			opts: []admin.UsersOption{admin.WithUsernamePolicy(policyFunc(func(u string) error {
				return fmt.Errorf("policy: %w", &bannedNameError{name: u})
			}))},
			username: policyName,
			setup:    func(*MockUserStore) {},
			assert: func(t *testing.T, constructed bool, err error) {
				redacted(t, constructed, err)

				var banned *bannedNameError
				require.ErrorAs(t, err, &banned)
				assert.Equal(t, policyName, banned.name)
			},
		},
		{
			name: "a policy error wrapping a consumer sentinel matches ErrInvalidInput only",
			opts: []admin.UsersOption{admin.WithUsernamePolicy(policyFunc(func(u string) error {
				return fmt.Errorf("%s: %w", u, errBanned)
			}))},
			username: policyName, setup: func(*MockUserStore) {}, assert: redacted,
		},
		{
			name: "a policy returning ErrAlreadyExists is ErrInvalidInput only",
			opts: []admin.UsersOption{admin.WithUsernamePolicy(policyFunc(func(string) error {
				return admin.ErrAlreadyExists
			}))},
			username: policyName, setup: func(*MockUserStore) {}, assert: redacted,
		},
		{
			name: "a policy returning an AlreadyExistsError is ErrInvalidInput only",
			opts: []admin.UsersOption{admin.WithUsernamePolicy(policyFunc(func(string) error {
				return admin.AlreadyExistsError{Field: admin.FieldUsername}
			}))},
			username: policyName, setup: func(*MockUserStore) {}, assert: redacted,
		},
		{
			name:     "the default policy is the one in force without the option",
			username: zwspName,
			setup:    func(*MockUserStore) {},
			assert: func(t *testing.T, constructed bool, err error) {
				require.True(t, constructed)
				require.ErrorIs(t, err, admin.ErrInvalidInput)
				assert.NotContains(t, err.Error(), policyName)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			store := NewMockUserStore(gomock.NewController(t))
			tc.setup(store)

			u, err := admin.NewUsers(store, tc.opts...)
			if err != nil {
				tc.assert(t, false, err)

				return
			}

			_, err = u.Create(actorCtx(t), admin.NewUser{Username: tc.username})
			tc.assert(t, true, err)
		})
	}
}
