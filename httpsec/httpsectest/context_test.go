package httpsectest

import (
	"context"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/authenticate"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/pkg/clock"
)

// TestRealm_Context and TestRealm_Context_FailsClosed share a SUT but not a
// shape: the failure rows hand the call a recordingTB and a realm built
// elsewhere, which the success table has no use for.

type ctxProbeKey struct{}

func TestRealm_Context(t *testing.T) {
	t.Parallel()

	fixed := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

	type testCase struct {
		name    string
		entries []Entry
		ctx     func(ctx context.Context) context.Context // nil means identity
		assert  func(t *testing.T, parent, got context.Context, before, after time.Time)
	}

	cases := []testCase{
		{
			name:    "publishes the principal",
			entries: []Entry{User("u")},
			assert: func(t *testing.T, _, got context.Context, _, _ time.Time) {
				p, ok := identity.PrincipalFromContext(got)
				require.True(t, ok)
				assert.Equal(t, identity.UserID("u"), p.ID)
			},
		},
		{
			name:    "publishes the authentication with the same principal and an id",
			entries: []Entry{User("u")},
			assert: func(t *testing.T, _, got context.Context, _, _ time.Time) {
				auth, ok := authenticate.AuthenticationFromContext(got)
				require.True(t, ok)
				require.NotNil(t, auth.Principal)
				assert.Equal(t, identity.UserID("u"), auth.Principal.ID)
				assert.NotZero(t, auth.ID)
			},
		},
		{
			name:    "keeps a parent value",
			entries: []Entry{User("u")},
			ctx: func(ctx context.Context) context.Context {
				return context.WithValue(ctx, ctxProbeKey{}, "kept")
			},
			assert: func(t *testing.T, _, got context.Context, _, _ time.Time) {
				assert.Equal(t, "kept", got.Value(ctxProbeKey{}))
			},
		},
		{
			name:    "a cancelled parent closes the derived context",
			entries: []Entry{User("u")},
			ctx: func(ctx context.Context) context.Context {
				c, cancel := context.WithCancel(ctx)
				cancel()

				return c
			},
			assert: func(t *testing.T, _, got context.Context, _, _ time.Time) {
				select {
				case <-got.Done():
					assert.ErrorIs(t, got.Err(), context.Canceled)
				default:
					t.Fatal("the derived context is not done")
				}
			},
		},
		{
			name:    "a fixed clock sets the time",
			entries: []Entry{User("u"), WithClock(clockwork.NewFakeClockAt(fixed))},
			assert: func(t *testing.T, _, got context.Context, _, _ time.Time) {
				auth, ok := authenticate.AuthenticationFromContext(got)
				require.True(t, ok)
				assert.True(t, auth.Time.Equal(fixed), "got %v", auth.Time)
			},
		},
		{
			name:    "the system clock is the default",
			entries: []Entry{User("u")},
			assert: func(t *testing.T, _, got context.Context, before, after time.Time) {
				auth, ok := authenticate.AuthenticationFromContext(got)
				require.True(t, ok)
				assert.False(t, auth.Time.Before(before), "time %v before %v", auth.Time, before)
				assert.False(t, auth.Time.After(after), "time %v after %v", auth.Time, after)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			realm := NewRealm(t, tc.entries...)
			require.NotNil(t, realm)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			before := time.Now()
			got := realm.Context(t, ctx, "u")
			after := time.Now()

			tc.assert(t, ctx, got, before, after)
		})
	}
}

func TestRealm_Context_FailsClosed(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		realm  func(t testing.TB) *Realm
		key    string
		assert func(t *testing.T, rec *recordingTB, parent, got context.Context)
	}

	cases := []testCase{
		{
			name:  "undeclared key reports and returns the context unchanged",
			realm: func(t testing.TB) *Realm { return NewRealm(t, User("u")) },
			key:   "ghost",
			assert: func(t *testing.T, rec *recordingTB, parent, got context.Context) {
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], `"ghost"`)
				assert.Equal(t, parent, got)
				_, ok := identity.PrincipalFromContext(got)
				assert.False(t, ok)
			},
		},
		{
			name:  "nil realm reports and returns the context unchanged",
			realm: func(testing.TB) *Realm { return nil },
			key:   "u",
			assert: func(t *testing.T, rec *recordingTB, parent, got context.Context) {
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "realm is nil")
				assert.Equal(t, parent, got)
				_, ok := identity.PrincipalFromContext(got)
				assert.False(t, ok)
			},
		},
		{
			name: "closed realm reports and returns the context unchanged",
			realm: func(t testing.TB) *Realm {
				var r *Realm

				t.(*testing.T).Run("owner", func(t *testing.T) { r = NewRealm(t, User("u")) })

				return r
			},
			key: "u",
			assert: func(t *testing.T, rec *recordingTB, parent, got context.Context) {
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "realm used after its test ended")
				assert.Equal(t, parent, got)
				_, ok := identity.PrincipalFromContext(got)
				assert.False(t, ok)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &recordingTB{TB: t}
			parent := t.Context()

			got := tc.realm(t).Context(rec, parent, tc.key)
			tc.assert(t, rec, parent, got)
		})
	}
}

func TestWithClock(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name    string
		entries []Entry
		assert  func(t *testing.T, rec *recordingTB, realm *Realm)
	}

	fake := clockwork.NewFakeClock()

	cases := []testCase{
		{
			name:    "nil clock fails construction",
			entries: []Entry{User("u"), WithClock(nil)},
			assert: func(t *testing.T, rec *recordingTB, realm *Realm) {
				assert.Nil(t, realm)
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "nil clock")
			},
		},
		{
			name:    "given twice fails construction",
			entries: []Entry{User("u"), WithClock(fake), WithClock(fake)},
			assert: func(t *testing.T, rec *recordingTB, realm *Realm) {
				assert.Nil(t, realm)
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "clock given twice")
			},
		},
		{
			name:    "the system clock then another fails construction",
			entries: []Entry{User("u"), WithClock(clock.System()), WithClock(fake)},
			assert: func(t *testing.T, rec *recordingTB, realm *Realm) {
				assert.Nil(t, realm)
				require.Len(t, rec.failures, 1)
				assert.Contains(t, rec.failures[0], "twice")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rec := &recordingTB{TB: t}
			realm := NewRealm(rec, tc.entries...)
			tc.assert(t, rec, realm)
		})
	}
}
