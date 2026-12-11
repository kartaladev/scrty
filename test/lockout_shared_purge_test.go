package test_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/postgres"
	gormdb "gorm.io/gorm"

	"github.com/kartaladev/scrty/internal/must"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
	"github.com/kartaladev/scrty/store/gormstore"
	"github.com/kartaladev/scrty/store/migrate"
	"github.com/kartaladev/scrty/store/pgxstore"
	"github.com/kartaladev/scrty/store/sqlstore"
	"github.com/kartaladev/scrty/test"
)

// TestLockoutPurge_SharedStoreKeepsWhatAnotherPolicyCounts is the
// expiry-sweeping requirement "A lockout purge keeps what another policy on
// the same store still counts": two lockout policies with different windows,
// or different failure-streak retentions, over one store, where the shorter
// one's purge runs. Each row is one store and one of the requirement's
// scenarios.
func TestLockoutPurge_SharedStoreKeepsWhatAnotherPolicyCounts(t *testing.T) {
	t.Parallel()

	const day = 24 * time.Hour
	start := time.Date(2030, 1, 1, 10, 0, 0, 0, time.UTC)
	ada := policy.IdentifierKey("ada")

	memoryStore := func(*testing.T) lockout.Store { return must.Must(lockout.NewMemoryAttemptStore()) }
	migrated := func(t *testing.T) test.PostgresConn {
		t.Helper()

		set := migrate.SecurityState()

		return test.RunTestPostgres(t, test.WithTestPostgresMigrations(set.FS(), set.Dir, set.VersionTable))
	}
	sqlStore := func(t *testing.T) lockout.Store {
		t.Helper()

		return must.Must(sqlstore.NewAttemptStore(migrated(t).DB))
	}
	pgxStore := func(t *testing.T) lockout.Store {
		t.Helper()

		pool, err := pgxpool.New(t.Context(), migrated(t).DSN)
		require.NoError(t, err)
		t.Cleanup(pool.Close)

		return must.Must(pgxstore.NewAttemptStore(pool))
	}
	gormStore := func(t *testing.T) lockout.Store {
		t.Helper()

		db, err := gormdb.Open(postgres.Open(migrated(t).DSN), &gormdb.Config{DisableAutomaticPing: true})
		require.NoError(t, err)
		sqlDB, err := db.DB()
		require.NoError(t, err)
		t.Cleanup(func() { _ = sqlDB.Close() })

		return must.Must(gormstore.NewAttemptStore(db))
	}

	// windows is the "Hourly and daily policies share a table" scenario: the
	// daily policy charges ada five failures two hours ago, the hourly
	// policy's purge runs now, and the daily policy still denies ada.
	windows := func(t *testing.T, store lockout.Store) {
		t.Helper()

		ctx := t.Context()
		clk := clockwork.NewFakeClockAt(start.Add(-2 * time.Hour))
		daily, err := lockout.New(lockout.WithAttemptStore(store), lockout.WithClock(clk), lockout.WithSliding(5, day))
		require.NoError(t, err)
		hourly, err := lockout.New(lockout.WithAttemptStore(store), lockout.WithClock(clk),
			lockout.WithSliding(5, time.Hour))
		require.NoError(t, err)

		for i := range 5 {
			c, err := daily.Charge(ctx, ada, ada)
			require.NoError(t, err, "charge %d", i)
			require.True(t, c.Admitted, "charge %d", i)
		}
		clk.Advance(2 * time.Hour)

		_, err = lockout.ExpiryTask(hourly).Run(ctx)
		require.NoError(t, err)

		n, err := store.FailureCount(ctx, ada.String(), start.Add(-day))
		require.NoError(t, err)
		assert.Equal(t, 5, n, "the hourly policy's purge removed failures the daily policy still counts")
		d := daily.Evaluate(ctx, &policy.Input{Username: "ada", Now: clk.Now()})
		assert.Equal(t, policy.Deny, d.Outcome, "the daily policy no longer denies ada after another policy's purge")
	}

	// streaks is the "Streaks of two retentions" scenario: a count kept by
	// the 30-day policy has its newest failure 10 days ago, and the 7-day
	// policy's purge runs now.
	streaks := func(t *testing.T, store lockout.Store) {
		t.Helper()

		ctx := t.Context()
		clk := clockwork.NewFakeClockAt(start.Add(-10 * day))
		monthly, err := lockout.New(lockout.WithAttemptStore(store), lockout.WithClock(clk),
			lockout.WithFailureStreakLimit(lockout.NISTFailureStreakLimit),
			lockout.WithFailureStreakRetention(30*day))
		require.NoError(t, err)
		weekly, err := lockout.New(lockout.WithAttemptStore(store), lockout.WithClock(clk),
			lockout.WithFailureStreakLimit(lockout.NISTFailureStreakLimit),
			lockout.WithFailureStreakRetention(7*day))
		require.NoError(t, err)

		require.NoError(t, monthly.RecordFailure(ctx, ada))
		clk.Advance(10 * day)

		_, err = lockout.ExpiryTask(weekly).Run(ctx)
		require.NoError(t, err)

		got, err := store.FailureStreak(ctx, ada.String(), clk.Now().Add(-30*day))
		require.NoError(t, err)
		assert.Equal(t, 1, got.Failures, "the 7-day policy's purge removed a count the 30-day policy still keeps")
	}

	// heldIdentifiers is the security-policy scenario "Durable store" of
	// "Held identifiers stay in the default attempt store until cleared": three
	// identifiers are held by a cap of 6, a year passes, and the login for a
	// new username is judged on its own failures, not refused because the
	// store is full of holds (a durable store has no identifier cap).
	heldIdentifiers := func(t *testing.T, store lockout.Store) {
		t.Helper()

		ctx := t.Context()
		clk := clockwork.NewFakeClockAt(start)
		p, err := lockout.New(lockout.WithAttemptStore(store), lockout.WithClock(clk), lockout.WithFailureStreakLimit(6))
		require.NoError(t, err)

		for _, name := range []string{"ada", "bob", "cy"} {
			key := policy.IdentifierKey(name)
			for range 6 {
				require.NoError(t, p.RecordFailure(ctx, key))
			}
			held := p.Evaluate(ctx, &policy.Input{Username: name, Now: clk.Now()})
			require.Equal(t, policy.Deny, held.Outcome, "%s was not held after 6 failures", name)
		}

		clk.Advance(365 * day)
		newcomer := policy.IdentifierKey("dee")

		d := p.Evaluate(ctx, &policy.Input{Username: "dee", Now: clk.Now()})
		assert.Equal(t, policy.Allow, d.Outcome, "a new identifier was refused although it has no failures: %v", d.Reason)
		assert.NotErrorIs(t, d.Reason, lockout.ErrAttemptStoreFull)

		c, err := p.Charge(ctx, newcomer, newcomer)
		require.NoError(t, err, "a new identifier's charge was refused by a store holding other identifiers")
		assert.True(t, c.Admitted, "a new identifier's charge was not admitted")
	}

	type testCase struct {
		name     string
		store    func(t *testing.T) lockout.Store
		scenario func(t *testing.T, store lockout.Store)
	}

	cases := []testCase{
		{name: "memory, hourly and daily policies", store: memoryStore, scenario: windows},
		{name: "sqlstore, hourly and daily policies", store: sqlStore, scenario: windows},
		{name: "pgx, hourly and daily policies", store: pgxStore, scenario: windows},
		{name: "gorm, hourly and daily policies", store: gormStore, scenario: windows},
		{name: "memory, streaks of two retentions", store: memoryStore, scenario: streaks},
		{name: "sqlstore, streaks of two retentions", store: sqlStore, scenario: streaks},
		{name: "pgx, streaks of two retentions", store: pgxStore, scenario: streaks},
		{name: "gorm, streaks of two retentions", store: gormStore, scenario: streaks},
		{name: "sqlstore, held identifiers and a new username", store: sqlStore, scenario: heldIdentifiers},
		{name: "pgx, held identifiers and a new username", store: pgxStore, scenario: heldIdentifiers},
		{name: "gorm, held identifiers and a new username", store: gormStore, scenario: heldIdentifiers},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.scenario(t, tc.store(t))
		})
	}
}
