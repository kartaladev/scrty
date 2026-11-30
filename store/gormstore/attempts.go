package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	"github.com/kartaladev/scrty/internal/idgen"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/policy"
	"github.com/kartaladev/scrty/policy/lockout"
)

// AttemptStore keeps failed login attempts in the scrty_login_attempts table the
// migrate package creates, one row per failure, so every replica counts the
// same failures. It also keeps each identifier's consecutive-failure streak in
// the scrty_login_failure_streaks table, one row per identifier. It implements
// lockout.Store (policy.AttemptStore and the streaks) and lockout.AttemptReaper, and
// is safe for concurrent use.
//
// The string every method takes is an attempt key's text
// (policy.AttemptKey.String, such as "user:<id>" or "name:<identifier>"),
// stored in the tables' username column and matched byte for byte, never
// folded or trimmed. Every instant comes from the caller.
type AttemptStore struct{ c *config }

// NewAttemptStore returns a durable login-attempt store on db.
//
// Each failure's row is keyed by an identifier the store mints. It honours
// WithTxResolver and WithIDGenerator (default id.NewV7Generator), and refuses
// any other option.
//
// Limits, stated: PostgreSQL text cannot hold a NUL byte or invalid UTF-8. A
// failure recorded for an identifier holding either is refused with an error
// that does not echo it, and nothing is written; the identifier is never
// truncated or altered into another. A streak failure for such an identifier
// is refused the same way, and its streak reads as none. Counting or resetting
// such an identifier matches nothing. Stored times are UTC, truncated to the microsecond.
func NewAttemptStore(db *gorm.DB, opts ...Option) (*AttemptStore, error) {
	c, err := newConfig(db, opts, optIDGenerator)
	if err != nil {
		return nil, err
	}

	return &AttemptStore{c: c}, nil
}

// RecordFailure records one failure for username at at: one INSERT.
func (s *AttemptStore) RecordFailure(ctx context.Context, username string, at time.Time) error {
	const op = "record login failure"

	if err := storekit.CheckStorable(storekit.Text("username", username)); err != nil {
		return failed(op, err)
	}
	rowID, err := idgen.New(s.c.ids)
	if err != nil {
		return failed(op, err)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	row := loginAttemptRow{ID: rowID, Username: username, AttemptedAt: storekit.Time(at)}
	if err := q.Create(&row).Error; err != nil {
		return failed(op, err)
	}

	return nil
}

// Reset clears username's failures and its streak, hold included, in one
// statement; one with none is not an error.
func (s *AttemptStore) Reset(ctx context.Context, username string) error {
	if !storekit.Storable(username) {
		return nil
	}

	const op = "reset login failures"

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	if err := q.Exec(pgschema.AttemptAndStreakDeleteByUsername, username).Error; err != nil {
		return failed(op, err)
	}

	return nil
}

// FailureCount counts username's failures recorded strictly after since.
func (s *AttemptStore) FailureCount(ctx context.Context, username string, since time.Time) (int, error) {
	const op = "count login failures"

	if !storekit.Storable(username) {
		return 0, nil
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return 0, failed(op, err)
	}
	var n int64
	err = q.Model(&loginAttemptRow{}).
		Where("username = ? AND attempted_at > ?", username, storekit.Time(since)).
		Count(&n).Error
	if err != nil {
		return 0, failed(op, err)
	}

	return int(n), nil
}

// DeleteAttemptsBefore removes every failure recorded strictly before
// retainSince. A zero retainSince is refused with
// lockout.ErrRetainSinceRequired, and nothing is deleted.
func (s *AttemptStore) DeleteAttemptsBefore(ctx context.Context, retainSince time.Time) (int, error) {
	if retainSince.IsZero() {
		return 0, lockout.ErrRetainSinceRequired
	}

	return deleteWhere[loginAttemptRow](ctx, s.c, "purge login failures",
		"attempted_at < ?", storekit.Time(retainSince))
}

var (
	_ lockout.Store              = (*AttemptStore)(nil)
	_ lockout.AttemptReaper      = (*AttemptStore)(nil)
	_ policy.AttemptPairRecorder = (*AttemptStore)(nil)
)

// AddStreakFailure adds one failure at at to username's streak, in one
// conditional upsert, and returns the streak after it. setHold is true only
// for the write that brings a streak not yet held to limit or above.
//
// The statement locks an existing streak before advancing it, so concurrent
// adds count exactly and exactly one reports setting the hold. A streak another
// writer creates between this write's snapshot and its insert makes the
// statement return no row, and it runs again while ctx is live, up to
// pgschema.StreakAddMaxRuns.
//
// Isolation: the count is exact only at READ COMMITTED, so on the pool each
// run is a READ COMMITTED transaction of its own, whatever the database's
// default is. Inside a caller's transaction stronger than READ COMMITTED it
// refuses with an error wrapping ErrIsolationTooStrong and naming the
// isolation, writes nothing and leaves the transaction usable.
func (s *AttemptStore) AddStreakFailure(
	ctx context.Context, username string, at, since time.Time, limit int,
) (lockout.FailureStreak, bool, error) {
	const op = "add to login failure streak"

	if err := storekit.CheckStorable(storekit.Text("username", username)); err != nil {
		return lockout.FailureStreak{}, false, failed(op, err)
	}

	q, ambient, err := s.c.conn(ctx)
	if err != nil {
		return lockout.FailureStreak{}, false, failed(op, err)
	}
	if ambient {
		if err := requireReadCommitted(ctx, q); err != nil {
			return lockout.FailureStreak{}, false, failed(op, err)
		}
	}

	for range pgschema.StreakAddMaxRuns {
		if err := ctx.Err(); err != nil {
			return lockout.FailureStreak{}, false, failed(op, err)
		}

		rowID, err := idgen.New(s.c.ids)
		if err != nil {
			return lockout.FailureStreak{}, false, failed(op, err)
		}

		var (
			got     lockout.FailureStreak
			heldAt  *time.Time
			setHold bool
		)
		run := func(q *gorm.DB) error {
			return scanRow(q.Raw(pgschema.StreakAdd,
				rowID, username, storekit.Time(at), storekit.Time(since), limit,
			), &got.Failures, &got.Newest, &heldAt, &setHold)
		}
		if ambient {
			err = run(q)
		} else {
			err = readCommitted(ctx, q, run)
		}
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return lockout.FailureStreak{}, false, failed(op, err)
		}
		got.Newest = got.Newest.UTC()
		got.HeldAt = fromNull(heldAt)

		return got, setHold, nil
	}

	return lockout.FailureStreak{}, false, failed(op, storekit.ErrStreakContended)
}

// FailureStreak reads username's streak as of since. A streak not held whose
// newest failure is at or before since, no streak, and an identifier the
// table cannot hold all read as the zero FailureStreak.
func (s *AttemptStore) FailureStreak(ctx context.Context, username string, since time.Time) (lockout.FailureStreak, error) {
	const op = "read login failure streak"

	if !storekit.Storable(username) {
		return lockout.FailureStreak{}, nil
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return lockout.FailureStreak{}, failed(op, err)
	}

	var (
		got    lockout.FailureStreak
		heldAt *time.Time
	)
	err = scanRow(q.Raw(pgschema.StreakRead, username, storekit.Time(since)),
		&got.Failures, &got.Newest, &heldAt)
	if errors.Is(err, sql.ErrNoRows) {
		return lockout.FailureStreak{}, nil
	}
	if err != nil {
		return lockout.FailureStreak{}, failed(op, err)
	}
	got.Newest = got.Newest.UTC()
	got.HeldAt = fromNull(heldAt)

	return got, nil
}

// DeleteStreaksBefore removes every streak not held whose newest failure is
// strictly before retainSince; a held streak is never removed. A zero
// retainSince is refused with lockout.ErrRetainSinceRequired, and nothing is
// deleted.
func (s *AttemptStore) DeleteStreaksBefore(ctx context.Context, retainSince time.Time) (int, error) {
	const op = "purge login failure streaks"

	if retainSince.IsZero() {
		return 0, lockout.ErrRetainSinceRequired
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return 0, failed(op, err)
	}
	res := q.Exec(pgschema.StreakDeleteBefore, storekit.Time(retainSince))
	if res.Error != nil {
		return 0, failed(op, res.Error)
	}

	return int(res.RowsAffected), nil
}

// RecordFailures records one failure under key and one under typed at at, in
// one statement (pgschema.AttemptRecordPair), so both rows are written or
// neither is. When key and typed are the same string, byte for byte, one row
// is written. Neither streak is touched.
//
// The key the lockout judges is written whenever PostgreSQL can hold it. When
// typed holds text it cannot (a NUL byte or invalid UTF-8), key's row is
// written alone, in one statement, and the error is
// lockout.ErrTypedRecordNotStored wrapping the refusal of typed. When key
// holds such text nothing is written. No error names either argument.
func (s *AttemptStore) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	const op = "record login failures"

	if err := storekit.CheckStorable(storekit.Text("key", key)); err != nil {
		return failed(op, err)
	}
	keyRowID, err := idgen.New(s.c.ids)
	if err != nil {
		return failed(op, err)
	}
	// The typed record is best effort: text PostgreSQL cannot hold is
	// dropped before any statement runs, so the key's row is written alone
	// and no caller's transaction is aborted by a refused value.
	if typedErr := storekit.CheckStorable(storekit.Text("typed identifier", typed)); typedErr != nil {
		if err := s.recordKeyAlone(ctx, op, keyRowID, key, at); err != nil {
			return err
		}

		return failed(op, fmt.Errorf("%w: %w", lockout.ErrTypedRecordNotStored, typedErr))
	}
	typedRowID, err := idgen.New(s.c.ids)
	if err != nil {
		return failed(op, err)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	if err := q.Exec(pgschema.AttemptRecordPair, keyRowID, typedRowID, key, typed, storekit.Time(at)).Error; err != nil {
		return failed(op, err)
	}

	return nil
}

// recordKeyAlone writes one failure row, rowID, under key at at: the pair
// write's key when its typed identifier cannot be stored.
func (s *AttemptStore) recordKeyAlone(ctx context.Context, op string, rowID id.ID, key string, at time.Time) error {
	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	row := loginAttemptRow{ID: rowID, Username: key, AttemptedAt: storekit.Time(at)}
	if err := q.Create(&row).Error; err != nil {
		return failed(op, err)
	}

	return nil
}
