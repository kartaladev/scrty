package gormstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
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
//
// Every row carries its retention in retain_until: a charged failure its
// rule's (lockout.ChargeRule.RetainUntil), a failure written through
// RecordFailureUntil or RecordFailuresUntil the retainUntil it was given (the
// lockout policy's window after it), a failure written through the plain
// RecordFailure or RecordFailures lockout.DefaultAttemptRetention after it,
// and a streak the latest retention any add gave it. The purges delete by
// retain_until alone, so lockout policies with different windows can share
// the tables. The lockout's charge (ChargeFailures) is serialised per
// identifier across every store instance on the database by a
// transaction-scoped advisory lock.
//
// Limit, stated: a row keeps the retention of the policy that wrote it, and
// no other. Two lockout policies that judge the same identifier over these
// tables each count the other's failures, so the rows a shorter-windowed
// policy wrote may be purged while a longer-windowed one still counts them,
// and that policy's count for the identifier drops early. Policies that share
// the tables keep their identifiers apart, with a key prefix of their own,
// to get the full guarantee; the tables keep no record of every policy that
// writes to them.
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

// RecordFailure records one failure for username at at, kept for
// lockout.DefaultAttemptRetention: RecordFailureUntil with that retention.
func (s *AttemptStore) RecordFailure(ctx context.Context, username string, at time.Time) error {
	return s.RecordFailureUntil(ctx, username, at, at.Add(lockout.DefaultAttemptRetention))
}

// RecordFailureUntil records one failure for username at at, kept until
// retainUntil: one INSERT, which joins a transaction attached to ctx. A zero
// or past retainUntil is not refused: the row is written and the next purge
// removes it (lockout.Store.RecordFailureUntil states the caller's
// obligation).
func (s *AttemptStore) RecordFailureUntil(ctx context.Context, username string, at, retainUntil time.Time) error {
	const op = "record login failure"

	if err := storekit.CheckStorable(storekit.Text("username", username)); err != nil {
		return failed(op, err)
	}
	rowID, err := idgen.New(s.c.ids)
	if err != nil {
		return failed(op, err)
	}

	return s.insertAttempt(ctx, op, rowID, username, at, retainUntil)
}

// insertAttempt writes one failure row, rowID, under username at at, kept
// until retainUntil, on the handle ctx resolves to.
func (s *AttemptStore) insertAttempt(
	ctx context.Context, op string, rowID id.ID, username string, at, retainUntil time.Time,
) error {
	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	row := loginAttemptRow{
		ID: rowID, Username: username, AttemptedAt: storekit.Time(at), RetainUntil: storekit.Time(retainUntil),
	}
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

// DeleteExpiredAttempts removes every failure whose retention ended at or
// before now: retain_until <= now. Each failure carries the retention its
// writer gave it, so a purge by any policy never removes a failure another
// policy sharing the table still counts. A zero now is refused with
// lockout.ErrRetainSinceRequired, and nothing is deleted. It joins a caller's
// transaction, as the store's other writes do.
func (s *AttemptStore) DeleteExpiredAttempts(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		return 0, lockout.ErrRetainSinceRequired
	}

	return deleteWhere[loginAttemptRow](ctx, s.c, "purge login failures",
		"retain_until <= ?", storekit.Time(now))
}

// errChargeRuleNoAdmit is the refusal of a charge rule with no Admit.
var errChargeRuleNoAdmit = errors.New("the charge rule has no Admit to judge the charge by")

// errChargeRefUnreadable is the refusal of a charge whose reference names no
// rows this store writes. Its text names nothing the reference holds.
var errChargeRefUnreadable = errors.New("the charge was not taken by a SQL attempt store")

// errChargeCountRange is a window count no int can hold.
var errChargeCountRange = errors.New("count out of range")

// maxChargeRows is how many rows one charge writes at most: the key's and
// the typed identifier's.
const maxChargeRows = 2

// ChargeFailures records one failure under key and one under typed at at, each
// kept until rule.RetainUntil, when rule.Admit admits it, as lockout.Store's
// contract describes.
//
// It runs in a READ COMMITTED transaction of its own, begun on the *gorm.DB
// the store was constructed with, ignoring a transaction the caller attached
// or a resolver reports, so the per-key lock it takes is never held for
// longer than the charge. Inside it, it takes a transaction-scoped advisory
// lock on key (pgschema.AttemptChargeLock), which every charge of key through
// any store instance on the database waits for; counts key's failures after
// rule.Since and reads the newest of them; calls rule.Admit with them; and,
// when admitted, inserts the rows and commits. A charge that is not admitted
// writes nothing and returns the zero Charge. Since the count is read after
// the lock is held, at READ COMMITTED, it sees every charge committed before
// it. A context that ends before the commit rolls the transaction back, and
// nothing is written.
//
// The Charge's reference is the comma-separated ids of the rows written,
// which Refund deletes. typed is best effort: text PostgreSQL cannot hold is
// dropped before any statement runs, key is charged alone, and the error is
// lockout.ErrTypedRecordNotStored alongside the admitted Charge. A key it
// cannot hold is refused and nothing is written. No error names either
// argument.
//
// Called inside a caller's transaction, it takes a second connection from the
// pool while the caller holds its own: over a pool of one connection
// (SetMaxOpenConns(1) on the *sql.DB under the *gorm.DB) it waits for one
// until ctx ends, and fails with ctx's error. A pool that charges inside
// transactions allows at least two connections per concurrent login.
func (s *AttemptStore) ChargeFailures(
	ctx context.Context, key, typed string, at time.Time, rule lockout.ChargeRule,
) (lockout.Charge, error) {
	const op = "charge login failure"

	if rule.Admit == nil {
		return lockout.Charge{}, failed(op, errChargeRuleNoAdmit)
	}
	if err := storekit.CheckStorable(storekit.Text("key", key)); err != nil {
		return lockout.Charge{}, failed(op, err)
	}
	typedErr := storekit.CheckStorable(storekit.Text("typed identifier", typed))
	keyRowID, err := idgen.New(s.c.ids)
	if err != nil {
		return lockout.Charge{}, failed(op, err)
	}
	var typedRowID id.ID
	if typedErr == nil {
		if typedRowID, err = idgen.New(s.c.ids); err != nil {
			return lockout.Charge{}, failed(op, err)
		}
	}

	pool, err := s.c.ownConn(ctx)
	if err != nil {
		return lockout.Charge{}, failed(op, err)
	}

	var ids []string
	err = readCommitted(ctx, pool, func(tx *gorm.DB) error {
		if err := tx.Exec(pgschema.AttemptChargeLock, key).Error; err != nil {
			return err
		}

		var (
			count  int64
			newest *time.Time
		)
		if err := scanRow(tx.Raw(pgschema.AttemptWindow, key, storekit.Time(rule.Since)), &count, &newest); err != nil {
			return err
		}
		if count < 0 || count > math.MaxInt {
			return errChargeCountRange
		}
		if !rule.Admit(int(count), fromNull(newest)) {
			return nil
		}

		retain := storekit.Time(rule.RetainUntil)
		var q *gorm.DB
		if typedErr != nil {
			q = tx.Raw(pgschema.AttemptInsert, keyRowID, key, storekit.Time(at), retain)
		} else {
			q = tx.Raw(pgschema.AttemptRecordPair, keyRowID, typedRowID, key, typed, storekit.Time(at), retain)
		}
		ids, err = scanIDs(q)

		return err
	})
	if err != nil {
		return lockout.Charge{}, failed(op, err)
	}
	if len(ids) == 0 {
		return lockout.Charge{}, nil
	}

	c := lockout.NewCharge(strings.Join(ids, ","))
	if typedErr != nil {
		return c, failed(op, fmt.Errorf("%w: %w", lockout.ErrTypedRecordNotStored, typedErr))
	}

	return c, nil
}

// scanIDs runs q, a statement returning one id per row, and reads the ids.
func scanIDs(q *gorm.DB) ([]string, error) {
	rows, err := q.Rows()
	if err != nil {
		return nil, err
	}
	// The deferred close only guarantees release on the error paths. The
	// success path closes explicitly and returns that error: a statement that
	// commits on its own (outside a transaction) may report the commit's
	// failure only when the rows are closed, as scanRow does.
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var rowID string
		if err := rows.Scan(&rowID); err != nil {
			return nil, err
		}
		ids = append(ids, rowID)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return ids, rows.Close()
}

// Refund deletes exactly the rows charge wrote, named by its reference. A charge
// that was not admitted, or whose rows a Reset or a purge already removed,
// deletes nothing and is not an error. A reference that is not one or two
// row ids is refused, and nothing is deleted.
//
// It runs on the store's own *gorm.DB, ignoring a transaction the caller
// attached, as the charge did: a refund rolled back with the caller's
// transaction would leave a charge that committed on its own.
func (s *AttemptStore) Refund(ctx context.Context, charge lockout.Charge) error {
	const op = "refund login failure"

	if !charge.Admitted {
		return nil
	}
	parts := strings.Split(charge.Ref(), ",")
	if len(parts) > maxChargeRows {
		return failed(op, errChargeRefUnreadable)
	}
	for _, part := range parts {
		if _, err := id.Parse(part); err != nil {
			return failed(op, errChargeRefUnreadable)
		}
	}

	pool, err := s.c.ownConn(ctx)
	if err != nil {
		return failed(op, err)
	}
	err = readCommitted(ctx, pool, func(tx *gorm.DB) error {
		return tx.Exec(pgschema.AttemptDeleteByIDs, charge.Ref()).Error
	})
	if err != nil {
		return failed(op, err)
	}

	return nil
}

// The store is a lockout Store and, through its plain writes, still a
// policy.AttemptStore and a policy.AttemptPairRecorder, so it can be handed to
// the HTTP chain directly.
var (
	_ lockout.Store              = (*AttemptStore)(nil)
	_ lockout.AttemptReaper      = (*AttemptStore)(nil)
	_ policy.AttemptStore        = (*AttemptStore)(nil)
	_ policy.AttemptPairRecorder = (*AttemptStore)(nil)
)

// AddStreakFailure adds one failure at at to username's streak, in one
// conditional upsert, and returns the streak after it. setHold is true only
// for the write that brings a streak not yet held to limit or above. The
// streak is kept until retainUntil, or the later retention an earlier add
// gave it.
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
	ctx context.Context, username string, at, since time.Time, limit int, retainUntil time.Time,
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
				rowID, username, storekit.Time(at), storekit.Time(since), limit, storekit.Time(retainUntil),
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

// DeleteExpiredStreaks removes every streak not held whose retention ended at
// or before now: retain_until <= now. A held streak is never removed. A zero
// now is refused with lockout.ErrRetainSinceRequired, and nothing is deleted.
func (s *AttemptStore) DeleteExpiredStreaks(ctx context.Context, now time.Time) (int, error) {
	const op = "purge login failure streaks"

	if now.IsZero() {
		return 0, lockout.ErrRetainSinceRequired
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return 0, failed(op, err)
	}
	res := q.Exec(pgschema.StreakDeleteExpired, storekit.Time(now))
	if res.Error != nil {
		return 0, failed(op, res.Error)
	}

	return int(res.RowsAffected), nil
}

// RecordFailures records one failure under key and one under typed at at, in
// one statement (pgschema.AttemptRecordPair), so both rows are written or
// neither is, each kept for lockout.DefaultAttemptRetention: RecordFailuresUntil
// with that retention. When key and typed are the same string, byte for byte,
// one row is written. Neither streak is touched.
//
// The key the lockout judges is written whenever PostgreSQL can hold it. When
// typed holds text it cannot (a NUL byte or invalid UTF-8), key's row is
// written alone, in one statement, and the error is
// lockout.ErrTypedRecordNotStored wrapping the refusal of typed. When key
// holds such text nothing is written. No error names either argument.
func (s *AttemptStore) RecordFailures(ctx context.Context, key, typed string, at time.Time) error {
	return s.RecordFailuresUntil(ctx, key, typed, at, at.Add(lockout.DefaultAttemptRetention))
}

// RecordFailuresUntil records one failure under key and one under typed at at,
// as RecordFailures records them, each kept until retainUntil, in one
// statement that joins a transaction attached to ctx. retainUntil is taken as
// RecordFailureUntil takes it.
func (s *AttemptStore) RecordFailuresUntil(ctx context.Context, key, typed string, at, retainUntil time.Time) error {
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
		if err := s.insertAttempt(ctx, op, keyRowID, key, at, retainUntil); err != nil {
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
	err = q.Exec(pgschema.AttemptRecordPair,
		keyRowID, typedRowID, key, typed, storekit.Time(at), storekit.Time(retainUntil)).Error
	if err != nil {
		return failed(op, err)
	}

	return nil
}
