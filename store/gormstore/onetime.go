package gormstore

import (
	"context"
	"errors"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/internal/storekit"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/token/onetime"
)

// OneTimeStore keeps one-time tokens in the scrty_one_time_tokens table the migrate
// package creates. It implements onetime.Store and onetime.Reaper, and is safe
// for concurrent use.
//
// Consume is one conditional update, so of several callers racing on a token,
// on this process or on another replica, exactly one succeeds; an unknown and
// an already-spent token are both onetime.ErrTokenNotFound, and the first
// consumption time is kept. A database failure is returned wrapped with the
// operation's name, never as that refusal.
type OneTimeStore struct{ c *config }

// NewOneTimeStore returns a durable one-time token store on db.
//
// The reaper judges "expired" with the store's clock, at the moment it runs. It
// honours WithTxResolver and WithClock (default clock.System()), and refuses
// any other option.
//
// Limits, stated: PostgreSQL text cannot hold a NUL byte or invalid UTF-8. A
// token whose purpose or subject holds either is refused with an error that
// names the field, never the value, and nothing is written; a count or purge
// by such a value matches nothing. Stored times are UTC, truncated to the
// microsecond.
func NewOneTimeStore(db *gorm.DB, opts ...Option) (*OneTimeStore, error) {
	c, err := newConfig(db, opts, optClock)
	if err != nil {
		return nil, err
	}

	return &OneTimeStore{c: c}, nil
}

// Insert stores tok, refusing an identifier already stored: one INSERT … ON
// CONFLICT (id) DO NOTHING, whose zero rows affected is the refusal.
func (s *OneTimeStore) Insert(ctx context.Context, tok onetime.Token) error {
	const op = "insert one-time token"

	if err := storekit.CheckStorable(
		storekit.Text("purpose", tok.Purpose), storekit.Text("subject", tok.Subject),
	); err != nil {
		return failed(op, err)
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	affected, err := insertOneTimeRow(q, tok)
	if err != nil {
		return failed(op, err)
	}
	if affected == 0 {
		return errors.New("gormstore: insert one-time token: the identifier is already in use")
	}

	return nil
}

// FindByID returns the token with this identifier, spent or not, or
// onetime.ErrTokenNotFound.
func (s *OneTimeStore) FindByID(ctx context.Context, tokenID id.ID) (*onetime.Token, error) {
	const op = "find one-time token"

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return nil, failed(op, err)
	}
	var row oneTimeTokenRow
	err = q.Where("id = ?", tokenID).Take(&row).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, onetime.ErrTokenNotFound
	}
	if err != nil {
		return nil, failed(op, err)
	}

	return &onetime.Token{
		ID:          row.ID,
		Purpose:     row.Purpose,
		Subject:     row.Subject,
		SecretHash:  row.SecretHash,
		BindingHash: row.BindingHash,
		IssuedAt:    row.IssuedAt.UTC(),
		ExpiresAt:   row.ExpiresAt.UTC(),
		ConsumedAt:  fromNull(row.ConsumedAt),
	}, nil
}

// Consume marks the token consumed at at, only while it is unspent: one
// UPDATE … WHERE id = ? AND consumed_at IS NULL, whose zero rows affected is
// onetime.ErrTokenNotFound.
func (s *OneTimeStore) Consume(ctx context.Context, tokenID id.ID, at time.Time) error {
	const op = "consume one-time token"

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return failed(op, err)
	}
	res := q.Model(&oneTimeTokenRow{}).Where("id = ? AND consumed_at IS NULL", tokenID).
		Update("consumed_at", storekit.Time(at))
	if res.Error != nil {
		return failed(op, res.Error)
	}
	if res.RowsAffected == 0 {
		return onetime.ErrTokenNotFound
	}

	return nil
}

// CountRecentBySubject counts purpose's tokens for subject issued at or after
// since, spent and expired ones included.
func (s *OneTimeStore) CountRecentBySubject(
	ctx context.Context, purpose, subject string, since time.Time,
) (int, error) {
	const op = "count recent one-time tokens"

	if !storekit.Storable(purpose, subject) {
		return 0, nil
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return 0, failed(op, err)
	}
	var n int64
	err = q.Model(&oneTimeTokenRow{}).
		Where("purpose = ? AND subject = ? AND issued_at >= ?", purpose, subject, storekit.Time(since)).
		Count(&n).Error
	if err != nil {
		return 0, failed(op, err)
	}

	return int(n), nil
}

// InsertWithin stores tok only while fewer than limit of its purpose's tokens
// for its subject were issued at or after since, and reports whether it did. A
// refused insert writes nothing.
//
// The decision is taken under the transaction-scoped advisory lock of tok's
// purpose and subject: the lock, then the count, then the insert, in a READ
// COMMITTED transaction of the store's own, so a racer for the same subject,
// on this process or on another replica, counts only after this one's record
// is committed. Racers for different subjects do not wait for one another.
//
// Inside a caller's transaction the three statements join it, and the lock
// is held until the caller commits or rolls back. A caller's transaction
// stronger than READ COMMITTED is refused with ErrIsolationTooStrong and
// nothing is written: its snapshot would predate the lock, so the count could
// miss a racer's committed record.
//
// A handle supplied as the caller's transaction that is none (a *gorm.DB on a
// pool, attached with WithTx or reported by the resolver) is refused with
// ErrNotATransaction and nothing is written: outside a transaction the lock
// would not outlast its statement, and the bound would not hold.

func (s *OneTimeStore) InsertWithin(ctx context.Context, tok onetime.Token, since time.Time, limit int) (bool, error) {
	const op = "insert one-time token within a limit"

	if err := storekit.CheckStorable(
		storekit.Text("purpose", tok.Purpose), storekit.Text("subject", tok.Subject),
	); err != nil {
		return false, failed(op, err)
	}
	if limit < 1 {
		return false, nil
	}

	var stored bool
	decide := func(q *gorm.DB) error {
		if err := q.Exec(pgschema.OneTimeLockSubject, tok.Purpose, tok.Subject).Error; err != nil {
			return err
		}
		var n int64
		err := q.Model(&oneTimeTokenRow{}).
			Where("purpose = ? AND subject = ? AND issued_at >= ?", tok.Purpose, tok.Subject, storekit.Time(since)).
			Count(&n).Error
		if err != nil {
			return err
		}
		if n >= int64(limit) {
			return nil
		}
		affected, err := insertOneTimeRow(q, tok)
		if err != nil {
			return err
		}
		if affected == 0 {
			return storekit.ErrIdentifierInUse
		}
		stored = true

		return nil
	}

	q, ambient, err := s.c.conn(ctx)
	if err != nil {
		return false, failed(op, err)
	}
	if ambient {
		if err = requireReadCommitted(ctx, q); err == nil {
			err = decide(q)
		}
	} else {
		err = readCommitted(ctx, q, decide)
	}
	if err != nil {
		return false, failed(op, err)
	}

	return stored, nil
}

// insertOneTimeRow inserts tok on q, skipping an identifier already stored,
// and reports how many rows it inserted.
func insertOneTimeRow(q *gorm.DB, tok onetime.Token) (int64, error) {
	row := oneTimeTokenRow{
		ID:         tok.ID,
		Purpose:    tok.Purpose,
		Subject:    tok.Subject,
		SecretHash: storekit.OrEmpty(tok.SecretHash),
		// An unbound token keeps its binding NULL, never an empty value.
		BindingHash: tok.BindingHash,
		IssuedAt:    storekit.Time(tok.IssuedAt),
		ExpiresAt:   storekit.Time(tok.ExpiresAt),
		ConsumedAt:  nullTs(tok.ConsumedAt),
	}
	res := q.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}}, DoNothing: true}).Create(&row)

	return res.RowsAffected, res.Error
}

// DeleteExpiredBefore removes purpose's tokens expired by the store's clock
// and issued strictly before retainSince. A zero retainSince is refused with
// onetime.ErrRetainSinceRequired, and nothing is deleted.
func (s *OneTimeStore) DeleteExpiredBefore(ctx context.Context, purpose string, retainSince time.Time) (int, error) {
	const op = "purge expired one-time tokens"

	if retainSince.IsZero() {
		return 0, onetime.ErrRetainSinceRequired
	}
	if !storekit.Storable(purpose) {
		return 0, nil
	}

	q, _, err := s.c.conn(ctx)
	if err != nil {
		return 0, failed(op, err)
	}
	res := q.Where("purpose = ? AND expires_at <= ? AND issued_at < ?",
		purpose, storekit.Time(s.c.clock.Now()), storekit.Time(retainSince)).
		Delete(&oneTimeTokenRow{})
	if res.Error != nil {
		return 0, failed(op, res.Error)
	}

	return int(res.RowsAffected), nil
}

var (
	_ onetime.Store  = (*OneTimeStore)(nil)
	_ onetime.Reaper = (*OneTimeStore)(nil)
)
