package adminfix

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/internal/pgschema"
	admintest "github.com/kartaladev/scrty/test/admin"
)

var (
	_ admintest.ProtectionFixture = Fixture{}
	_ admintest.ProtectedFixture  = Fixture{}
)

// WithProtection returns the fixture over a store Protect builds, enforcing
// ps and logging to a log of its own that ProtectionLog reads. Every other
// field is kept, so the protected fixture's hooks work over the same tables.
func (f Fixture) WithProtection(ps ...admin.ProtectedPrivilege) (admintest.Fixture, error) {
	if f.Protect == nil {
		return nil, admintest.ErrHookUnsupported
	}

	log := NewRecordLog()

	s, err := f.Protect(slog.New(log), ps...)
	if err != nil {
		return nil, fmt.Errorf("adminfix: protected store: %w", err)
	}

	if s == nil {
		return nil, errors.New("adminfix: protected store: Protect returned no store")
	}

	f.Store, f.log = s, log

	return f, nil
}

// ProtectionLog returns what the protected store logged, or nil for a
// fixture WithProtection did not return.
func (f Fixture) ProtectionLog() []slog.Record {
	if f.log == nil {
		return nil
	}

	return f.log.Records()
}

// HoldProtection opens a transaction of its own and takes, as its first
// statement, the advisory lock a judged write of p takes first. Waiting counts
// the sessions of the database the transaction blocks, which are the judged
// writes waiting for that lock. The hold is released when T ends, if it was
// not already.
func (f Fixture) HoldProtection(ctx context.Context, p admin.ProtectedPrivilege) (admintest.ProtectionHold, error) {
	if f.T == nil {
		return nil, errors.New("adminfix: hold protection: the fixture has no test to release the hold in")
	}

	tx, err := f.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("adminfix: hold protection: begin: %w", err)
	}

	h := &protectionHold{db: f.DB, tx: tx}
	f.T.Cleanup(func() { _ = h.Release() })

	if _, err := tx.ExecContext(ctx, pgschema.LockProtectedPrivilege,
		pgschema.ProtectedKey(p.Group, p.Resource, p.Privilege)); err != nil {
		_ = h.Release()

		return nil, fmt.Errorf("adminfix: hold protection: lock: %w", err)
	}

	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&h.pid); err != nil {
		_ = h.Release()

		return nil, fmt.Errorf("adminfix: hold protection: backend pid: %w", err)
	}

	return h, nil
}

// protectionHold is a transaction holding a protected privilege's advisory
// lock.
type protectionHold struct {
	db   *sql.DB
	tx   *sql.Tx
	pid  int
	once sync.Once
	err  error
}

// Waiting counts the sessions of the database blocked by the holding one.
// The holding transaction holds nothing but the advisory lock, so every one
// of them waits for it.
func (h *protectionHold) Waiting(ctx context.Context) (int, error) {
	var n int
	if err := h.db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND $1::int = ANY(pg_blocking_pids(pid))`, h.pid).Scan(&n); err != nil {
		return 0, fmt.Errorf("adminfix: hold protection: count waiters: %w", err)
	}

	return n, nil
}

// Release rolls the holding transaction back, releasing the lock. A
// transaction its context already ended is released already.
func (h *protectionHold) Release() error {
	h.once.Do(func() {
		if err := h.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
			h.err = fmt.Errorf("adminfix: hold protection: release: %w", err)
		}
	})

	return h.err
}

// RecordLog is a slog.Handler keeping every record it handles, with the
// attributes and groups of the logger that wrote it, for a test to read back.
// Build it with NewRecordLog. It is safe for concurrent use.
type RecordLog struct {
	shared *recordStore
	attrs  []slog.Attr
	group  string
}

type recordStore struct {
	mu      sync.Mutex
	records []slog.Record
}

// NewRecordLog returns an empty RecordLog.
func NewRecordLog() *RecordLog { return &RecordLog{shared: &recordStore{}} }

func (l *RecordLog) store() *recordStore { return l.shared }

// Enabled keeps every level.
func (*RecordLog) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps a copy of r, with the logger's attributes added.
func (l *RecordLog) Handle(_ context.Context, r slog.Record) error {
	r = r.Clone()
	if len(l.attrs) > 0 {
		r.AddAttrs(l.attrs...)
	}

	if l.group != "" {
		var attrs []any

		r.Attrs(func(a slog.Attr) bool {
			attrs = append(attrs, a)

			return true
		})

		g := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
		g.AddAttrs(slog.Group(l.group, attrs...))
		r = g
	}

	s := l.store()
	s.mu.Lock()
	s.records = append(s.records, r)
	s.mu.Unlock()

	return nil
}

// WithAttrs returns a handler adding attrs to every record, into the same
// store.
func (l *RecordLog) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &RecordLog{shared: l.store(), attrs: append(slices.Clone(l.attrs), attrs...), group: l.group}
}

// WithGroup returns a handler nesting every record's attributes under name,
// into the same store.
func (l *RecordLog) WithGroup(name string) slog.Handler {
	if name == "" {
		return l
	}

	if l.group != "" {
		name = l.group + "." + name
	}

	return &RecordLog{shared: l.store(), attrs: slices.Clone(l.attrs), group: name}
}

// Records returns a copy of every record kept, oldest first.
func (l *RecordLog) Records() []slog.Record {
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]slog.Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, r.Clone())
	}

	return out
}
