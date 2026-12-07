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

	h := &protectionHold{db: f.DB, tx: tx, what: "hold protection"}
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
	db  *sql.DB
	tx  *sql.Tx
	pid int
	// what names the hold in the errors it returns, as "hold role" does.
	what string
	// transitive makes Waiting count every session queued behind the hold,
	// directly or behind another waiter, as the write-guard hooks require.
	transitive bool
	once       sync.Once
	err        error
}

// directWaiters counts the sessions of the database pg_blocking_pids names
// the holder ($1) as blocking.
const directWaiters = `SELECT count(*) FROM pg_stat_activity
WHERE datname = current_database() AND $1::int = ANY(pg_blocking_pids(pid))`

// queuedWaiters counts the sessions of the database blocked by the holder
// ($1), directly or through another blocked session: on PostgreSQL only the
// first session waiting for a row lock names the holder, and a later one
// names the earlier waiter whose tuple lock it waits on. UNION drops a pid
// already counted, so a cycle cannot recurse forever.
const queuedWaiters = `WITH RECURSIVE waiters(pid) AS (
  SELECT a.pid FROM pg_stat_activity a
  WHERE a.datname = current_database() AND $1::int = ANY(pg_blocking_pids(a.pid))
  UNION
  SELECT a.pid FROM pg_stat_activity a JOIN waiters w ON w.pid = ANY(pg_blocking_pids(a.pid))
  WHERE a.datname = current_database() AND a.pid <> $1::int
)
SELECT count(*) FROM waiters`

// Waiting counts the sessions of the database blocked by the holding one,
// directly, or for a transitive hold through other blocked sessions too. The
// holding transaction holds nothing but the lock it was taken for, so every
// one of them waits for it.
func (h *protectionHold) Waiting(ctx context.Context) (int, error) {
	q := directWaiters
	if h.transitive {
		q = queuedWaiters
	}

	var n int
	if err := h.db.QueryRowContext(ctx, q, h.pid).Scan(&n); err != nil {
		return 0, fmt.Errorf("adminfix: %s: count waiters: %w", h.what, err)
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
// It follows slog.Handler's rules: attributes added before a group stay
// outside it, attributes added after it go inside, groups nest, and a group
// left with no attributes is dropped. Build it with NewRecordLog. It is safe
// for concurrent use.
type RecordLog struct {
	shared *recordStore
	// scope is what WithAttrs and WithGroup added, oldest first.
	scope []recordScope
}

// recordScope is one WithAttrs (attrs) or WithGroup (group) call.
type recordScope struct {
	group string
	attrs []slog.Attr
}

type recordStore struct {
	mu      sync.Mutex
	records []slog.Record
}

// NewRecordLog returns an empty RecordLog.
func NewRecordLog() *RecordLog { return &RecordLog{shared: &recordStore{}} }

// Enabled keeps every level.
func (*RecordLog) Enabled(context.Context, slog.Level) bool { return true }

// Handle keeps a copy of r carrying the logger's attributes and groups, with
// r's own attributes innermost.
func (l *RecordLog) Handle(_ context.Context, r slog.Record) error {
	attrs := make([]slog.Attr, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, a)

		return true
	})

	for i := len(l.scope) - 1; i >= 0; i-- {
		sc := l.scope[i]
		if sc.group == "" {
			attrs = append(slices.Clone(sc.attrs), attrs...)

			continue
		}

		if len(attrs) == 0 {
			continue
		}

		attrs = []slog.Attr{{Key: sc.group, Value: slog.GroupValue(attrs...)}}
	}

	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	out.AddAttrs(attrs...)

	s := l.shared
	s.mu.Lock()
	s.records = append(s.records, out)
	s.mu.Unlock()

	return nil
}

// WithAttrs returns a handler adding attrs, inside every group added so far,
// to every record, into the same store.
func (l *RecordLog) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return l
	}

	return l.with(recordScope{attrs: slices.Clone(attrs)})
}

// WithGroup returns a handler nesting every attribute added after it, and
// every record's own, under name, into the same store.
func (l *RecordLog) WithGroup(name string) slog.Handler {
	if name == "" {
		return l
	}

	return l.with(recordScope{group: name})
}

func (l *RecordLog) with(sc recordScope) *RecordLog {
	return &RecordLog{shared: l.shared, scope: append(slices.Clone(l.scope), sc)}
}

// Records returns a copy of every record kept, oldest first.
func (l *RecordLog) Records() []slog.Record {
	s := l.shared
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]slog.Record, 0, len(s.records))
	for _, r := range s.records {
		out = append(out, r.Clone())
	}

	return out
}
