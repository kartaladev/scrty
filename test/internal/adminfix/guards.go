package adminfix

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	admintest "github.com/kartaladev/scrty/test/admin"
)

var (
	_ admintest.GuardFixture    = Fixture{}
	_ admintest.GuardedFixture  = Fixture{}
	_ admintest.RoleReadFaulter = Fixture{}
)

// WithGuards returns the fixture over a fresh store Guard builds, enforcing
// the write guards and logging to a log of its own that GuardLog reads.
// Every other field is kept, so the guarded fixture's hooks work over the
// same tables.
func (f Fixture) WithGuards() (admintest.Fixture, error) {
	if f.Guard == nil {
		return nil, admintest.ErrHookUnsupported
	}

	log := NewRecordLog()

	s, err := f.Guard(slog.New(log))
	if err != nil {
		return nil, fmt.Errorf("adminfix: guarded store: %w", err)
	}

	if s == nil {
		return nil, errors.New("adminfix: guarded store: Guard returned no store")
	}

	f.Store, f.log = s, log

	return f, nil
}

// GuardLog returns what the guarded store logged, or nil for a fixture
// WithGuards did not return.
func (f Fixture) GuardLog() []slog.Record {
	if f.log == nil {
		return nil
	}

	return f.log.Records()
}

// HoldRole opens a transaction of its own and locks the row of the role named
// name FOR UPDATE or FOR SHARE, as a guarded write locks it. A role that is
// not stored is an error: there would be nothing to hold. Waiting counts every
// session queued for the row, directly or behind another waiter. The hold is
// released when T ends, if it was not already.
func (f Fixture) HoldRole(
	ctx context.Context, name string, mode admintest.RoleLockMode,
) (admintest.ProtectionHold, error) {
	var lock string

	switch mode {
	case admintest.RoleLockUpdate:
		lock = "FOR UPDATE"
	case admintest.RoleLockShare:
		lock = "FOR SHARE"
	default:
		return nil, fmt.Errorf("adminfix: hold role: unknown lock mode %d", mode)
	}

	return f.hold(ctx, "hold role", func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM scrty_roles WHERE name = $1::text `+lock, name).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no stored role is named %q", name)
		}

		return err
	})
}

// HoldLastSuper opens a transaction of its own and takes the last-super
// advisory lock, as a guarded write that can remove a super-role holder
// takes it. Waiting counts every session queued for the lock, directly or
// behind another waiter. The hold is released when T ends, if it was not
// already.
func (f Fixture) HoldLastSuper(ctx context.Context) (admintest.ProtectionHold, error) {
	return f.hold(ctx, "hold last super", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, pgschema.LockLastSuper)

		return err
	})
}

// hold begins a transaction, runs take in it and records its backend pid, for
// a hold whose Waiting counts transitively.
func (f Fixture) hold(ctx context.Context, what string, take func(tx *sql.Tx) error) (admintest.ProtectionHold, error) {
	if f.T == nil {
		return nil, fmt.Errorf("adminfix: %s: the fixture has no test to release the hold in", what)
	}

	tx, err := f.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("adminfix: %s: begin: %w", what, err)
	}

	h := &protectionHold{db: f.DB, tx: tx, transitive: true, what: what}
	f.T.Cleanup(func() { _ = h.Release() })

	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&h.pid); err != nil {
		_ = h.Release()

		return nil, fmt.Errorf("adminfix: %s: backend pid: %w", what, err)
	}

	if err := take(tx); err != nil {
		_ = h.Release()

		return nil, fmt.Errorf("adminfix: %s: lock: %w", what, err)
	}

	return h, nil
}

// FailActorRoleRead makes every later read of the actor's role named role by
// a guarded write fail in PostgreSQL itself, through RoleFaults, until T ends.
// Without RoleFaults it is unsupported.
func (f Fixture) FailActorRoleRead(_ context.Context, role string) error {
	if f.RoleFaults == nil {
		return admintest.ErrHookUnsupported
	}

	if f.T == nil {
		return errors.New("adminfix: fail actor role read: the fixture has no test to remove the fault in")
	}

	f.RoleFaults.add(role)
	f.T.Cleanup(func() { f.RoleFaults.remove(role) })

	return nil
}

// RoleFaults is the set of role names whose actor-role read
// (pgschema.ActorRoleSuper, either mode) fails on a database handle
// OpenRoleFaultDB opened. It is safe for concurrent use.
type RoleFaults struct {
	mu    sync.Mutex
	names map[string]int
}

func (r *RoleFaults) add(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.names == nil {
		r.names = map[string]int{}
	}
	r.names[name]++
}

func (r *RoleFaults) remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.names[name] <= 1 {
		delete(r.names, name)

		return
	}
	r.names[name]--
}

// hit reports whether query is the actor-role read of a faulted role.
func (r *RoleFaults) hit(query string, args []driver.NamedValue) bool {
	if query != pgschema.ActorRoleSuper(pgschema.LockShare) && query != pgschema.ActorRoleSuper(pgschema.LockUpdate) {
		return false
	}

	if len(args) == 0 {
		return false
	}

	name, ok := args[0].Value.(string)
	if !ok {
		return false
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return r.names[name] > 0
}

// roleFaultQuery replaces a faulted actor-role read: it fails in PostgreSQL
// with division by zero (SQLSTATE 22012), a storage failure at exactly that
// statement, and binds the same single argument.
const roleFaultQuery = `SELECT (1/0)::int::boolean WHERE $1::text IS NOT NULL`

// OpenRoleFaultDB opens a second database/sql handle on the database dsn
// names, through the driver of db, whose connections fail the actor-role read
// of every role in the returned RoleFaults and run every other statement as
// given. A store built over it is the store under test; the fixture's
// FailActorRoleRead adds to the set. The handle opens at most maxOpen
// connections and is closed when t ends.
//
// It refuses a driver whose connections do not offer the context-aware
// database/sql interfaces (pgx's stdlib driver does), rather than silently
// losing one of them.
func OpenRoleFaultDB(t *testing.T, db *sql.DB, dsn string, maxOpen int) (*sql.DB, *RoleFaults, error) {
	t.Helper()

	dc, ok := db.Driver().(driver.DriverContext)
	if !ok {
		return nil, nil, errors.New("adminfix: role fault db: the driver cannot open a connector")
	}

	inner, err := dc.OpenConnector(dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("adminfix: role fault db: connector: %w", err)
	}

	faults := &RoleFaults{}
	out := sql.OpenDB(faultConnector{inner: inner, faults: faults})
	out.SetMaxOpenConns(maxOpen)
	t.Cleanup(func() { _ = out.Close() })

	return out, faults, nil
}

// fullConn is every driver interface database/sql uses of a pgx stdlib
// connection.
type fullConn interface {
	driver.Conn
	driver.ConnBeginTx
	driver.ConnPrepareContext
	driver.ExecerContext
	driver.QueryerContext
	driver.Pinger
	driver.SessionResetter
	driver.NamedValueChecker
}

type faultConnector struct {
	inner  driver.Connector
	faults *RoleFaults
}

func (c faultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	cn, err := c.inner.Connect(ctx)
	if err != nil {
		return nil, err
	}

	full, ok := cn.(fullConn)
	if !ok {
		_ = cn.Close()

		return nil, fmt.Errorf("adminfix: role fault db: the driver's connection (%T) lacks a context-aware interface", cn)
	}

	return &faultConn{fullConn: full, faults: c.faults}, nil
}

func (c faultConnector) Driver() driver.Driver { return c.inner.Driver() }

// faultConn is a connection rewriting a faulted actor-role read. Every other
// method is the inner connection's.
type faultConn struct {
	fullConn
	faults *RoleFaults
}

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.faults.hit(query, args) {
		query = roleFaultQuery
	}

	return c.fullConn.QueryContext(ctx, query, args)
}

// FullStore is every administration port and identity port one SQL identity
// store offers.
type FullStore interface {
	Store
	admin.RoleStore
	admin.GrantStore
	admin.AssignmentStore
	admin.GroupStore
	admin.OrganizationStore
}

// ActingStore is a FullStore whose every judged administration write runs
// under the context Act returns, so a suite that calls the ports with a bare
// context still names an actor to a guarded store. Reads, the reservation
// purge and the identity port's writes pass the context through unchanged.
type ActingStore struct {
	FullStore
	Act func(context.Context) context.Context
}

var _ FullStore = ActingStore{}

// CreateUser makes the write under the context Act returns.
func (s ActingStore) CreateUser(ctx context.Context, u admin.NewUser) (admin.User, error) {
	return s.FullStore.CreateUser(s.Act(ctx), u)
}

// UpdateUser makes the write under the context Act returns.
func (s ActingStore) UpdateUser(
	ctx context.Context, id identity.UserID, version int64, change admin.UserChange, release admin.UsernameRelease,
) (admin.User, bool, error) {
	return s.FullStore.UpdateUser(s.Act(ctx), id, version, change, release)
}

// SetActive makes the write under the context Act returns.
func (s ActingStore) SetActive(ctx context.Context, id identity.UserID, version int64, active bool) (admin.User, bool, error) {
	return s.FullStore.SetActive(s.Act(ctx), id, version, active)
}

// DeleteUser makes the write under the context Act returns.
func (s ActingStore) DeleteUser(ctx context.Context, id identity.UserID, version int64) error {
	return s.FullStore.DeleteUser(s.Act(ctx), id, version)
}

// SetPassword makes the write under the context Act returns.
func (s ActingStore) SetPassword(
	ctx context.Context, id identity.UserID, version int64, hash []byte, at time.Time,
) (admin.User, error) {
	return s.FullStore.SetPassword(s.Act(ctx), id, version, hash, at)
}

// ImportUser makes the write under the context Act returns.
func (s ActingStore) ImportUser(
	ctx context.Context, u admin.ImportedUser, release admin.UsernameRelease,
) (admin.ImportOutcome, error) {
	return s.FullStore.ImportUser(s.Act(ctx), u, release)
}

// CreateRole makes the write under the context Act returns.
func (s ActingStore) CreateRole(ctx context.Context, r admin.Role) (admin.Role, error) {
	return s.FullStore.CreateRole(s.Act(ctx), r)
}

// UpdateRole makes the write under the context Act returns.
func (s ActingStore) UpdateRole(ctx context.Context, name string, version int64, c admin.RoleChange) (admin.Role, error) {
	return s.FullStore.UpdateRole(s.Act(ctx), name, version, c)
}

// DeleteRole makes the write under the context Act returns.
func (s ActingStore) DeleteRole(ctx context.Context, name string, version int64, force bool) error {
	return s.FullStore.DeleteRole(s.Act(ctx), name, version, force)
}

// ReplaceGrants makes the write under the context Act returns.
func (s ActingStore) ReplaceGrants(
	ctx context.Context, role string, version int64, resources []admin.ResourceGrants,
) (int64, error) {
	return s.FullStore.ReplaceGrants(s.Act(ctx), role, version, resources)
}

// AddAssignment makes the write under the context Act returns.
func (s ActingStore) AddAssignment(
	ctx context.Context, id identity.UserID, version int64, a admin.Assignment,
) (int64, error) {
	return s.FullStore.AddAssignment(s.Act(ctx), id, version, a)
}

// RemoveAssignment makes the write under the context Act returns.
func (s ActingStore) RemoveAssignment(ctx context.Context, id identity.UserID, version int64, grant string) (int64, error) {
	return s.FullStore.RemoveAssignment(s.Act(ctx), id, version, grant)
}

// SetPrimary makes the write under the context Act returns.
func (s ActingStore) SetPrimary(ctx context.Context, id identity.UserID, version int64, grant string) (int64, error) {
	return s.FullStore.SetPrimary(s.Act(ctx), id, version, grant)
}

// CreateGroup makes the write under the context Act returns.
func (s ActingStore) CreateGroup(ctx context.Context, g admin.Group) (admin.Group, error) {
	return s.FullStore.CreateGroup(s.Act(ctx), g)
}

// UpdateGroup makes the write under the context Act returns.
func (s ActingStore) UpdateGroup(
	ctx context.Context, id string, version int64, c admin.GroupChange,
) (admin.Group, admin.Group, error) {
	return s.FullStore.UpdateGroup(s.Act(ctx), id, version, c)
}

// DeleteGroup makes the write under the context Act returns.
func (s ActingStore) DeleteGroup(ctx context.Context, id string, version int64) error {
	return s.FullStore.DeleteGroup(s.Act(ctx), id, version)
}

// CreateOrganization makes the write under the context Act returns.
func (s ActingStore) CreateOrganization(ctx context.Context, o admin.Organization) (admin.Organization, error) {
	return s.FullStore.CreateOrganization(s.Act(ctx), o)
}

// UpdateOrganization makes the write under the context Act returns.
func (s ActingStore) UpdateOrganization(
	ctx context.Context, id string, version int64, c admin.OrganizationChange,
) (admin.Organization, admin.Organization, error) {
	return s.FullStore.UpdateOrganization(s.Act(ctx), id, version, c)
}

// DeleteOrganization makes the write under the context Act returns.
func (s ActingStore) DeleteOrganization(ctx context.Context, id string, version int64) error {
	return s.FullStore.DeleteOrganization(s.Act(ctx), id, version)
}
