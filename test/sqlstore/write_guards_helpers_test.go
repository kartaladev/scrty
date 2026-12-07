package sqlstore_test

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/pkg/id"
	"github.com/kartaladev/scrty/store/sqlstore"
	admintest "github.com/kartaladev/scrty/test/admin"
)

// guardWorld is one write-guard case's database: holderWorld's raw-SQL
// seeding, plus a group and organization, the store under test and the
// records it logged.
//
// The default seed:
//   - roles ops and sec (super), OPS and help (not super);
//   - root, holding ops as his only, primary grant: the only super-role
//     holder;
//   - alice and carol, each holding help as a primary grant;
//   - group g1 with organization o1, and g2 and o2 that nothing names.
type guardWorld struct {
	*holderWorld

	store *sqlstore.IdentityStore
	logs  *syncBuffer

	groups map[string]string // name -> id
	orgs   map[string]string // name -> id
}

// guardOptions shape a guardWorld.
type guardOptions struct {
	// unguarded builds the store without WithWriteGuards.
	unguarded bool
	// bare skips the default seed's users, leaving the roles, groups and
	// organizations, so a case seeds the users itself.
	bare bool
	// seed runs after the default seed.
	seed func(w *guardWorld)
	// opts are added to the store's options.
	opts []sqlstore.Option
}

func newGuardWorld(t *testing.T, o guardOptions) *guardWorld {
	t.Helper()

	conn := migratedIdentityDB(t)
	w := &guardWorld{
		holderWorld: &holderWorld{t: t, db: conn.DB, users: map[string]string{}, grants: map[string]string{}},
		logs:        &syncBuffer{},
		groups:      map[string]string{},
		orgs:        map[string]string{},
	}
	w.role("ops", true)
	w.role("sec", true)
	w.role("OPS", false)
	w.role("help", false)
	if !o.bare {
		w.superHolder("root", "ops")
		w.holder("alice", "help")
		w.holder("carol", "help")
	}
	w.group("g1")
	w.group("g2")
	w.organization("o1", "g1")
	w.organization("o2", "")
	if o.seed != nil {
		o.seed(w)
	}

	w.clock = clockwork.NewFakeClockAt(lastHolderAt)
	opts := []sqlstore.Option{
		sqlstore.WithClock(w.clock),
		sqlstore.WithLogger(slog.New(slog.NewTextHandler(w.logs, nil))),
	}
	if !o.unguarded {
		opts = append(opts, sqlstore.WithWriteGuards())
	}
	opts = append(opts, o.opts...)
	w.store = newIdentityStore(t, conn.DB, opts...)

	return w
}

// superHolder stores user, active and live, whose only grant is a primary
// grant of the super role role, the grant's copy of the flag set as the
// store keeps it.
func (w *guardWorld) superHolder(user, role string) {
	w.t.Helper()
	w.user(user, true, false)
	w.grant(user, role, 0, true, true, time.Time{}, time.Time{})
}

func (w *guardWorld) group(name string) {
	w.t.Helper()
	gid := freshID(w.t)
	w.exec(`INSERT INTO scrty_groups (id, name, internal, version, created_at, updated_at)
VALUES ($1, $2, false, 1, $3, $3)`, gid, name, lastHolderAt)
	w.groups[name] = gid
}

func (w *guardWorld) organization(name, group string) {
	w.t.Helper()
	oid := freshID(w.t)
	var gid any
	if group != "" {
		gid = w.groups[group]
	}
	w.exec(`INSERT INTO scrty_organizations (id, name, group_id, version, created_at, updated_at)
VALUES ($1, $2, $3, 1, $4, $4)`, oid, name, gid, lastHolderAt)
	w.orgs[name] = oid
}

// as is a context whose principal is user with the active role role. The
// principal claims the role is super whatever it is: the guards must read
// the stored flag, never trust the principal's.
func (w *guardWorld) as(ctx context.Context, user, role string) context.Context {
	return identity.WithPrincipal(ctx, &identity.Principal{
		ID:         w.ref(user),
		Username:   user,
		ActiveRole: &identity.AssignedRole{Name: role, Primary: true, SuperRole: true},
	})
}

// fingerprint digests every identity table, so a case can tell that a
// refused write changed nothing at all.
func (w *guardWorld) fingerprint() string {
	w.t.Helper()
	var b strings.Builder
	for _, table := range []string{
		"scrty_groups", "scrty_organizations", "scrty_roles", "scrty_users", "scrty_assigned_roles",
		"scrty_resource_privileges", "scrty_user_attributes", "scrty_password_history",
		"scrty_username_reservations",
	} {
		var digest string
		require.NoError(w.t, w.db.QueryRowContext(w.t.Context(),
			`SELECT coalesce(md5(string_agg(t::text, ',' ORDER BY t::text)), '') FROM `+table+` t`).Scan(&digest))
		b.WriteString(table + "=" + digest + ";")
	}

	return b.String()
}

// roleIsSuper reads the stored super flag of role.
func (w *guardWorld) roleIsSuper(role string) bool {
	w.t.Helper()
	var super bool
	require.NoError(w.t, w.db.QueryRowContext(w.t.Context(),
		`SELECT super_role FROM scrty_roles WHERE name = $1`, role).Scan(&super))

	return super
}

func freshID(t *testing.T) string {
	t.Helper()
	v, err := id.NewV7Generator().NewID()
	require.NoError(t, err)

	return v.String()
}

// requireEscalation asserts err is the escalation refusal naming rule, and
// nothing else.
func requireEscalation(t *testing.T, err error, rule string) {
	t.Helper()
	require.ErrorIs(t, err, admin.ErrEscalation)
	var esc admin.EscalationError
	require.ErrorAs(t, err, &esc)
	require.Equal(t, rule, esc.Rule)
	for _, other := range []error{admin.ErrNotFound, admin.ErrStaleUpdate, admin.ErrLastHolder, admin.ErrNoActor,
		admin.ErrInvalidInput, admin.ErrAlreadyExists, admin.ErrStillAssigned} {
		require.NotErrorIs(t, err, other)
	}
}

// requireLastSuper asserts err is the last-super refusal: ErrLastHolder with
// the fixed text, naming no role and no user.
func requireLastSuper(t *testing.T, err error) {
	t.Helper()
	require.ErrorIs(t, err, admin.ErrLastHolder)
	require.Contains(t, err.Error(), admin.LastSuperHolderError().Error())
	for _, name := range []string{"root", "ann", "ben", "ops", "sec"} {
		require.NotContains(t, err.Error(), name)
	}
}

// syncBuffer is a bytes.Buffer safe for the concurrent writes of a logger.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// roleReadFault is a consumer's handle over a caller's transaction whose read
// of the actor's role, locked or not, fails in PostgreSQL itself (division by zero, SQLSTATE
// 22012), standing in for a storage failure at exactly that statement. Every
// other statement runs as given.
type roleReadFault struct {
	*sql.Tx
}

func (h roleReadFault) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	if query == pgschema.ActorRoleSuper(pgschema.LockShare) || query == pgschema.ActorRoleSuper(pgschema.LockUpdate) ||
		query == pgschema.ActorRoleSuperUnlocked() {
		query = `SELECT (1/0)::int::boolean WHERE $1::text IS NOT NULL`
	}

	return h.Tx.QueryRowContext(ctx, query, args...)
}

// handleKey is where these cases attach the handle handleResolver returns.
type handleKey struct{}

// handleResolver is a consumer WithTxResolver returning the handle attached
// under handleKey.
func handleResolver() sqlstore.Option {
	return sqlstore.WithTxResolver(func(ctx context.Context) (sqlstore.DBTX, bool) {
		h, ok := ctx.Value(handleKey{}).(sqlstore.DBTX)
		return h, ok
	})
}

// raceWait bounds how long a case waits for a write to queue or return.
const raceWait = 30 * time.Second

// awaitWaiting polls hold until n sessions queue behind it, directly or
// behind another waiter, and fails the case after raceWait.
func (w *guardWorld) awaitWaiting(hold admintest.ProtectionHold, n int) {
	w.t.Helper()

	deadline := time.Now().Add(raceWait)
	for {
		got, err := hold.Waiting(w.t.Context())
		require.NoError(w.t, err)
		if got >= n {
			return
		}
		if time.Now().After(deadline) {
			require.FailNowf(w.t, "writes did not queue", "%d of %d writes waited after %v", got, n, raceWait)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
