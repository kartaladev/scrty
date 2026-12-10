package admintest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/authenticate/password"
	"github.com/kartaladev/scrty/identity"
)

// RunWriteGuardSuite checks the write guards of an identity store: under the
// guards, every write of the administration store ports made under a
// principal is refused with admin.EscalationError unless the actor's active
// role is stored as a super role at the time of the write (rule
// admin.RuleSuperActor), and an administrative write to the actor's own record
// is refused (admin.RuleSelf); a write with no actor is admin.ErrNoActor;
// reads, the purge of ended username reservations, the identity port's writes
// and a system actor's calls are not judged by those two rules; the last
// super-role holder cannot be removed (admin.LastSuperHolderError), whoever
// the actor; the target check (admin.TargetChecker) answers as a write would;
// and the guards hold under concurrent writes.
//
// Its preflight requires f to be a GuardFixture whose guarded fixture is a
// GuardedFixture with working HoldRole and HoldLastSuper hooks, the Users,
// Importer, Roles, Grants, Assignments, Loader and Provisioner ports on both
// fixtures, and a guarded Users port that implements admin.GuardReporter,
// reporting the guards on, and admin.TargetChecker. A fixture that lacks any
// of them fails the run before any case, naming what is missing and
// ErrHookUnsupported. When f is a GroupFixture the guarded fixture must be
// one too, and the group and organization writes are judged as well;
// otherwise the suite logs that it did not check them. RoleReadFaulter is
// optional: without it the one case that needs it is skipped, saying so.
//
// RunConformanceSuite does not run it. Whether a super-role holder exists is
// a property of the whole installation, so its cases run one after another,
// never in parallel, over one fixture, and each deletes the users it seeded
// when it ends. Run it over records of its own: where no user outside its
// cases holds a super role as their primary assignment, and where no other
// run writes while it runs.
//
// A consumer whose identity store offers the guards calls it from their own
// test:
//
//	func TestMyStoreWriteGuards(t *testing.T) {
//	    admintest.RunWriteGuardSuite(t, newMyAdminFixture(t))
//	}
func RunWriteGuardSuite(t *testing.T, fixture Fixture) {
	t.Helper()

	groups := requireGuards(t, fixture)
	runWriteGuardSuite(t, fixture, groups)
}

// requireGuards fails the run, before any case, when f cannot build a guarded
// store with every port and hook the write-guard part uses. It reports
// whether the group and organization writes are checked too.
func requireGuards(t *testing.T, f Fixture) bool {
	t.Helper()

	require.NotNil(t, f, "the write-guard part needs a fixture to build the implementation under test")

	missing := func(hook string, detail any) {
		t.Errorf("admintest: required hook %s is missing: %v: %v", hook, ErrHookUnsupported, detail)
		t.FailNow()
	}

	gf, ok := f.(GuardFixture)
	if !ok {
		missing("GuardFixture", "the fixture does not implement it")
	}

	got, err := gf.WithGuards()
	switch {
	case errors.Is(err, ErrHookUnsupported):
		missing("GuardFixture", err)
	case err != nil:
		require.FailNowf(t, "admintest: required hook GuardFixture failed on the preflight probe", "%v", err)
	case got == nil:
		require.FailNow(t,
			"admintest: required hook GuardFixture failed on the preflight probe: it returned no fixture")
	}

	gd, ok := got.(GuardedFixture)
	if !ok {
		missing("GuardedFixture", "the fixture WithGuards returned does not implement it")
	}

	for _, fx := range []struct {
		label string
		f     Fixture
	}{{label: "fixture", f: f}, {label: "guarded fixture", f: gd}} {
		ports := []struct {
			name  string
			isNil bool
		}{
			{name: "Users", isNil: fx.f.Users() == nil},
			{name: "Importer", isNil: fx.f.Importer() == nil},
			{name: "Roles", isNil: fx.f.Roles() == nil},
			{name: "Grants", isNil: fx.f.Grants() == nil},
			{name: "Assignments", isNil: fx.f.Assignments() == nil},
			{name: "Loader", isNil: fx.f.Loader() == nil},
			{name: "Provisioner", isNil: fx.f.Provisioner() == nil},
		}
		for _, p := range ports {
			if p.isNil {
				t.Errorf("admintest: the %s returned no %s port", fx.label, p.name)
			}
		}
	}

	if t.Failed() {
		t.FailNow()
	}

	if r, ok := gd.Users().(admin.GuardReporter); !ok || !r.WriteGuards().Enabled {
		t.Errorf("admintest: required hook GuardReporter is missing: %v: the guarded fixture's Users port must "+
			"implement admin.GuardReporter and report the guards on", ErrHookUnsupported)
	}

	if _, ok := gd.Users().(admin.TargetChecker); !ok {
		t.Errorf("admintest: required hook TargetChecker is missing: %v: the guarded fixture's Users port must "+
			"implement admin.TargetChecker", ErrHookUnsupported)
	}

	_, groups := f.(GroupFixture)
	if groups {
		requireGroupPorts(t, f)
		requireGroupPorts(t, gd)
	} else {
		t.Log("admintest: the fixture is no GroupFixture, so the group and organization writes were not checked")
	}

	if t.Failed() {
		t.FailNow()
	}

	ctx := t.Context()
	probe := roleName(t, "probe")
	mustCreateRole(ctx, t, f, probe)

	holds := []struct {
		name string
		take func() (ProtectionHold, error)
	}{
		{name: "HoldRole", take: func() (ProtectionHold, error) { return gd.HoldRole(ctx, probe, RoleLockUpdate) }},
		{name: "HoldLastSuper", take: func() (ProtectionHold, error) { return gd.HoldLastSuper(ctx) }},
	}

	for _, h := range holds {
		hold, err := h.take()

		switch {
		case errors.Is(err, ErrHookUnsupported):
			t.Errorf("admintest: required hook %s is missing: %v", h.name, err)
		case err != nil:
			t.Errorf("admintest: required hook %s failed on the preflight probe: %v", h.name, err)
		case hold == nil:
			t.Errorf("admintest: required hook %s failed on the preflight probe: it returned no hold", h.name)
		default:
			if err := hold.Release(); err != nil {
				t.Errorf("admintest: required hook %s failed to release the preflight probe: %v", h.name, err)
			}
		}
	}

	if t.Failed() {
		t.FailNow()
	}

	return groups
}

func runWriteGuardSuite(t *testing.T, f Fixture, groups bool) {
	t.Helper()

	t.Run("SuperActor", func(t *testing.T) { guardSuperActor(t, f, groups) })
	t.Run("Self", func(t *testing.T) { guardSelf(t, f) })
	t.Run("Outside", func(t *testing.T) { guardOutside(t, f) })
	t.Run("LastSuper", func(t *testing.T) { guardLastSuper(t, f) })
	t.Run("Reads", func(t *testing.T) { guardReads(t, f, groups) })
	t.Run("DefaultOff", func(t *testing.T) { guardDefaultOff(t, f) })
	t.Run("CheckTarget", func(t *testing.T) { guardCheckTarget(t, f) })
	t.Run("CheckActor", func(t *testing.T) { guardCheckActor(t, f) })
	t.Run("Races", func(t *testing.T) { guardRaces(t, f) })
}

// guardUser is a user a write-guard case seeds.
type guardUser struct {
	id       identity.UserID
	username string
}

// guardWorld is what a write-guard case seeds through the fixture's own,
// unguarded ports: the super roles ops and sec, the role help that is not
// super, and the users the case adds. g is a guarded store over the same
// records, built for the case. Every user the world seeds is deleted when the
// case ends, so no later case sees it as a super-role holder.
type guardWorld struct {
	f Fixture
	g GuardedFixture

	ops, sec, help string

	users []identity.UserID
}

// newGuardWorld seeds the base world through f and builds the case's guarded
// store.
func newGuardWorld(ctx context.Context, t *testing.T, f Fixture) *guardWorld {
	t.Helper()

	w := &guardWorld{f: f, ops: roleName(t, "ops"), sec: roleName(t, "sec"), help: roleName(t, "help")}
	t.Cleanup(func() { w.retire(ctx, t) })

	w.role(ctx, t, w.ops, true)
	w.role(ctx, t, w.sec, true)
	w.role(ctx, t, w.help, false)
	w.g = guarded(t, f)

	return w
}

// guarded returns f's guarded fixture, fresh for the case.
func guarded(t *testing.T, f Fixture) GuardedFixture {
	t.Helper()

	gf, ok := f.(GuardFixture)
	require.True(t, ok, "the preflight let a fixture without guards through")

	got, err := gf.WithGuards()
	require.NoError(t, err, "the case could not build the guarded store it needs")

	gd, ok := got.(GuardedFixture)
	require.True(t, ok, "the preflight let a guarded fixture without its hooks through")

	return gd
}

// retire deletes, through the unguarded ports, every live user the world
// seeded.
func (w *guardWorld) retire(ctx context.Context, t *testing.T) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), raceBound)
	defer cancel()

	for _, id := range w.users {
		u, err := w.f.Users().GetUser(cctx, id)
		if errors.Is(err, admin.ErrNotFound) {
			continue
		}

		if err == nil {
			err = w.f.Users().DeleteUser(cctx, id, u.Version)
		}

		assert.NoError(t, err,
			"the case could not delete a user it seeded, so a later case may see a super-role holder")
	}
}

// role creates a role through the unguarded ports, super when super is set.
func (w *guardWorld) role(ctx context.Context, t *testing.T, name string, super bool) {
	t.Helper()

	r := mustCreateRole(ctx, t, w.f, name)
	if !super {
		return
	}

	_, err := w.f.Roles().UpdateRole(ctx, name, r.Version, admin.RoleChange{SuperRole: &super})
	require.NoError(t, err, "the case could not mark the role it needs as a super role")
}

// addUser creates an active user through the unguarded ports, with primary as
// its primary assignment when not empty, and others as further assignments.
func (w *guardWorld) addUser(ctx context.Context, t *testing.T, primary string, others ...string) guardUser {
	t.Helper()

	i := len(w.users) + 1
	id := newUserID(t)
	w.users = append(w.users, id)

	name := username(t, i)
	u := mustCreateUser(ctx, t, w.f, admin.NewUser{ID: id, Username: name, Name: "Guarded " + strconv.Itoa(i),
		Email: email(t, i)})

	v := u.Version
	if primary != "" {
		v = mustAssign(ctx, t, w.f, id, v, admin.Assignment{Role: primary, Primary: true})
	}

	for _, r := range others {
		v = mustAssign(ctx, t, w.f, id, v, admin.Assignment{Role: r})
	}

	return guardUser{id: id, username: name}
}

// claim records an identifier a guarded write may create, so that the world
// deletes it when the case ends.
func (w *guardWorld) claim(id identity.UserID) { w.users = append(w.users, id) }

// version reads the user's version through the unguarded ports.
func (w *guardWorld) version(ctx context.Context, t *testing.T, u guardUser) int64 {
	t.Helper()

	return mustGetUser(ctx, t, w.f, u.id).Version
}

// clearSuper writes the removal of the super flag of the role through the
// guarded store, as the actor of ctx.
func (w *guardWorld) clearSuper(ctx context.Context, role string, version int64) error {
	cleared := false
	_, err := w.g.Roles().UpdateRole(ctx, role, version, admin.RoleChange{SuperRole: &cleared})

	return err
}

// roleVersion reads the role's version through the unguarded ports.
func (w *guardWorld) roleVersion(ctx context.Context, t *testing.T, name string) int64 {
	t.Helper()

	r, err := w.f.Roles().GetRole(ctx, name)
	require.NoError(t, err, "the case could not read a role it seeded")

	return r.Version
}

// grantID returns the identifier of u's grant of role.
func (w *guardWorld) grantID(ctx context.Context, t *testing.T, u guardUser, role string) string {
	t.Helper()

	roles, _, err := w.f.Assignments().ListAssignments(ctx, u.id)
	require.NoError(t, err, "the case could not list the grants it seeded")

	return grantOf(t, roles, role).ID
}

// userState is everything the unguarded ports show of the user: what a
// refused write must leave as it was.
func (w *guardWorld) userState(ctx context.Context, t *testing.T, id identity.UserID) string {
	t.Helper()

	u, err := w.f.Users().GetUser(ctx, id)
	if err != nil {
		return "user: " + reasonOf(err)
	}

	hash, err := w.f.Users().CurrentPasswordHash(ctx, id)
	require.NoError(t, err, "the case could not read a user's password hash")

	roles, _, err := w.f.Assignments().ListAssignments(ctx, id)
	require.NoError(t, err, "the case could not list a user's grants")

	grants := make([]string, 0, len(roles))
	for _, r := range roles {
		grants = append(grants, fmt.Sprintf("%s/%s/primary=%t", r.ID, r.Name, r.Primary))
	}

	slices.Sort(grants)

	return fmt.Sprintf("v%d active=%t name=%q email=%q hash=%q grants=%v",
		u.Version, u.Active, u.Name, u.Email, hash, grants)
}

// active reports whether the live user is active, through the unguarded
// ports.
func (w *guardWorld) active(ctx context.Context, t *testing.T, u guardUser) bool {
	t.Helper()

	got, err := w.f.Users().GetUser(ctx, u.id)
	if errors.Is(err, admin.ErrNotFound) {
		return false
	}

	require.NoError(t, err, "the case could not read back a user it seeded")

	return got.Active
}

// holdsSuper reports whether u is live, active, and has role, stored as a
// super role, as its only primary grant. A role that no longer exists is held
// by nobody.
func (w *guardWorld) holdsSuper(ctx context.Context, t *testing.T, u guardUser, role string) bool {
	t.Helper()

	if !w.active(ctx, t, u) {
		return false
	}

	roles, _, err := w.f.Assignments().ListAssignments(ctx, u.id)
	require.NoError(t, err, "the case could not list the grants it seeded")

	r, err := w.f.Roles().GetRole(ctx, role)
	if errors.Is(err, admin.ErrNotFound) {
		return false
	}

	require.NoError(t, err, "the case could not read a role it seeded")

	p := primaries(roles)

	return r.SuperRole && len(p) == 1 && p[0] == role
}

// roleState is everything the unguarded ports show of the role.
func (w *guardWorld) roleState(ctx context.Context, t *testing.T, name string) string {
	t.Helper()

	r, err := w.f.Roles().GetRole(ctx, name)
	if err != nil {
		return "role: " + reasonOf(err)
	}

	grants, _, err := w.f.Grants().GetGrants(ctx, name)
	require.NoError(t, err, "the case could not read a role's grants")

	return fmt.Sprintf("v%d super=%t display=%q description=%q grants=%d",
		r.Version, r.SuperRole, r.DisplayName, r.Description, len(grants))
}

// actorCtx returns ctx carrying a principal with the identifier, active as
// its active role (none when nil) and held as every role it holds.
func actorCtx(ctx context.Context, id identity.UserID, active *identity.AssignedRole,
	held ...*identity.AssignedRole,
) context.Context {
	return identity.WithPrincipal(ctx, &identity.Principal{ID: id, Name: "Actor", ActiveRole: active, Roles: held})
}

// asRole returns ctx carrying u as a principal whose active role is role,
// with the principal's super flag set to super, as the chain built it when
// the request began.
func asRole(ctx context.Context, u guardUser, role string, super bool) context.Context {
	r := &identity.AssignedRole{Name: role, Primary: true, SuperRole: super}

	return actorCtx(ctx, u.id, r, r)
}

// requireEscalation requires err to be the escalation refusal naming rule,
// matching no other administration reason and naming none of users.
func requireEscalation(t *testing.T, err error, rule admin.EscalationRule, users ...guardUser) {
	t.Helper()

	var ee admin.EscalationError
	require.ErrorAsf(t, err, &ee, "the write must be refused as admin.EscalationError naming %s", rule)
	assert.Equal(t, rule, ee.Rule, "the refusal names the wrong rule")
	require.ErrorIs(t, err, admin.ErrEscalation)

	for _, r := range adminReasons {
		if !errors.Is(r, admin.ErrEscalation) {
			assert.NotErrorIs(t, err, r, "an escalation refusal must match no other administration reason")
		}
	}

	requireNamesNone(t, err, users...)
}

// requireNamesNone requires err's text to name none of users.
func requireNamesNone(t *testing.T, err error, users ...guardUser) {
	t.Helper()

	for _, u := range users {
		if u.username != "" {
			assert.NotContains(t, err.Error(), u.username, "the refusal must not name a user")
		}

		if u.id != "" {
			assert.NotContains(t, err.Error(), string(u.id), "the refusal must not name a user")
		}
	}
}

// lastSuperText is the fixed text of the last-super refusal.
const lastSuperText = "admin: the change would remove the last super-role holder"

// requireLastSuper requires err to be the last-super refusal: the last-holder
// reason and no other, with the fixed text, naming none of users.
func requireLastSuper(t *testing.T, err error, users ...guardUser) {
	t.Helper()

	require.ErrorIs(t, err, admin.ErrLastHolder, "the change must be refused as removing the last super-role holder")
	assert.NotErrorIs(t, err, admin.ErrEscalation, "a last-super refusal is no escalation")

	for _, r := range adminReasons {
		if !errors.Is(r, admin.ErrLastHolder) {
			assert.NotErrorIs(t, err, r, "a last-super refusal must match no other administration reason")
		}
	}

	assert.True(t, chainHasText(err, lastSuperText),
		"some error in the refusal's chain must have exactly the fixed last-super text %q; got %q", lastSuperText, err)
	requireNamesNone(t, err, users...)
}

// chainHasText reports whether err, or any error it wraps, through Unwrap()
// error or Unwrap() []error, has exactly text as its Error().
func chainHasText(err error, text string) bool {
	if err == nil {
		return false
	}

	if err.Error() == text {
		return true
	}

	switch u := err.(type) { //nolint:errorlint // walking the chain by hand is the point
	case interface{ Unwrap() error }:
		return chainHasText(u.Unwrap(), text)
	case interface{ Unwrap() []error }:
		for _, e := range u.Unwrap() {
			if chainHasText(e, text) {
				return true
			}
		}
	}

	return false
}

// deactivate deactivates u through p, at u's current version.
func (w *guardWorld) deactivate(ctx context.Context, t *testing.T, p Fixture, u guardUser) error {
	t.Helper()

	_, _, err := p.Users().SetActive(ctx, u.id, w.version(ctx, t, u), false)

	return err
}

// writeProbe is one administration write made through a guarded store, and
// what the unguarded ports show of what it writes.
type writeProbe struct {
	call func(ctx context.Context, p Fixture) error
	// forged are the same write with an identifier that names no record, or
	// names one that exists already or was deleted, or with a stale
	// version, wherever the method takes one. Under an actor whose active
	// role is not super each must still be refused by super-actor: the rule
	// is judged before existence and version.
	forged []forgedWrite
	state  func() string
}

// forgedWrite is a write a super actor's store would refuse for existence or
// version, labelled with what is wrong with it.
type forgedWrite struct {
	what string
	call func(ctx context.Context, p Fixture) error
}

// writeMethod is one write method of the administration store ports.
type writeMethod struct {
	name string
	// groups marks a method of the group or organization ports.
	groups  bool
	prepare writePrepare
}

// writePrepare seeds what a write needs in w, carol being a user holding help
// as primary and extra after it, and returns the write.
type writePrepare func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser, extra string) writeProbe

// staleBy is how far ahead of the stored version a forged write's version
// is.
const staleBy = 5

// writeMethods are every write method of the UserStore, ImportStore,
// RoleStore, GrantStore, AssignmentStore, GroupStore and OrganizationStore
// ports but PurgeUsernameReservations, each with a write a super actor may
// make, and the forged writes of it.
func writeMethods() []writeMethod {
	type userWriteFn func(ctx context.Context, t *testing.T, p Fixture, id identity.UserID, version int64) error

	userWrite := func(write userWriteFn) writePrepare {
		return func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser, _ string) writeProbe {
			return writeProbe{
				call: func(ctx context.Context, p Fixture) error {
					return write(ctx, t, p, carol.id, w.version(ctx, t, carol))
				},
				forged: []forgedWrite{
					{what: "stale version", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, t, p, carol.id, w.version(ctx, t, carol)+staleBy)
					}},
					{what: "unknown identifier", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, t, p, newUserID(t), 1)
					}},
				},
				state: func() string { return w.userState(ctx, t, carol.id) },
			}
		}
	}

	roleWrite := func(name func(ctx context.Context, t *testing.T, w *guardWorld) string,
		write func(ctx context.Context, p Fixture, role string, version int64) error,
	) writePrepare {
		return func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
			role := name(ctx, t, w)

			return writeProbe{
				call: func(ctx context.Context, p Fixture) error {
					return write(ctx, p, role, w.roleVersion(ctx, t, role))
				},
				forged: []forgedWrite{
					{what: "stale version", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, p, role, w.roleVersion(ctx, t, role)+staleBy)
					}},
					{what: "unknown role", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, p, role+"-ghost", 1)
					}},
				},
				state: func() string { return w.roleState(ctx, t, role) },
			}
		}
	}

	// grantWrite is a write of one of carol's grants, by its identifier.
	grantWrite := func(
		write func(ctx context.Context, p Fixture, id identity.UserID, version int64, grant string) error,
	) writePrepare {
		return func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser, extra string) writeProbe {
			grant := w.grantID(ctx, t, carol, extra)

			return writeProbe{
				call: func(ctx context.Context, p Fixture) error {
					return write(ctx, p, carol.id, w.version(ctx, t, carol), grant)
				},
				forged: []forgedWrite{
					{what: "stale version", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, p, carol.id, w.version(ctx, t, carol)+staleBy, grant)
					}},
					{what: "unknown identifier", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, p, newUserID(t), 1, grant)
					}},
					{what: "unknown grant", call: func(ctx context.Context, p Fixture) error {
						return write(ctx, p, carol.id, w.version(ctx, t, carol), string(newUserID(t)))
					}},
				},
				state: func() string { return w.userState(ctx, t, carol.id) },
			}
		}
	}

	return []writeMethod{
		{
			name: "CreateUser",
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser, _ string) writeProbe {
				id := newUserID(t)
				w.claim(id)

				create := func(ctx context.Context, p Fixture, id identity.UserID, i int) error {
					_, err := p.Users().CreateUser(ctx,
						admin.NewUser{ID: id, Username: username(t, i), Name: "Created"})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error { return create(ctx, p, id, 90) },
					forged: []forgedWrite{
						{what: "existing identifier", call: func(ctx context.Context, p Fixture) error {
							return create(ctx, p, carol.id, 92)
						}},
					},
					state: func() string { return w.userState(ctx, t, id) + " | " + w.userState(ctx, t, carol.id) },
				}
			},
		},
		{
			name: "UpdateUser",
			prepare: userWrite(func(ctx context.Context, _ *testing.T, p Fixture, id identity.UserID, v int64) error {
				name := "Renamed display"
				_, _, err := p.Users().UpdateUser(ctx, id, v, admin.UserChange{Name: &name}, admin.UsernameRelease{})

				return err
			}),
		},
		{
			name: "SetActive",
			prepare: userWrite(func(ctx context.Context, _ *testing.T, p Fixture, id identity.UserID, v int64) error {
				_, _, err := p.Users().SetActive(ctx, id, v, false)

				return err
			}),
		},
		{
			name: "DeleteUser",
			prepare: userWrite(func(ctx context.Context, _ *testing.T, p Fixture, id identity.UserID, v int64) error {
				return p.Users().DeleteUser(ctx, id, v)
			}),
		},
		{
			name: "SetPassword",
			prepare: userWrite(func(ctx context.Context, t *testing.T, p Fixture, id identity.UserID, v int64) error {
				_, err := p.Users().SetPassword(ctx, id, v, []byte("hash-"+tag(t)), passwordSetAt)

				return err
			}),
		},
		{
			name: "ImportUser",
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				// A new identifier: a super actor's import of it is neither
				// self nor refused.
				id := newUserID(t)
				w.claim(id)

				// A deleted user, whose import a super actor's store refuses.
				gone := w.addUser(ctx, t, w.help)
				require.NoError(t, w.f.Users().DeleteUser(ctx, gone.id, w.version(ctx, t, gone)),
					"the case could not delete the user it needs")

				imp := func(ctx context.Context, p Fixture, id identity.UserID, i int) error {
					_, err := p.Importer().ImportUser(ctx, admin.ImportedUser{
						ID: id, Username: username(t, i), Name: "Imported", Active: true, Roles: []string{w.help},
					}, admin.UsernameRelease{})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error { return imp(ctx, p, id, 91) },
					forged: []forgedWrite{
						{what: "deleted identifier", call: func(ctx context.Context, p Fixture) error {
							return imp(ctx, p, gone.id, 93)
						}},
					},
					state: func() string { return w.userState(ctx, t, id) + " | " + w.userState(ctx, t, gone.id) },
				}
			},
		},
		{
			name: "CreateRole",
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				name := roleName(t, "created")

				create := func(ctx context.Context, p Fixture, name string) error {
					_, err := p.Roles().CreateRole(ctx, admin.Role{Name: name, DisplayName: "Created"})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error { return create(ctx, p, name) },
					forged: []forgedWrite{
						{what: "existing name", call: func(ctx context.Context, p Fixture) error {
							return create(ctx, p, w.help)
						}},
					},
					state: func() string { return w.roleState(ctx, t, name) + " | " + w.roleState(ctx, t, w.help) },
				}
			},
		},
		{
			name: "UpdateRole",
			prepare: roleWrite(
				func(_ context.Context, _ *testing.T, w *guardWorld) string { return w.help },
				func(ctx context.Context, p Fixture, role string, version int64) error {
					d := "Described"
					_, err := p.Roles().UpdateRole(ctx, role, version, admin.RoleChange{Description: &d})

					return err
				}),
		},
		{
			name: "DeleteRole",
			prepare: roleWrite(
				func(ctx context.Context, t *testing.T, w *guardWorld) string {
					name := roleName(t, "doomed")
					w.role(ctx, t, name, false)

					return name
				},
				func(ctx context.Context, p Fixture, role string, version int64) error {
					return p.Roles().DeleteRole(ctx, role, version, false)
				}),
		},
		{
			name: "ReplaceGrants",
			prepare: roleWrite(
				func(_ context.Context, _ *testing.T, w *guardWorld) string { return w.help },
				func(ctx context.Context, p Fixture, role string, version int64) error {
					_, err := p.Grants().ReplaceGrants(ctx, role, version, []admin.ResourceGrants{{
						Group: "wg-" + role, Resource: "reports",
						Grants: []admin.Grant{{Privilege: "read", Granted: true, Scope: identity.ScopeAll}},
					}})

					return err
				}),
		},
		{
			name: "AddAssignment",
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser, _ string) writeProbe {
				added := roleName(t, "added")
				w.role(ctx, t, added, false)

				add := func(ctx context.Context, p Fixture, id identity.UserID, v int64, role string) error {
					_, err := p.Assignments().AddAssignment(ctx, id, v, admin.Assignment{Role: role})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error {
						return add(ctx, p, carol.id, w.version(ctx, t, carol), added)
					},
					forged: []forgedWrite{
						{what: "stale version", call: func(ctx context.Context, p Fixture) error {
							return add(ctx, p, carol.id, w.version(ctx, t, carol)+staleBy, added)
						}},
						{what: "unknown identifier", call: func(ctx context.Context, p Fixture) error {
							return add(ctx, p, newUserID(t), 1, added)
						}},
						{what: "unknown role", call: func(ctx context.Context, p Fixture) error {
							return add(ctx, p, carol.id, w.version(ctx, t, carol), added+"-ghost")
						}},
					},
					state: func() string { return w.userState(ctx, t, carol.id) },
				}
			},
		},
		{
			name: "RemoveAssignment",
			prepare: grantWrite(
				func(ctx context.Context, p Fixture, id identity.UserID, version int64, grant string) error {
					_, err := p.Assignments().RemoveAssignment(ctx, id, version, grant)

					return err
				}),
		},
		{
			name: "SetPrimary",
			prepare: grantWrite(
				func(ctx context.Context, p Fixture, id identity.UserID, version int64, grant string) error {
					_, err := p.Assignments().SetPrimary(ctx, id, version, grant)

					return err
				}),
		},
		{
			name:   "CreateGroup",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := newRef(t)
				existing := mustCreateGroup(ctx, t, w.f.(GroupFixture), "Existing "+tag(t)).ID

				create := func(ctx context.Context, p Fixture, id string) error {
					_, err := p.(GroupFixture).Groups().CreateGroup(ctx, admin.Group{ID: id, Name: "Created " + tag(t)})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error { return create(ctx, p, id) },
					forged: []forgedWrite{
						{what: "existing identifier", call: func(ctx context.Context, p Fixture) error {
							return create(ctx, p, existing)
						}},
					},
					state: func() string {
						return groupState(ctx, t, w.f, id) + " | " + groupState(ctx, t, w.f, existing)
					},
				}
			},
		},
		{
			name:   "UpdateGroup",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := mustCreateGroup(ctx, t, w.f.(GroupFixture), "Group "+tag(t)).ID

				update := func(ctx context.Context, p Fixture, id string, v int64) error {
					name := "Renamed " + tag(t)
					_, _, err := p.(GroupFixture).Groups().UpdateGroup(ctx, id, v, admin.GroupChange{Name: &name})

					return err
				}

				return groupProbe(ctx, t, w, id, update)
			},
		},
		{
			name:   "DeleteGroup",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := mustCreateGroup(ctx, t, w.f.(GroupFixture), "Group "+tag(t)).ID

				return groupProbe(ctx, t, w, id, func(ctx context.Context, p Fixture, id string, v int64) error {
					return p.(GroupFixture).Groups().DeleteGroup(ctx, id, v)
				})
			},
		},
		{
			name:   "CreateOrganization",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := newRef(t)
				existing := mustCreateOrganization(ctx, t, w.f.(GroupFixture), "Existing "+tag(t), "").ID

				create := func(ctx context.Context, p Fixture, id string) error {
					_, err := p.(GroupFixture).Organizations().CreateOrganization(ctx,
						admin.Organization{ID: id, Name: "Created " + tag(t)})

					return err
				}

				return writeProbe{
					call: func(ctx context.Context, p Fixture) error { return create(ctx, p, id) },
					forged: []forgedWrite{
						{what: "existing identifier", call: func(ctx context.Context, p Fixture) error {
							return create(ctx, p, existing)
						}},
					},
					state: func() string {
						return organizationState(ctx, t, w.f, id) + " | " + organizationState(ctx, t, w.f, existing)
					},
				}
			},
		},
		{
			name:   "UpdateOrganization",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := mustCreateOrganization(ctx, t, w.f.(GroupFixture), "Org "+tag(t), "").ID

				return organizationProbe(ctx, t, w, id, func(ctx context.Context, p Fixture, id string, v int64) error {
					name := "Renamed " + tag(t)
					_, _, err := p.(GroupFixture).Organizations().UpdateOrganization(ctx, id, v,
						admin.OrganizationChange{Name: &name})

					return err
				})
			},
		},
		{
			name:   "DeleteOrganization",
			groups: true,
			prepare: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser, _ string) writeProbe {
				id := mustCreateOrganization(ctx, t, w.f.(GroupFixture), "Org "+tag(t), "").ID

				return organizationProbe(ctx, t, w, id, func(ctx context.Context, p Fixture, id string, v int64) error {
					return p.(GroupFixture).Organizations().DeleteOrganization(ctx, id, v)
				})
			},
		},
	}
}

// groupProbe is the probe of a versioned write of the group with the
// identifier, with its forged writes.
func groupProbe(ctx context.Context, t *testing.T, w *guardWorld, id string,
	write func(ctx context.Context, p Fixture, id string, version int64) error,
) writeProbe {
	return versionedProbe(t, id, write,
		func(ctx context.Context) int64 { return groupVersion(ctx, t, w.f, id) },
		func() string { return groupState(ctx, t, w.f, id) })
}

// organizationProbe is the probe of a versioned write of the organization
// with the identifier, with its forged writes.
func organizationProbe(ctx context.Context, t *testing.T, w *guardWorld, id string,
	write func(ctx context.Context, p Fixture, id string, version int64) error,
) writeProbe {
	return versionedProbe(t, id, write,
		func(ctx context.Context) int64 { return organizationVersion(ctx, t, w.f, id) },
		func() string { return organizationState(ctx, t, w.f, id) })
}

// versionedProbe builds the probe of a versioned write of the record with the
// identifier: the real call, a stale-version and an unknown-identifier forgery,
// and the record's observable state. version reads the record's stored version.
func versionedProbe(t *testing.T, id string,
	write func(ctx context.Context, p Fixture, id string, version int64) error,
	version func(ctx context.Context) int64, state func() string,
) writeProbe {
	return writeProbe{
		call: func(ctx context.Context, p Fixture) error { return write(ctx, p, id, version(ctx)) },
		forged: []forgedWrite{
			{what: "stale version", call: func(ctx context.Context, p Fixture) error {
				return write(ctx, p, id, version(ctx)+staleBy)
			}},
			{what: "unknown identifier", call: func(ctx context.Context, p Fixture) error {
				return write(ctx, p, newRef(t), 1)
			}},
		},
		state: state,
	}
}

func groupState(ctx context.Context, t *testing.T, f Fixture, id string) string {
	t.Helper()

	g, err := f.(GroupFixture).Groups().GetGroup(ctx, id)
	if err != nil {
		return "group: " + reasonOf(err)
	}

	return fmt.Sprintf("v%d name=%q internal=%t", g.Version, g.Name, g.Internal)
}

func groupVersion(ctx context.Context, t *testing.T, f Fixture, id string) int64 {
	t.Helper()

	g, err := f.(GroupFixture).Groups().GetGroup(ctx, id)
	require.NoError(t, err, "the case could not read a group it seeded")

	return g.Version
}

func organizationState(ctx context.Context, t *testing.T, f Fixture, id string) string {
	t.Helper()

	o, err := f.(GroupFixture).Organizations().GetOrganization(ctx, id)
	if err != nil {
		return "organization: " + reasonOf(err)
	}

	return fmt.Sprintf("v%d name=%q group=%q", o.Version, o.Name, o.Group)
}

func organizationVersion(ctx context.Context, t *testing.T, f Fixture, id string) int64 {
	t.Helper()

	o, err := f.(GroupFixture).Organizations().GetOrganization(ctx, id)
	require.NoError(t, err, "the case could not read an organization it seeded")

	return o.Version
}

// guardSuperActor checks rule super-actor: every write method is judged, and
// the actor's active role counts only when it is stored, exactly under its
// name, as a super role at the time of the write.
func guardSuperActor(t *testing.T, f Fixture, groups bool) {
	t.Run("EveryWrite", func(t *testing.T) { guardEveryWrite(t, f, groups) })

	type testCase struct {
		name string
		// actor returns the context of the actor making the write, seeding
		// what it needs.
		actor func(ctx context.Context, t *testing.T, w *guardWorld) context.Context
		// act is the write; nil deactivates carol.
		act    func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser) error
		assert func(t *testing.T, w *guardWorld, carol guardUser, err error)
	}

	refused := func(t *testing.T, w *guardWorld, carol guardUser, err error) {
		t.Helper()
		requireEscalation(t, err, admin.RuleSuperActor, carol)
		assert.True(t, w.active(t.Context(), t, carol), "a refused deactivation must change nothing")
	}
	allowed := func(t *testing.T, w *guardWorld, carol guardUser, err error) {
		t.Helper()
		require.NoError(t, err, "a super actor's write must not be refused")
		assert.False(t, w.active(t.Context(), t, carol), "the deactivation must be written")
	}
	named := func(name func(w *guardWorld) string, super bool,
	) func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
		return func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
			return asRole(ctx, guardUser{id: newUserID(t)}, name(w), super)
		}
	}

	cases := []testCase{
		{
			name: "super administrator",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				return asRole(ctx, w.addUser(ctx, t, w.ops), w.ops, true)
			},
			assert: allowed,
		},
		{
			name: "no active role",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				return actorCtx(ctx, w.addUser(ctx, t, w.ops).id, nil)
			},
			assert: refused,
		},
		{
			name:   "blank active role",
			actor:  named(func(*guardWorld) string { return " \t " }, true),
			assert: refused,
		},
		{
			name:   "unknown role",
			actor:  named(func(w *guardWorld) string { return w.ops + "-ghost" }, true),
			assert: refused,
		},
		{
			name: "look-alike role",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				look := strings.ToUpper(w.ops)
				w.role(ctx, t, look, false)

				return asRole(ctx, guardUser{id: newUserID(t)}, look, false)
			},
			assert: refused,
		},
		{
			// No role is stored under the upper-case name, so only a store
			// that folds the name finds the super role ops behind it.
			name:   "look-alike of a super role, not stored",
			actor:  named(func(w *guardWorld) string { return strings.ToUpper(w.ops) }, true),
			assert: refused,
		},
		{
			// The principal's copy of the flag is stale; the stored role
			// decides.
			name: "stored super role behind a principal flag that is not set",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				return asRole(ctx, w.addUser(ctx, t, w.ops), w.ops, false)
			},
			assert: allowed,
		},
		{
			name:   "padded role",
			actor:  named(func(w *guardWorld) string { return " " + w.ops + " " }, true),
			assert: refused,
		},
		{
			name:   "role name with a NUL byte",
			actor:  named(func(w *guardWorld) string { return w.ops + "\x00" }, true),
			assert: refused,
		},
		{
			name:   "role name that is not UTF-8",
			actor:  named(func(w *guardWorld) string { return w.ops + "\xff" }, true),
			assert: refused,
		},
		{
			name: "dormant super role",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				ed := w.addUser(ctx, t, w.help, w.ops)
				help := &identity.AssignedRole{Name: w.help, Primary: true}

				return actorCtx(ctx, ed.id, help, help, &identity.AssignedRole{Name: w.ops, SuperRole: true})
			},
			assert: refused,
		},
		{
			name: "switched super role",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				ed := w.addUser(ctx, t, w.help, w.ops)
				ops := &identity.AssignedRole{Name: w.ops, SuperRole: true}

				return actorCtx(ctx, ed.id, ops, &identity.AssignedRole{Name: w.help, Primary: true}, ops)
			},
			assert: allowed,
		},
		{
			name: "demoted before the write",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				root := asRole(ctx, w.addUser(ctx, t, w.ops), w.ops, true)
				ann := w.addUser(ctx, t, w.sec)

				err := w.clearSuper(asRole(ctx, ann, w.sec, true), w.ops, w.roleVersion(ctx, t, w.ops))
				require.NoError(t, err, "ann, a super administrator, could not clear the super flag of ops")

				return root
			},
			assert: refused,
		},
		{
			name: "non-super actor on an unknown identifier",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				return asRole(ctx, w.addUser(ctx, t, w.help), w.help, false)
			},
			act: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser) error {
				_, _, err := w.g.Users().SetActive(ctx, newUserID(t), 1, false)

				return err
			},
			assert: refused,
		},
		{
			name: "non-super actor with a stale version",
			actor: func(ctx context.Context, t *testing.T, w *guardWorld) context.Context {
				return asRole(ctx, w.addUser(ctx, t, w.help), w.help, false)
			},
			act: func(ctx context.Context, t *testing.T, w *guardWorld, carol guardUser) error {
				_, _, err := w.g.Users().SetActive(ctx, carol.id, w.version(ctx, t, carol)+staleBy, false)

				return err
			},
			assert: refused,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)
			carol := w.addUser(ctx, t, w.help)
			actx := tc.actor(ctx, t, w)

			var err error
			if tc.act != nil {
				err = tc.act(actx, t, w, carol)
			} else {
				err = w.deactivate(actx, t, w.g, carol)
			}

			tc.assert(t, w, carol, err)
		})
	}

	t.Run("storage failure reading the role", func(t *testing.T) { guardRoleReadFailure(t, f) })
}

// guardEveryWrite checks every write method of the ports in turn: with no
// actor it is admin.ErrNoActor, under an actor whose active role is not super
// it is refused by super-actor, and both change nothing; a super actor then
// makes the same write.
func guardEveryWrite(t *testing.T, f Fixture, groups bool) {
	for _, m := range writeMethods() {
		if m.groups && !groups {
			continue
		}

		t.Run(m.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)
			extra := roleName(t, "extra")
			w.role(ctx, t, extra, false)

			root := w.addUser(ctx, t, w.ops)
			alice := w.addUser(ctx, t, w.help)
			carol := w.addUser(ctx, t, w.help, extra)
			probe := m.prepare(ctx, t, w, carol, extra)

			before := probe.state()

			err := probe.call(ctx, w.g)
			require.ErrorIs(t, err, admin.ErrNoActor, "%s with no actor must be refused", m.name)
			require.Equal(t, before, probe.state(), "%s with no actor must change nothing", m.name)

			nonSuper := asRole(ctx, alice, w.help, false)

			err = probe.call(nonSuper, w.g)
			requireEscalation(t, err, admin.RuleSuperActor, alice, carol)
			require.Equal(t, before, probe.state(), "%s refused by super-actor must change nothing", m.name)

			for _, fw := range probe.forged {
				err = fw.call(nonSuper, w.g)
				if !assert.ErrorAsf(t, err, new(admin.EscalationError),
					"%s with %s by a non-super actor must be refused by super-actor, judged before existence and "+
						"version; got %v", m.name, fw.what, err) {
					continue
				}

				requireEscalation(t, err, admin.RuleSuperActor, alice, carol)
				require.Equal(t, before, probe.state(), "%s with %s refused by super-actor must change nothing",
					m.name, fw.what)
			}

			err = probe.call(asRole(ctx, root, w.ops, true), w.g)
			require.NoError(t, err, "a super actor's %s must not be refused", m.name)
			assert.NotEqual(t, before, probe.state(), "a super actor's %s must be written", m.name)
		})
	}
}

// guardRoleReadFailure checks that a storage failure while the actor's role
// is read fails the write with that failure and writes nothing.
func guardRoleReadFailure(t *testing.T, f Fixture) {
	ctx := t.Context()
	w := newGuardWorld(ctx, t, f)

	faulter, ok := w.g.(RoleReadFaulter)
	if !ok {
		t.Skip("admintest: the guarded fixture is no RoleReadFaulter, so a storage failure while the actor's " +
			"role is read was not checked")
	}

	faulty := roleName(t, "faulty")
	w.role(ctx, t, faulty, true)

	// Everything the case needs is seeded before the fault is installed, so
	// a fixture whose fault reaches its own seeding still runs the case.
	root := w.addUser(ctx, t, faulty)
	carol := w.addUser(ctx, t, w.help)
	cv := w.version(ctx, t, carol)

	err := faulter.FailActorRoleRead(ctx, faulty)
	if errors.Is(err, ErrHookUnsupported) {
		t.Skipf("admintest: FailActorRoleRead is unsupported (%v), so a storage failure while the actor's role is "+
			"read was not checked", err)
	}

	require.NoError(t, err, "the case could not install the fault it needs")

	_, _, err = w.g.Users().SetActive(asRole(ctx, root, faulty, true), carol.id, cv, false)
	require.Error(t, err, "a storage failure while the actor's role is read must fail the write")
	assert.Equal(t, "none", reasonOf(err),
		"a storage failure must match no administration reason, the escalation reason included: %v", err)
	assert.True(t, w.active(ctx, t, carol), "a write failed by storage must change nothing")
}

// selfAssert judges the outcome of a self-rule write: the error, and whether
// the state it started from, before, is unchanged.
type selfAssert func(t *testing.T, w *guardWorld, me guardUser, before string, err error)

// guardSelf checks rule self: no administrative write to the actor's own
// record or assignments, judged after super-actor and before the version.
func guardSelf(t *testing.T, f Fixture) {
	type testCase struct {
		name string
		// alice makes the write when set: an actor whose active role is
		// not super, on her own record. Otherwise root, a super actor, on
		// his.
		alice  bool
		act    func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error
		assert selfAssert
	}

	refused := func(rule admin.EscalationRule) selfAssert {
		return func(t *testing.T, w *guardWorld, me guardUser, before string, err error) {
			t.Helper()
			requireEscalation(t, err, rule, me)
			assert.Equal(t, before, w.userState(t.Context(), t, me.id), "a refused write must change nothing")
		}
	}
	newEmail := func(t *testing.T) string { return "self-" + tag(t) + "@example.com" }

	cases := []testCase{
		{
			name: "update",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				e := newEmail(t)
				_, _, err := w.g.Users().UpdateUser(ctx, me.id, w.version(ctx, t, me), admin.UserChange{Email: &e},
					admin.UsernameRelease{})

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "password",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				_, err := w.g.Users().SetPassword(ctx,
					me.id, w.version(ctx, t, me), []byte("self-"+tag(t)), passwordSetAt)

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "activation",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				return w.deactivate(ctx, t, w.g, me)
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "deletion",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				return w.g.Users().DeleteUser(ctx, me.id, w.version(ctx, t, me))
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "assignment added",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				_, err := w.g.Assignments().AddAssignment(ctx,
					me.id, w.version(ctx, t, me), admin.Assignment{Role: w.sec})

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "assignment removed",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				_, err := w.g.Assignments().RemoveAssignment(ctx,
					me.id, w.version(ctx, t, me), w.grantID(ctx, t, me, w.help))

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "primary re-marked",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				_, err := w.g.Assignments().SetPrimary(ctx, me.id, w.version(ctx, t, me), w.grantID(ctx, t, me, w.help))

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "import",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				_, err := w.g.Importer().ImportUser(ctx, admin.ImportedUser{
					ID: me.id, Username: me.username, Name: "Imported self", Email: newEmail(t), Active: true,
					Roles: []string{w.ops, w.help},
				}, admin.UsernameRelease{})

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			name: "own record with a stale version",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				name := "Stale self"
				_, _, err := w.g.Users().UpdateUser(ctx,
					me.id, w.version(ctx, t, me)+staleBy, admin.UserChange{Name: &name}, admin.UsernameRelease{})

				return err
			},
			assert: refused(admin.RuleSelf),
		},
		{
			// A store that accepts only its canonical form may answer not
			// found or invalid input; what is never allowed is the write.
			name: "own record under an upper-case identifier",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				name := "Upper-case self"
				_, _, err := w.g.Users().UpdateUser(ctx, identity.UserID(strings.ToUpper(string(me.id))),
					w.version(ctx, t, me), admin.UserChange{Name: &name}, admin.UsernameRelease{})

				return err
			},
			assert: func(t *testing.T, w *guardWorld, me guardUser, before string, err error) {
				t.Helper()
				require.Error(t, err, "an administrative write to the actor's own record, spelled in upper case, "+
					"must not be written")
				assert.Equal(t, before, w.userState(t.Context(), t, me.id), "a refused write must change nothing")

				if errors.Is(err, admin.ErrNotFound) || errors.Is(err, admin.ErrInvalidInput) {
					return
				}

				requireEscalation(t, err, admin.RuleSelf, me)
			},
		},
		{
			name:  "non-super first",
			alice: true,
			act: func(ctx context.Context, t *testing.T, w *guardWorld, me guardUser) error {
				e := newEmail(t)
				_, _, err := w.g.Users().UpdateUser(ctx, me.id, w.version(ctx, t, me), admin.UserChange{Email: &e},
					admin.UsernameRelease{})

				return err
			},
			assert: refused(admin.RuleSuperActor),
		},
		{
			name: "own role",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, _ guardUser) error {
				d := "Described by a holder"
				_, err := w.g.Roles().UpdateRole(ctx,
					w.ops, w.roleVersion(ctx, t, w.ops), admin.RoleChange{Description: &d})

				return err
			},
			assert: func(t *testing.T, w *guardWorld, _ guardUser, _ string, err error) {
				t.Helper()
				require.NoError(t, err, "a role write is never self, even on the actor's own role")
				assert.Contains(t, w.roleState(t.Context(), t, w.ops), "Described by a holder")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)

			// A second super-role holder, so no self case can be refused by
			// the last-super protection instead of rule self.
			w.addUser(ctx, t, w.sec)

			me := w.addUser(ctx, t, w.ops, w.help)
			actx := asRole(ctx, me, w.ops, true)

			if tc.alice {
				me = w.addUser(ctx, t, w.help)
				actx = asRole(ctx, me, w.help, false)
			}

			before := w.userState(ctx, t, me.id)
			tc.assert(t, w, me, before, tc.act(actx, t, w, me))
		})
	}
}

// guardOutside checks what the super-actor and self rules leave alone, and
// that a write with no actor is refused.
func guardOutside(t *testing.T, f Fixture) {
	type testCase struct {
		name   string
		act    func(ctx context.Context, t *testing.T, w *guardWorld, alice, carol guardUser) error
		assert func(t *testing.T, w *guardWorld, alice, carol guardUser, err error)
	}

	cases := []testCase{
		{
			name: "no actor on a direct port call",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, _, carol guardUser) error {
				return w.deactivate(ctx, t, w.g, carol)
			},
			assert: func(t *testing.T, w *guardWorld, _, carol guardUser, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor, "a bare context reaching the store must be refused")
				assert.True(t, w.active(t.Context(), t, carol), "a write with no actor must change nothing")
			},
		},
		{
			name: "system actor not judged",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, _, carol guardUser) error {
				sys := admin.WithSystemActor(ctx, "sync")
				id := newUserID(t)
				w.claim(id)

				out, err := w.g.Importer().ImportUser(sys, admin.ImportedUser{
					ID: id, Username: username(t, 80), Name: "Synced", Active: true, Roles: []string{w.help},
				}, admin.UsernameRelease{})
				if err != nil {
					return err
				}

				if out.Outcome != admin.ImportCreated {
					return fmt.Errorf("the import reported %v, not created", out.Outcome)
				}

				return w.deactivate(sys, t, w.g, carol)
			},
			assert: func(t *testing.T, w *guardWorld, _, carol guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "a system actor's writes are not judged by super-actor or self")
				assert.False(t, w.active(t.Context(), t, carol), "the system actor's deactivation must be written")
			},
		},
		{
			name: "purge not judged",
			act: func(ctx context.Context, _ *testing.T, w *guardWorld, alice, _ guardUser) error {
				if _, err := w.g.Users().PurgeUsernameReservations(ctx, reservationEpoch); err != nil {
					return fmt.Errorf("with no actor: %w", err)
				}

				_, err := w.g.Users().PurgeUsernameReservations(asRole(ctx, alice, w.help, false), reservationEpoch)

				return err
			},
			assert: func(t *testing.T, _ *guardWorld, _, _ guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "the purge of ended reservations is not judged")
			},
		},
		{
			name: "identity-port writes not judged",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, alice, _ guardUser) error {
				if _, err := w.g.Provisioner().Update(ctx, alice.username,
					identity.WithUserPassword([]byte("bare-"+tag(t)))); err != nil {
					return fmt.Errorf("with no actor: %w", err)
				}

				_, err := w.g.Provisioner().Update(asRole(ctx, alice, w.help, false), alice.username,
					identity.WithUserPassword([]byte("upgraded-"+tag(t))))

				return err
			},
			assert: func(t *testing.T, w *guardWorld, alice, _ guardUser, err error) {
				t.Helper()
				require.NoError(t, err,
					"a sign-in write through the identity port is not judged by super-actor or self")

				hash, herr := w.f.Users().CurrentPasswordHash(t.Context(), alice.id)
				require.NoError(t, herr)
				assert.Equal(t, []byte("upgraded-"+tag(t)), hash, "the upgraded hash must be stored")
			},
		},
		{
			name: "identity-port provisioning not judged",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, alice, _ guardUser) error {
				// Once with no actor, then as alice.
				for i, asAlice := range []bool{false, true} {
					pctx := ctx
					if asAlice {
						pctx = asRole(ctx, alice, w.help, false)
					}

					d, err := w.g.Provisioner().Provision(pctx, username(t, 70+i), identity.WithUserName("Provisioned"))
					if err != nil {
						return fmt.Errorf("provisioning %d: %w", i, err)
					}

					w.claim(d.ID)
				}

				return nil
			},
			assert: func(t *testing.T, _ *guardWorld, _, _ guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "a just-in-time provisioning through the identity port is not judged by "+
					"super-actor or self")
			},
		},
		{
			name: "password-history write not judged",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, alice, _ guardUser) error {
				h, ok := w.g.Users().(password.History)
				if !ok {
					t.Skip("admintest: the guarded Users port is no password.History, so its credential writes " +
						"were not checked")
				}

				if err := h.RetirePassword(ctx, alice.id, []byte("bare-retired-"+tag(t)), historyKeep); err != nil {
					return fmt.Errorf("with no actor: %w", err)
				}

				return h.RetirePassword(asRole(ctx, alice, w.help, false), alice.id, []byte("own-retired-"+tag(t)),
					historyKeep)
			},
			assert: func(t *testing.T, w *guardWorld, alice, _ guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "a password-history write made while the user changes their own password is "+
					"not judged by super-actor or self")

				got, herr := w.g.Users().(password.History).RecentPasswords(t.Context(), alice.id, historyKeep)
				require.NoError(t, herr)
				assert.Equal(t, [][]byte{[]byte("own-retired-" + tag(t)), []byte("bare-retired-" + tag(t))}, got,
					"both retired hashes must be recorded")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)
			w.addUser(ctx, t, w.ops)
			alice := w.addUser(ctx, t, w.help)
			carol := w.addUser(ctx, t, w.help)

			tc.assert(t, w, alice, carol, tc.act(ctx, t, w, alice, carol))
		})
	}
}

// lastSuperAct is a change made in the last-super world: ann's context is
// that of a super actor who switched to sec, a super role she holds only as a
// non-primary assignment, so she is no holder. root holds ops as his primary
// assignment, and help after it.
type lastSuperAct func(ctx context.Context, t *testing.T, w *guardWorld, ann context.Context, root guardUser) error

// lastSuperRemoval is a change that removes root as a super-role holder.
type lastSuperRemoval struct {
	name    string
	prepare lastSuperPrepare
}

// lastSuperPrepare seeds, on the test goroutine, what a removal needs in the
// last-super world, reads the versions and grant identifiers it writes from,
// and returns the write. The write takes no *testing.T and returns only the
// port's error, so it may run on a goroutine of its own.
type lastSuperPrepare func(
	ctx context.Context,
	t *testing.T,
	w *guardWorld,
	ann context.Context,
	root guardUser,
) lastSuperWrite

// lastSuperWrite is a prepared removal: the write alone, under the context it
// was prepared with.
type lastSuperWrite func() error

// lastSuperRemovals are the changes that can remove a super-role holder, one
// per write that must take the last-super point.
func lastSuperRemovals() []lastSuperRemoval {
	return []lastSuperRemoval{
		{
			name: "deactivate",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				root guardUser,
			) lastSuperWrite {
				v := w.version(ann, t, root)

				return func() error {
					_, _, err := w.g.Users().SetActive(ann, root.id, v, false)

					return err
				}
			},
		},
		{
			name: "delete",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				root guardUser,
			) lastSuperWrite {
				v := w.version(ann, t, root)

				return func() error { return w.g.Users().DeleteUser(ann, root.id, v) }
			},
		},
		{
			name: "unassign",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				root guardUser,
			) lastSuperWrite {
				v, grant := w.version(ann, t, root), w.grantID(ann, t, root, w.ops)

				return func() error {
					_, err := w.g.Assignments().RemoveAssignment(ann, root.id, v, grant)

					return err
				}
			},
		},
		{
			name: "re-mark primary",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				root guardUser,
			) lastSuperWrite {
				v, grant := w.version(ann, t, root), w.grantID(ann, t, root, w.help)

				return func() error {
					_, err := w.g.Assignments().SetPrimary(ann, root.id, v, grant)

					return err
				}
			},
		},
		{
			name: "add primary",
			prepare: func(
				ctx context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				root guardUser,
			) lastSuperWrite {
				plain := roleName(t, "plain")
				w.role(ctx, t, plain, false)
				v := w.version(ann, t, root)

				return func() error {
					_, err := w.g.Assignments().AddAssignment(ann,
						root.id, v, admin.Assignment{Role: plain, Primary: true})

					return err
				}
			},
		},
		{
			name: "clear super flag",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				_ guardUser,
			) lastSuperWrite {
				v := w.roleVersion(ann, t, w.ops)

				return func() error { return w.clearSuper(ann, w.ops, v) }
			},
		},
		{
			name: "force delete",
			prepare: func(
				_ context.Context,
				t *testing.T,
				w *guardWorld,
				ann context.Context,
				_ guardUser,
			) lastSuperWrite {
				v := w.roleVersion(ann, t, w.ops)

				return func() error { return w.g.Roles().DeleteRole(ann, w.ops, v, true) }
			},
		},
		{
			name: "import under a system actor",
			prepare: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				_ context.Context,
				root guardUser,
			) lastSuperWrite {
				return func() error {
					_, err := w.g.Importer().ImportUser(admin.WithSystemActor(ctx, "sync"), admin.ImportedUser{
						ID: root.id, Username: root.username, Name: "Root", Active: true, Roles: []string{w.help},
					}, admin.UsernameRelease{})

					return err
				}
			},
		},
		{
			name: "identity-port role sync",
			prepare: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				_ context.Context,
				root guardUser,
			) lastSuperWrite {
				return func() error {
					_, err := w.g.Provisioner().Update(ctx, root.username, identity.WithUserRoles(w.help))

					return err
				}
			},
		},
	}
}

// newLastSuperWorld seeds the last-super world: root and ann as lastSuperAct
// describes them.
func newLastSuperWorld(ctx context.Context, t *testing.T, f Fixture,
) (w *guardWorld, ann context.Context, root guardUser) {
	t.Helper()

	w = newGuardWorld(ctx, t, f)
	root = w.addUser(ctx, t, w.ops, w.help)
	annUser := w.addUser(ctx, t, w.help, w.sec)
	sec := &identity.AssignedRole{Name: w.sec, SuperRole: true}

	return w, actorCtx(ctx, annUser.id, sec, &identity.AssignedRole{Name: w.help, Primary: true}, sec), root
}

// guardLastSuper checks that the last super-role holder cannot be removed,
// whoever the actor and whichever port carries the change, that every such
// change waits for the last-super point, and what the protection leaves
// alone.
func guardLastSuper(t *testing.T, f Fixture) {
	type testCase struct {
		name   string
		act    lastSuperAct
		assert func(t *testing.T, w *guardWorld, root guardUser, err error)
	}

	refused := func(t *testing.T, w *guardWorld, root guardUser, err error) {
		t.Helper()
		requireLastSuper(t, err, root)
		assert.True(t, w.holdsSuper(t.Context(), t, root, w.ops), "a refused change must leave root holding ops")
	}

	var cases []testCase
	for _, r := range lastSuperRemovals() {
		act := func(ctx context.Context, t *testing.T, w *guardWorld, ann context.Context, root guardUser) error {
			return r.prepare(ctx, t, w, ann, root)()
		}
		cases = append(cases, testCase{name: r.name, act: act, assert: refused})
	}

	cases = append(cases,
		testCase{
			name: "another holder remains",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, _ context.Context, root guardUser) error {
				other := w.addUser(ctx, t, w.ops)

				return w.deactivate(asRole(ctx, root, w.ops, true), t, w.g, other)
			},
			assert: func(t *testing.T, w *guardWorld, root guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "a change that leaves a super-role holder must not be refused")
				assert.True(t, w.holdsSuper(t.Context(), t, root, w.ops))
			},
		},
		testCase{
			name: "clear super flag of a role nobody holds as primary",
			act: func(ctx context.Context, t *testing.T, w *guardWorld, ann context.Context, _ guardUser) error {
				lone := roleName(t, "lone")
				w.role(ctx, t, lone, true)
				w.addUser(ctx, t, w.help, lone)

				return w.clearSuper(ann, lone, w.roleVersion(ctx, t, lone))
			},
			assert: func(t *testing.T, w *guardWorld, root guardUser, err error) {
				t.Helper()
				require.NoError(t, err, "clearing a super flag that removes no holder must not be refused")
				assert.True(t, w.holdsSuper(t.Context(), t, root, w.ops))
			},
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w, ann, root := newLastSuperWorld(ctx, t, f)

			tc.assert(t, w, root, tc.act(ctx, t, w, ann, root))
		})
	}

	t.Run("serialised", func(t *testing.T) { guardLastSuperSerialised(t, f) })
	t.Run("no holder yet", func(t *testing.T) { guardNoHolderYet(t, f) })
	t.Run("unrelated change does not wait", func(t *testing.T) { guardUnrelatedDoesNotWait(t, f) })
}

// guardLastSuperSerialised checks that every change that can remove a
// super-role holder takes the last-super point: with the point held, the
// change waits for it, and completes once it is released. ben holds sec as
// his primary assignment, so root is not the last holder and each change
// commits.
func guardLastSuperSerialised(t *testing.T, f Fixture) {
	for _, r := range lastSuperRemovals() {
		t.Run(r.name, func(t *testing.T) {
			ctx := t.Context()
			w, ann, root := newLastSuperWorld(ctx, t, f)
			w.addUser(ctx, t, w.sec)
			write := r.prepare(ctx, t, w, ann, root)

			hold, err := w.g.HoldLastSuper(ctx)
			require.NoError(t, err, "the case could not hold the last-super point")

			errs := togetherHeld(ctx, t, hold, 1, func(context.Context, int) error { return write() })

			// Every removal here leaves ben holding sec, so each must wait for
			// the point, then commit and take ops from root.
			require.NoError(t, errs[0],
				"a change that leaves a super-role holder must commit once the point is released")
			assert.False(t, w.holdsSuper(ctx, t, root, w.ops), "the change must be written")
		})
	}
}

// guardNoHolderYet checks that an installation with no super-role holder is
// not blocked, and that the store logs it, naming no user.
func guardNoHolderYet(t *testing.T, f Fixture) {
	ctx := t.Context()
	w := newGuardWorld(ctx, t, f)

	// First the same write while a holder exists, through a guarded store of
	// its own: it must log nothing about super-role holders, or the record
	// checked below would show nothing.
	ben := w.addUser(ctx, t, w.sec)
	dave := w.addUser(ctx, t, w.help)
	withHolder := guarded(t, f)
	sec := &identity.AssignedRole{Name: w.sec, Primary: true, SuperRole: true}

	err := w.deactivate(actorCtx(ctx, ben.id, sec, sec), t, withHolder, dave)
	require.NoError(t, err, "a super administrator's deactivation of another user must not be refused")

	for _, r := range withHolder.GuardLog() {
		assert.NotContains(t, strings.ToLower(recordText(r)), "super",
			"a judged write that finds a super-role holder must not report that none exists")
	}

	require.NoError(t, w.deactivate(ctx, t, w.f, ben), "the case could not retire the holder it seeded")

	// Root holds ops only as a non-primary assignment and switched to it:
	// a super actor, but no holder.
	root := w.addUser(ctx, t, w.help, w.ops)
	carol := w.addUser(ctx, t, w.help)
	ops := &identity.AssignedRole{Name: w.ops, SuperRole: true}

	err = w.deactivate(actorCtx(ctx, root.id, ops, ops), t, w.g, carol)
	require.NoError(t, err, "an installation with no super-role holder must not be blocked")
	assert.False(t, w.active(ctx, t, carol), "the deactivation must be written")

	var reported bool

	for _, r := range w.g.GuardLog() {
		text := recordText(r)
		if strings.Contains(strings.ToLower(text), "super") {
			reported = true
		}

		for _, u := range []guardUser{root, carol, ben, dave} {
			assert.NotContains(t, text, u.username, "the no-holder record must not name a user")
			assert.NotContains(t, text, string(u.id), "the no-holder record must not name a user")
		}
	}

	assert.True(t, reported, "the store must log that no super-role holder exists; it logged %q",
		logTexts(w.g.GuardLog()))
}

// guardUnrelatedDoesNotWait checks that a write that cannot remove a
// super-role holder, a display-name change, completes while the last-super
// serialisation point is held.
func guardUnrelatedDoesNotWait(t *testing.T, f Fixture) {
	ctx := t.Context()
	w := newGuardWorld(ctx, t, f)
	root := w.addUser(ctx, t, w.ops)
	carol := w.addUser(ctx, t, w.help)
	v := w.version(ctx, t, carol)
	actx := asRole(ctx, root, w.ops, true)

	hold, err := w.g.HoldLastSuper(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hold.Release() })

	done := make(chan error, 1)

	go func() {
		name := "Renamed while held"
		_, _, err := w.g.Users().UpdateUser(actx, carol.id, v, admin.UserChange{Name: &name}, admin.UsernameRelease{})
		done <- err
	}()

	timer := time.NewTimer(raceBound)
	defer timer.Stop()

	select {
	case err := <-done:
		require.NoError(t, err, "a display-name change by a super actor must not be refused")
	case <-timer.C:
		require.FailNow(t, "a write that cannot remove a super-role holder waited for the last-super point",
			"the display-name change had not returned after %v while the point was held", raceBound)
	}

	require.NoError(t, hold.Release())
}

// guardReads checks that reads through the guarded store are not judged,
// under an actor whose active role is not super and with no actor.
func guardReads(t *testing.T, f Fixture, groups bool) {
	ctx := t.Context()
	w := newGuardWorld(ctx, t, f)
	alice := w.addUser(ctx, t, w.help)
	carol := w.addUser(ctx, t, w.help)

	type readCase struct {
		name string
		read func(ctx context.Context) error
	}

	reads := []readCase{
		{name: "ListUsers", read: func(ctx context.Context) error {
			_, err := w.g.Users().ListUsers(ctx, admin.UserQuery{Limit: 10})
			return err
		}},
		{name: "CountUsers", read: func(ctx context.Context) error {
			_, err := w.g.Users().CountUsers(ctx, admin.UserQuery{})
			return err
		}},
		{name: "GetUser", read: func(ctx context.Context) error {
			_, err := w.g.Users().GetUser(ctx, carol.id)
			return err
		}},
		{name: "CurrentPasswordHash", read: func(ctx context.Context) error {
			_, err := w.g.Users().CurrentPasswordHash(ctx, carol.id)
			return err
		}},
		{name: "ListRoles", read: func(ctx context.Context) error {
			_, err := w.g.Roles().ListRoles(ctx, "")
			return err
		}},
		{name: "GetRole", read: func(ctx context.Context) error {
			_, err := w.g.Roles().GetRole(ctx, w.help)
			return err
		}},
		{name: "GetGrants", read: func(ctx context.Context) error {
			_, _, err := w.g.Grants().GetGrants(ctx, w.help)
			return err
		}},
		{name: "ListAssignments", read: func(ctx context.Context) error {
			_, _, err := w.g.Assignments().ListAssignments(ctx, carol.id)
			return err
		}},
		{name: "LoadByUserID", read: func(ctx context.Context) error {
			_, err := w.g.Loader().LoadByUserID(ctx, carol.id)
			return err
		}},
	}

	if groups {
		gf := w.g.(GroupFixture)
		reads = append(reads,
			readCase{name: "ListGroups", read: func(ctx context.Context) error {
				_, err := gf.Groups().ListGroups(ctx, admin.GroupQuery{Limit: 10})
				return err
			}},
			readCase{name: "ListOrganizations", read: func(ctx context.Context) error {
				_, err := gf.Organizations().ListOrganizations(ctx, admin.OrganizationQuery{Limit: 10})
				return err
			}},
		)
	}

	for _, r := range reads {
		t.Run(r.name, func(t *testing.T) {
			ctx := t.Context()

			// Every read must succeed under a non-super actor and with no
			// actor: the guards judge writes only.
			assert.NoError(t, r.read(asRole(ctx, alice, w.help, false)), "%s under a non-super actor is not judged",
				r.name)
			assert.NoError(t, r.read(ctx), "%s with no actor is not judged", r.name)
		})
	}
}

// guardDefaultOff checks that the fixture's own store, without the guards,
// judges nothing and reports the guards off.
func guardDefaultOff(t *testing.T, f Fixture) {
	ctx := t.Context()
	w := newGuardWorld(ctx, t, f)
	alice := w.addUser(ctx, t, w.help)
	carol := w.addUser(ctx, t, w.help)

	if r, ok := f.Users().(admin.GuardReporter); ok {
		assert.False(t, r.WriteGuards().Enabled, "a store built without the guards must report them off")
	}

	err := w.deactivate(asRole(ctx, alice, w.help, false), t, f, carol)
	require.NoError(t, err, "without the guards a non-super actor's write must not be judged")
	assert.False(t, w.active(ctx, t, carol))
}

// checkUsers are the users of a target-check case: root, whose active role is
// super role ops, and alice and carol, who hold help.
type checkUsers struct {
	root, alice, carol guardUser
}

// targetCheck returns the context and the target a target-check case checks.
type targetCheck func(ctx context.Context, t *testing.T, w *guardWorld, u checkUsers) (context.Context, identity.UserID)

// guardCheckTarget checks the guarded store's target check: super-actor, then
// existence, then self, writing nothing; existence only under a system
// actor; admin.ErrNoActor with no actor.
func guardCheckTarget(t *testing.T, f Fixture) {
	type testCase struct {
		name   string
		check  targetCheck
		assert func(t *testing.T, err error, root, carol guardUser)
	}

	super := func(ctx context.Context, w *guardWorld, root guardUser) context.Context {
		return asRole(ctx, root, w.ops, true)
	}
	escalation := func(rule admin.EscalationRule) func(t *testing.T, err error, root, carol guardUser) {
		return func(t *testing.T, err error, root, carol guardUser) {
			t.Helper()
			requireEscalation(t, err, rule, root, carol)
		}
	}
	notFound := func(t *testing.T, err error, _, _ guardUser) {
		t.Helper()
		require.ErrorIs(t, err, admin.ErrNotFound)
	}
	allowed := func(t *testing.T, err error, _, _ guardUser) {
		t.Helper()
		require.NoError(t, err)
	}

	cases := []testCase{
		{
			name: "allowed",
			check: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return super(ctx, w, u.root), u.carol.id
			},
			assert: allowed,
		},
		{
			name: "no actor",
			check: func(
				ctx context.Context,
				_ *testing.T,
				_ *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return ctx, u.carol.id
			},
			assert: func(t *testing.T, err error, _, _ guardUser) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor)
			},
		},
		{
			name: "non-super",
			check: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return asRole(ctx, u.alice, w.help, false), u.carol.id
			},
			assert: escalation(admin.RuleSuperActor),
		},
		{
			name: "non-super on an unknown identifier",
			check: func(
				ctx context.Context,
				t *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return asRole(ctx, u.alice, w.help, false), newUserID(t)
			},
			assert: escalation(admin.RuleSuperActor),
		},
		{
			name: "self",
			check: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return super(ctx, w, u.root), u.root.id
			},
			assert: escalation(admin.RuleSelf),
		},
		{
			// The shipped stores refuse an identifier that is not in
			// canonical form, so they may answer not found; what is never
			// allowed is passing the check on oneself.
			name: "self spelled in upper case",
			check: func(
				ctx context.Context,
				_ *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return super(ctx, w, u.root), identity.UserID(strings.ToUpper(string(u.root.id)))
			},
			assert: func(t *testing.T, err error, root, carol guardUser) {
				t.Helper()

				if errors.Is(err, admin.ErrNotFound) {
					return
				}

				requireEscalation(t, err, admin.RuleSelf, root, carol)
			},
		},
		{
			name: "unknown",
			check: func(
				ctx context.Context,
				t *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return super(ctx, w, u.root), newUserID(t)
			},
			assert: notFound,
		},
		{
			name: "deleted",
			check: func(
				ctx context.Context,
				t *testing.T,
				w *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				gone := w.addUser(ctx, t, w.help)
				require.NoError(t, w.f.Users().DeleteUser(ctx, gone.id, w.version(ctx, t, gone)))

				return super(ctx, w, u.root), gone.id
			},
			assert: notFound,
		},
		{
			name: "system actor checks existence only",
			check: func(
				ctx context.Context,
				_ *testing.T,
				_ *guardWorld,
				u checkUsers,
			) (context.Context, identity.UserID) {
				return admin.WithSystemActor(ctx, "sync"), u.carol.id
			},
			assert: allowed,
		},
		{
			name: "system actor on an unknown identifier",
			check: func(
				ctx context.Context,
				t *testing.T,
				_ *guardWorld,
				_ checkUsers,
			) (context.Context, identity.UserID) {
				return admin.WithSystemActor(ctx, "sync"), newUserID(t)
			},
			assert: notFound,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)
			root := w.addUser(ctx, t, w.ops)
			alice := w.addUser(ctx, t, w.help)
			carol := w.addUser(ctx, t, w.help)
			before := w.userState(ctx, t, carol.id)

			checker, ok := w.g.Users().(admin.TargetChecker)
			require.True(t, ok, "the preflight let a guarded store without the target check through")

			cctx, target := tc.check(ctx, t, w, checkUsers{root: root, alice: alice, carol: carol})
			tc.assert(t, checker.CheckTarget(cctx, target), root, carol)

			// Whatever a case answers, the check writes nothing.
			assert.Equal(t, before, w.userState(ctx, t, carol.id), "the target check must write nothing")
		})
	}
}

// guardCheckActor checks the guarded store's actor check: the super-actor
// rule alone, writing nothing; nothing judged for a system actor;
// admin.ErrNoActor with no actor.
func guardCheckActor(t *testing.T, f Fixture) {
	type testCase struct {
		name string
		// actor returns the context to check.
		actor  func(ctx context.Context, t *testing.T, w *guardWorld, root, alice guardUser) context.Context
		assert func(t *testing.T, err error)
	}

	refused := func(t *testing.T, err error) {
		t.Helper()
		require.ErrorIs(t, err, admin.ErrEscalation)

		var esc admin.EscalationError
		require.ErrorAs(t, err, &esc)
		assert.Equal(t, admin.RuleSuperActor, esc.Rule)
	}
	allowed := func(t *testing.T, err error) {
		t.Helper()
		require.NoError(t, err)
	}

	cases := []testCase{
		{
			name: "no actor",
			actor: func(ctx context.Context, _ *testing.T, _ *guardWorld, _, _ guardUser) context.Context {
				return ctx
			},
			assert: func(t *testing.T, err error) {
				t.Helper()
				require.ErrorIs(t, err, admin.ErrNoActor)
			},
		},
		{
			name: "non-super",
			actor: func(ctx context.Context, _ *testing.T, w *guardWorld, _, alice guardUser) context.Context {
				return asRole(ctx, alice, w.help, false)
			},
			assert: refused,
		},
		{
			// No role is stored under the upper-case name, so only a store
			// that folds the name finds the super role behind it.
			name: "look-alike of a super role, not stored",
			actor: func(ctx context.Context, _ *testing.T, w *guardWorld, root, _ guardUser) context.Context {
				return asRole(ctx, root, strings.ToUpper(w.ops), true)
			},
			assert: refused,
		},
		{
			name: "unknown role",
			actor: func(ctx context.Context, _ *testing.T, w *guardWorld, root, _ guardUser) context.Context {
				return asRole(ctx, root, w.ops+"-ghost", true)
			},
			assert: refused,
		},
		{
			name: "system actor",
			actor: func(ctx context.Context, _ *testing.T, _ *guardWorld, _, _ guardUser) context.Context {
				return admin.WithSystemActor(ctx, "sync")
			},
			assert: allowed,
		},
		{
			name: "super",
			actor: func(ctx context.Context, _ *testing.T, w *guardWorld, root, _ guardUser) context.Context {
				return asRole(ctx, root, w.ops, true)
			},
			assert: allowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			w := newGuardWorld(ctx, t, f)
			root := w.addUser(ctx, t, w.ops)
			alice := w.addUser(ctx, t, w.help)
			before := w.userState(ctx, t, alice.id)

			checker, ok := w.g.Users().(admin.TargetChecker)
			require.True(t, ok, "the preflight let a guarded store without the actor check through")

			tc.assert(t, checker.CheckActor(tc.actor(ctx, t, w, root, alice)))

			// Whatever a case answers, the check writes nothing.
			assert.Equal(t, before, w.userState(ctx, t, alice.id), "the actor check must write nothing")
		})
	}
}
