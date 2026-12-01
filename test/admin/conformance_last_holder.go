package admintest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// ProtectionFixture is the optional part of a Fixture that builds a store
// enforcing last-holder protection, over the same records as the fixture's
// own ports. RunLastHolderSuite requires it, and fails before any case,
// naming it and ErrHookUnsupported, when the fixture does not implement it,
// WithProtection returns ErrHookUnsupported, or the fixture it returns is no
// ProtectedFixture. RunConformanceSuite runs the last-holder part only when
// the fixture implements it, and logs that it skipped it otherwise.
//
// The suite seeds every case through the fixture's own ports, which need not
// enforce any protection, and makes the change under test through the
// fixture WithProtection returns.
type ProtectionFixture interface {
	// WithProtection returns a fixture whose ports enforce last-holder
	// protection of exactly ps (the shipped stores' WithProtectedPrivileges),
	// over the same records as this fixture's. Every case protects privileges
	// of its own, so cases running in parallel over one database never judge
	// each other's holders.
	WithProtection(ps ...admin.ProtectedPrivilege) (Fixture, error)
}

// ProtectedFixture is what the fixture ProtectionFixture.WithProtection
// returns must also offer: the hooks the last-holder part observes the
// protection through.
type ProtectedFixture interface {
	Fixture

	// HoldProtection takes the serialisation point a judged write of p
	// takes, as a judged write would, and holds it until the returned hold
	// is released. The suite holds it to make sure two judged writes are
	// both in flight before either commits, and to check that a write the
	// protection does not judge never waits on it. A SQL fixture opens a
	// transaction of its own and takes the advisory lock a judged write
	// takes first.
	HoldProtection(ctx context.Context, p admin.ProtectedPrivilege) (ProtectionHold, error)

	// ProtectionLog returns every record the protected store has logged so
	// far, oldest first. The suite reads it to check that a protected
	// privilege with no holder is reported, naming the privilege and no
	// user. A SQL fixture builds its protected store with a logger of its
	// own (the shipped stores' WithLogger) and keeps what it receives; it
	// must never replace the process-wide default logger, which cases
	// running in parallel share.
	ProtectionLog() []slog.Record
}

// ProtectionHold is a serialisation point ProtectedFixture.HoldProtection
// took.
type ProtectionHold interface {
	// Waiting returns how many calls are waiting for the held point now.
	Waiting(ctx context.Context) (int, error)
	// Release gives the point up. Releasing twice is not an error.
	Release() error
}

// RunLastHolderSuite checks last-holder protection: the change that would
// leave a protected privilege with no holder is refused with
// admin.ErrLastHolder and changes nothing, every write that can remove a
// holder is judged, a write that cannot never waits, an installation with no
// holder is not blocked but reported, and two concurrent changes cannot
// together remove the last two holders. Its preflight requires the Users,
// Importer, Roles, Grants, Assignments, Loader and Provisioner ports, and the
// fixture to be a ProtectionFixture whose protected fixture is a
// ProtectedFixture with a working HoldProtection. The other hooks may be
// unsupported.
//
// RunConformanceSuite does not run it, because it needs records of its own: a
// super role holds every privilege, so one active user holding a super role
// anywhere in the records, such as the role part leaves behind, is a holder
// of every privilege the cases protect, and no change could ever remove the
// last one. Run it over records where no user outside its cases holds a
// super role, and where no other run writes while it runs. Its cases run in
// parallel and protect privileges of their own; the one case that seeds a
// super role runs first, alone, and deletes its holder when it ends.
func RunLastHolderSuite(t *testing.T, newFixture Factory) {
	t.Helper()

	requireUsableFixture(t, newFixture, partLastHolder)
	runLastHolderSuite(t, newFixture)
}

// requireProtection reports, as a missing hook, a fixture that is no
// ProtectionFixture, or one whose protected fixture cannot be built, is no
// ProtectedFixture, or cannot hold its serialisation point.
func requireProtection(t *testing.T, f Fixture) {
	t.Helper()

	missing := func(hook string, detail any) {
		t.Errorf("admintest: required hook %s is missing: %v: %v", hook, ErrHookUnsupported, detail)
	}

	pf, ok := f.(ProtectionFixture)
	if !ok {
		missing("ProtectionFixture", "the fixture does not implement it")

		return
	}

	p := admin.ProtectedPrivilege{Group: "lh-probe-" + tag(t), Resource: "probe", Privilege: "probe"}

	got, err := pf.WithProtection(p)
	switch {
	case errors.Is(err, ErrHookUnsupported):
		missing("ProtectionFixture", err)

		return
	case err != nil:
		t.Errorf("admintest: required hook ProtectionFixture failed on the preflight probe: %v", err)

		return
	case got == nil:
		t.Errorf("admintest: required hook ProtectionFixture failed on the preflight probe: it returned no fixture")

		return
	}

	pt, ok := got.(ProtectedFixture)
	if !ok {
		missing("ProtectedFixture", "the fixture WithProtection returned does not implement it")

		return
	}

	hold, err := pt.HoldProtection(t.Context(), p)
	switch {
	case errors.Is(err, ErrHookUnsupported):
		missing("HoldProtection", err)
	case err != nil:
		t.Errorf("admintest: required hook HoldProtection failed on the preflight probe: %v", err)
	case hold == nil:
		t.Errorf("admintest: required hook HoldProtection failed on the preflight probe: it returned no hold")
	default:
		if err := hold.Release(); err != nil {
			t.Errorf("admintest: required hook HoldProtection failed to release the preflight probe: %v", err)
		}
	}
}

func runLastHolderSuite(t *testing.T, newFixture Factory) {
	t.Helper()

	t.Run("SuperRole", func(t *testing.T) { lastHolderSuperRole(t, newFixture) })
	t.Run("Judged", func(t *testing.T) { lastHolderJudged(t, newFixture) })
	t.Run("FreshInstallation", func(t *testing.T) { lastHolderFreshInstallation(t, newFixture) })
	t.Run("UnjudgedWriteDoesNotWait", func(t *testing.T) { lastHolderUnjudgedDoesNotWait(t, newFixture) })
	t.Run("Race", func(t *testing.T) { lastHolderRace(t, newFixture) })
}

// holderUser is a user the last-holder cases seed.
type holderUser struct {
	id       identity.UserID
	username string
}

// holderWorld is what a last-holder case seeds through the fixture's own
// ports: the protected privilege p, unique to the case; role admin granting p
// with scope all; roles viewer and spare granting nothing; and user root
// holding admin as its primary grant and viewer after it.
type holderWorld struct {
	p      admin.ProtectedPrivilege
	admin  string
	viewer string
	spare  string
	root   holderUser
	// users counts the users seeded, so each gets a username of its own.
	users int
	// label tells the names of one world from another's within one case.
	label string
}

// key is p as the error and the log name it: the case's names are already
// trimmed and lower case.
func (w *holderWorld) key(p admin.ProtectedPrivilege) string {
	return p.Group + "/" + p.Resource + "/" + p.Privilege
}

// lastHolderPrivilege returns a protected privilege unique to the case and
// to label, spelled as the authorizer folds it.
func lastHolderPrivilege(t *testing.T, label string) admin.ProtectedPrivilege {
	t.Helper()

	return admin.ProtectedPrivilege{Group: "lh-" + tag(t) + label, Resource: "roles", Privilege: "update"}
}

// seedHolderWorld seeds the base world through f. label keeps the names of
// several worlds in one case apart.
func seedHolderWorld(ctx context.Context, t *testing.T, f Fixture, label string) *holderWorld {
	t.Helper()

	w := &holderWorld{
		p:      lastHolderPrivilege(t, label),
		admin:  roleName(t, "admin"+label),
		viewer: roleName(t, "viewer"+label),
		spare:  roleName(t, "spare"+label),
		label:  label,
	}

	mustCreateRole(ctx, t, f, w.admin)
	mustCreateRole(ctx, t, f, w.viewer)
	mustCreateRole(ctx, t, f, w.spare)
	w.grant(ctx, t, f, w.admin, w.p, identity.ScopeAll)

	w.root = w.addUser(ctx, t, f, w.admin, w.viewer)

	return w
}

// grant replaces role's grants of p's resource with p, granted at scope.
func (w *holderWorld) grant(ctx context.Context, t *testing.T, f Fixture, role string, p admin.ProtectedPrivilege,
	scope identity.Scope,
) {
	t.Helper()

	r, err := f.Roles().GetRole(ctx, role)
	require.NoError(t, err, "the case could not read the role it seeds")

	_, err = f.Grants().ReplaceGrants(ctx, role, r.Version, []admin.ResourceGrants{{
		Group: p.Group, Resource: p.Resource,
		Grants: []admin.Grant{{Privilege: p.Privilege, Granted: true, Scope: scope}},
	}})
	require.NoError(t, err, "the case could not grant the privilege it protects")
}

// addUser creates an active user holding roles, the first as its primary
// grant, through f.
func (w *holderWorld) addUser(ctx context.Context, t *testing.T, f Fixture, roles ...string) holderUser {
	t.Helper()

	w.users++
	name := username(t, w.users) + w.label
	u := mustCreateUser(ctx, t, f, admin.NewUser{Username: name, Name: "Holder " + strconv.Itoa(w.users)})
	require.True(t, u.Active, "CreateUser must create an active user")

	v := u.Version
	for i, r := range roles {
		v = mustAssign(ctx, t, f, u.ID, v, admin.Assignment{Role: r, Primary: i == 0})
	}

	return holderUser{id: u.ID, username: name}
}

// version reads the user's version through f.
func (w *holderWorld) version(ctx context.Context, t *testing.T, f Fixture, u holderUser) int64 {
	t.Helper()

	return mustGetUser(ctx, t, f, u.id).Version
}

// grantID returns the identifier of u's grant of role.
func (w *holderWorld) grantID(ctx context.Context, t *testing.T, f Fixture, u holderUser, role string) string {
	t.Helper()

	roles, _, err := f.Assignments().ListAssignments(ctx, u.id)
	require.NoError(t, err, "the case could not list the grants it seeded")

	return grantOf(t, roles, role).ID
}

// holds reports whether u is live, active, and has role as its only primary
// grant: whether u holds the case's privilege through role.
func (w *holderWorld) holds(ctx context.Context, t *testing.T, f Fixture, u holderUser, role string) bool {
	t.Helper()

	got, err := f.Users().GetUser(ctx, u.id)
	if errors.Is(err, admin.ErrNotFound) {
		return false
	}
	require.NoError(t, err, "the case could not read back a user it seeded")

	roles, _, err := f.Assignments().ListAssignments(ctx, u.id)
	require.NoError(t, err, "the case could not list the grants it seeded")

	p := primaries(roles)

	return got.Active && len(p) == 1 && p[0] == role
}

// protect returns f's protected fixture for ps.
func protect(t *testing.T, f Fixture, ps ...admin.ProtectedPrivilege) ProtectedFixture {
	t.Helper()

	pf, ok := f.(ProtectionFixture)
	require.True(t, ok, "the preflight let a fixture without protection through")

	got, err := pf.WithProtection(ps...)
	require.NoError(t, err, "the case could not build the protected store it needs")

	pt, ok := got.(ProtectedFixture)
	require.True(t, ok, "the preflight let a protected fixture without its hooks through")

	return pt
}

// requireLastHolder requires err to be the last-holder refusal naming key,
// matching no other administration reason, and naming none of users.
func requireLastHolder(t *testing.T, err error, key string, users ...holderUser) {
	t.Helper()

	require.ErrorIs(t, err, admin.ErrLastHolder, "the change must be refused as removing the last holder")

	for _, r := range adminReasons {
		if !errors.Is(r, admin.ErrLastHolder) {
			assert.NotErrorIs(t, err, r, "a last-holder refusal must match no other administration reason")
		}
	}

	assert.Contains(t, err.Error(), key, "the refusal must name the protected privilege")

	for _, u := range users {
		assert.NotContains(t, err.Error(), u.username, "the refusal must not name the last holder")
		assert.NotContains(t, err.Error(), string(u.id), "the refusal must not name the last holder")
	}
}

// lastHolderJudged checks every write the protection judges, refused when it
// removes the last holder and let through otherwise, and the writes it does
// not judge.
func lastHolderJudged(t *testing.T, newFixture Factory) {
	t.Parallel()

	type testCase struct {
		name string
		// seed adds to the base world, through the fixture's own ports.
		seed func(ctx context.Context, t *testing.T, f Fixture, w *holderWorld)
		// protect is the protected set; nil protects the world's privilege.
		protect func(w *holderWorld) []admin.ProtectedPrivilege
		act     func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error
		assert  func(t *testing.T, pf Fixture, w *holderWorld, err error)
	}

	deactivateRoot := func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
		_, _, err := pf.Users().SetActive(ctx, w.root.id, w.version(ctx, t, pf, w.root), false)

		return err
	}
	// refused requires the refusal of the world's privilege, naming neither
	// root nor anyone else, and root still holding it.
	refused := func(t *testing.T, pf Fixture, w *holderWorld, err error) {
		t.Helper()
		requireLastHolder(t, err, w.key(w.p), w.root)
		assert.True(t, w.holds(t.Context(), t, pf, w.root, w.admin), "a refused change must change nothing")
	}
	succeeded := func(t *testing.T, _ Fixture, _ *holderWorld, err error) {
		t.Helper()
		require.NoError(t, err, "a change that leaves a holder must not be refused")
	}
	adminGrants := func(w *holderWorld, scope identity.Scope) []admin.ResourceGrants {
		return []admin.ResourceGrants{{
			Group: w.p.Group, Resource: w.p.Resource,
			Grants: []admin.Grant{{Privilege: w.p.Privilege, Granted: true, Scope: scope}},
		}}
	}
	// grantsUnchanged requires the admin role's grants and version as
	// seeded.
	grantsUnchanged := func(t *testing.T, pf Fixture, w *holderWorld, err error) {
		t.Helper()
		requireLastHolder(t, err, w.key(w.p), w.root)

		r, gerr := pf.Roles().GetRole(t.Context(), w.admin)
		require.NoError(t, gerr)

		grants, v, gerr := pf.Grants().GetGrants(t.Context(), w.admin)
		require.NoError(t, gerr)
		assert.Equal(t, r.Version, v)
		require.Len(t, grants, 1, "a refused grant replacement must keep the role's grants")
		assert.Equal(t, w.p.Privilege, grants[0].Privilege)
		assert.Equal(t, identity.ScopeAll, grants[0].Scope)
	}

	cases := []testCase{
		{
			name: "grant replacement removing the privilege is refused",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				r, err := pf.Roles().GetRole(ctx, w.admin)
				if err != nil {
					return err
				}

				_, err = pf.Grants().ReplaceGrants(ctx, w.admin, r.Version,
					[]admin.ResourceGrants{{Group: w.p.Group, Resource: w.p.Resource}})

				return err
			},
			assert: grantsUnchanged,
		},
		{
			name: "grant replacement downgrading the scope to own is refused",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				r, err := pf.Roles().GetRole(ctx, w.admin)
				if err != nil {
					return err
				}

				_, err = pf.Grants().ReplaceGrants(ctx, w.admin, r.Version, adminGrants(w, identity.ScopeOwn))

				return err
			},
			assert: grantsUnchanged,
		},
		{
			name: "grant replacement re-sending the same grants succeeds",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				r, err := pf.Roles().GetRole(ctx, w.admin)
				if err != nil {
					return err
				}

				_, err = pf.Grants().ReplaceGrants(ctx, w.admin, r.Version, adminGrants(w, identity.ScopeAll))

				return err
			},
			assert: succeeded,
		},
		{
			name: "a role update leaving the super flag succeeds",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				r, err := pf.Roles().GetRole(ctx, w.admin)
				if err != nil {
					return err
				}

				name := "Renamed"
				_, err = pf.Roles().UpdateRole(ctx, w.admin, r.Version, admin.RoleChange{DisplayName: &name})

				return err
			},
			assert: succeeded,
		},
		{
			name: "forced deletion of the last holder's role is refused",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				r, err := pf.Roles().GetRole(ctx, w.admin)
				if err != nil {
					return err
				}

				return pf.Roles().DeleteRole(ctx, w.admin, r.Version, true)
			},
			assert: refused,
		},
		{
			name: "removing the last holder's grant is refused",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Assignments().RemoveAssignment(ctx, w.root.id, w.version(ctx, t, pf, w.root),
					w.grantID(ctx, t, pf, w.root, w.admin))

				return err
			},
			assert: refused,
		},
		{
			name: "removing a grant that holds nothing succeeds",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Assignments().RemoveAssignment(ctx, w.root.id, w.version(ctx, t, pf, w.root),
					w.grantID(ctx, t, pf, w.root, w.viewer))

				return err
			},
			assert: succeeded,
		},
		{
			name: "marking another grant primary is refused",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Assignments().SetPrimary(ctx, w.root.id, w.version(ctx, t, pf, w.root),
					w.grantID(ctx, t, pf, w.root, w.viewer))

				return err
			},
			assert: refused,
		},
		{
			name: "adding a primary grant that holds nothing is refused",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Assignments().AddAssignment(ctx, w.root.id, w.version(ctx, t, pf, w.root),
					admin.Assignment{Role: w.spare, Primary: true})

				return err
			},
			assert: refused,
		},
		{
			name: "adding a non-primary grant succeeds",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Assignments().AddAssignment(ctx, w.root.id, w.version(ctx, t, pf, w.root),
					admin.Assignment{Role: w.spare})

				return err
			},
			assert: succeeded,
		},
		{
			name:   "deactivating the last holder is refused",
			act:    deactivateRoot,
			assert: refused,
		},
		{
			name: "deactivating a holder while another remains succeeds",
			seed: func(ctx context.Context, t *testing.T, f Fixture, w *holderWorld) {
				w.addUser(ctx, t, f, w.admin)
			},
			act: deactivateRoot,
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				require.NoError(t, err)
				assert.False(t, w.holds(t.Context(), t, pf, w.root, w.admin))
			},
		},
		{
			name: "deleting the last holder is refused",
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				return pf.Users().DeleteUser(ctx, w.root.id, w.version(ctx, t, pf, w.root))
			},
			assert: refused,
		},
		{
			name: "deleting an already inactive last holder succeeds",
			seed: func(ctx context.Context, t *testing.T, f Fixture, w *holderWorld) {
				_, _, err := f.Users().SetActive(ctx, w.root.id, w.version(ctx, t, f, w.root), false)
				require.NoError(t, err)
			},
			act: func(ctx context.Context, t *testing.T, pf Fixture, w *holderWorld) error {
				return pf.Users().DeleteUser(ctx, w.root.id, w.version(ctx, t, pf, w.root))
			},
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				require.NoError(t, err, "with no holder before the change, nothing is blocked")

				_, gerr := pf.Users().GetUser(t.Context(), w.root.id)
				require.ErrorIs(t, gerr, admin.ErrNotFound)
			},
		},
		{
			name: "an import writing the last holder inactive is refused",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Importer().ImportUser(ctx, admin.ImportedUser{
					ID: w.root.id, Username: w.root.username, Name: "Imported", Active: false,
					Roles: []string{w.admin, w.viewer},
				}, admin.UsernameRelease{})

				return err
			},
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				requireLastHolder(t, err, w.key(w.p), w.root)

				u := mustGetUser(t.Context(), t, pf, w.root.id)
				assert.True(t, u.Active, "a refused import must change nothing")
				assert.NotEqual(t, "Imported", u.Name, "a refused import must change nothing")
			},
		},
		{
			name: "an identity-port update naming roles without the holding one is refused",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Provisioner().Update(ctx, w.root.username, identity.WithUserRoles(w.viewer))

				return err
			},
			assert: refused,
		},
		{
			name: "an identity-port update keeping the holding role first succeeds",
			act: func(ctx context.Context, _ *testing.T, pf Fixture, w *holderWorld) error {
				_, err := pf.Provisioner().Update(ctx, w.root.username, identity.WithUserRoles(w.admin))

				return err
			},
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				require.NoError(t, err)
				assert.True(t, w.holds(t.Context(), t, pf, w.root, w.admin))
			},
		},
		{
			name: "removing the last holder of an unprotected privilege succeeds",
			seed: func(ctx context.Context, t *testing.T, f Fixture, w *holderWorld) {
				// Root's admin role grants both privileges; another user
				// holds only the protected one, through a role of its own, so
				// only the unprotected one loses its last holder.
				w.grant(ctx, t, f, w.admin, w.unprotected(), identity.ScopeAll)
				w.grant(ctx, t, f, w.spare, w.p, identity.ScopeAll)
				w.addUser(ctx, t, f, w.spare)
			},
			act: deactivateRoot,
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				require.NoError(t, err, "a privilege that is not protected must not be judged")
				assert.False(t, w.holds(t.Context(), t, pf, w.root, w.admin))
			},
		},
		{
			name: "removing the last holder of the second of two protected privileges is refused, naming it",
			protect: func(w *holderWorld) []admin.ProtectedPrivilege {
				return []admin.ProtectedPrivilege{w.p, w.unprotected()}
			},
			seed: func(ctx context.Context, t *testing.T, f Fixture, w *holderWorld) {
				// Root's admin role grants both privileges; another user
				// holds only the first, through a role of its own.
				w.grant(ctx, t, f, w.admin, w.unprotected(), identity.ScopeAll)
				w.grant(ctx, t, f, w.spare, w.p, identity.ScopeAll)
				w.addUser(ctx, t, f, w.spare)
			},
			act: deactivateRoot,
			assert: func(t *testing.T, pf Fixture, w *holderWorld, err error) {
				requireLastHolder(t, err, w.key(w.unprotected()), w.root)
				assert.NotContains(t, err.Error(), w.key(w.p), "the refusal must name the privilege left with no holder")
				assert.True(t, w.holds(t.Context(), t, pf, w.root, w.admin), "a refused change must change nothing")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			f := newFixture(t)
			w := seedHolderWorld(ctx, t, f, "")

			if tc.seed != nil {
				tc.seed(ctx, t, f, w)
			}

			ps := []admin.ProtectedPrivilege{w.p}
			if tc.protect != nil {
				ps = tc.protect(w)
			}

			pf := protect(t, f, ps...)
			tc.assert(t, pf, w, tc.act(ctx, t, pf, w))
		})
	}
}

// lastHolderSuperRole checks that clearing the super-role flag of the last
// holder's only holding role is refused. A super role holds every privilege,
// so its holder would be a holder in every other case running at the same
// time: it runs alone, before the others start, and deletes its users when it
// ends.
func lastHolderSuperRole(t *testing.T, newFixture Factory) {
	ctx := t.Context()
	f := newFixture(t)
	w := seedHolderWorld(ctx, t, f, "")

	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), raceBound)
		defer cancel()

		u, err := f.Users().GetUser(cctx, w.root.id)
		if errors.Is(err, admin.ErrNotFound) {
			return
		}

		if err == nil {
			err = f.Users().DeleteUser(cctx, w.root.id, u.Version)
		}

		assert.NoError(t, err, "the super-role case could not delete its holder, so every later case may see a holder")
	})

	// Root's primary grant becomes a super role granting nothing else;
	// admin stays as a non-primary grant.
	r, err := f.Roles().GetRole(ctx, w.spare)
	require.NoError(t, err)

	super := true
	_, err = f.Roles().UpdateRole(ctx, w.spare, r.Version, admin.RoleChange{SuperRole: &super})
	require.NoError(t, err)

	mustAssign(ctx, t, f, w.root.id, w.version(ctx, t, f, w.root), admin.Assignment{Role: w.spare, Primary: true})

	pf := protect(t, f, w.p)

	r, err = pf.Roles().GetRole(ctx, w.spare)
	require.NoError(t, err)

	cleared := false
	_, err = pf.Roles().UpdateRole(ctx, w.spare, r.Version, admin.RoleChange{SuperRole: &cleared})
	requireLastHolder(t, err, w.key(w.p), w.root)

	r, err = pf.Roles().GetRole(ctx, w.spare)
	require.NoError(t, err)
	assert.True(t, r.SuperRole, "a refused role update must keep the super-role flag")
}

// unprotected is a second privilege of the case, on another resource of the
// world's group, which sorts after the world's own privilege.
func (w *holderWorld) unprotected() admin.ProtectedPrivilege {
	return admin.ProtectedPrivilege{Group: w.p.Group, Resource: "users", Privilege: "read"}
}

// lastHolderFreshInstallation checks that a protected privilege nobody holds
// blocks nothing, and that the store reports it, naming the privilege and no
// user.
func lastHolderFreshInstallation(t *testing.T, newFixture Factory) {
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)
	w := seedHolderWorld(ctx, t, f, "")

	// Nobody holds the privilege: root's primary grant is viewer, and admin
	// is not root's at all.
	_, err := f.Assignments().RemoveAssignment(ctx, w.root.id, w.version(ctx, t, f, w.root),
		w.grantID(ctx, t, f, w.root, w.admin))
	require.NoError(t, err)
	mustAssign(ctx, t, f, w.root.id, w.version(ctx, t, f, w.root), admin.Assignment{Role: w.spare})

	pf := protect(t, f, w.p)

	_, err = pf.Assignments().RemoveAssignment(ctx, w.root.id, w.version(ctx, t, pf, w.root),
		w.grantID(ctx, t, pf, w.root, w.spare))
	require.NoError(t, err, "a protected privilege with no holder before the change must block nothing")

	var named bool

	for _, r := range pf.ProtectionLog() {
		text := recordText(r)
		if strings.Contains(text, w.key(w.p)) {
			named = true
		}

		assert.NotContains(t, text, w.root.username, "the no-holder record must not name a user")
		assert.NotContains(t, text, string(w.root.id), "the no-holder record must not name a user")
	}

	assert.True(t, named, "the store must log that the protected privilege %s has no holder, naming it; it logged %q",
		w.key(w.p), logTexts(pf.ProtectionLog()))
}

// recordText is r's message and every attribute, as text.
func recordText(r slog.Record) string {
	var b strings.Builder

	b.WriteString(r.Message)
	r.Attrs(func(a slog.Attr) bool {
		b.WriteString(" " + a.String())

		return true
	})

	return b.String()
}

func logTexts(rs []slog.Record) []string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		out = append(out, recordText(r))
	}

	return out
}

// lastHolderUnjudgedDoesNotWait checks that a write the protection does not
// judge, a change of the last holder's display name, completes while a
// judged write of the privilege holds its serialisation point.
func lastHolderUnjudgedDoesNotWait(t *testing.T, newFixture Factory) {
	t.Parallel()

	ctx := t.Context()
	f := newFixture(t)
	w := seedHolderWorld(ctx, t, f, "")
	pf := protect(t, f, w.p)
	v := w.version(ctx, t, pf, w.root)

	hold, err := pf.HoldProtection(ctx, w.p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hold.Release() })

	done := make(chan error, 1)

	go func() {
		name := "Renamed while held"
		_, _, err := pf.Users().UpdateUser(ctx, w.root.id, v, admin.UserChange{Name: &name}, admin.UsernameRelease{})
		done <- err
	}()

	timer := time.NewTimer(raceBound)
	defer timer.Stop()

	select {
	case err := <-done:
		require.NoError(t, err, "a display-name change must not be refused by the protection")
	case <-timer.C:
		require.FailNow(t, "a write the protection does not judge waited for its serialisation point",
			"the display-name change had not returned after %v while the point was held", raceBound)
	}

	require.NoError(t, hold.Release())
}

// lastHolderRace checks that two judged writes, each of which alone would
// leave a holder, cannot together leave none. In every round root and ops
// are the only holders; one is deactivated while the other's holding grant
// is removed, the two roles swapping each round. The serialisation point is
// held until both writes wait for it, so both are in flight before either
// commits. Exactly one must succeed, the other be refused, and a holder
// remain.
func lastHolderRace(t *testing.T, newFixture Factory) {
	t.Parallel()

	for round := range raceRounds {
		ctx := t.Context()
		f := newFixture(t)
		w := seedHolderWorld(ctx, t, f, "-r"+strconv.Itoa(round))
		ops := w.addUser(ctx, t, f, w.admin)
		pf := protect(t, f, w.p)

		deactivated, stripped := w.root, ops
		if round%2 == 1 {
			deactivated, stripped = ops, w.root
		}

		dv := w.version(ctx, t, pf, deactivated)
		sv := w.version(ctx, t, pf, stripped)
		grant := w.grantID(ctx, t, pf, stripped, w.admin)

		hold, err := pf.HoldProtection(ctx, w.p)
		require.NoError(t, err)

		errs := whileHeld(t, hold, 2, func(i int) error {
			if i == 0 {
				_, _, err := pf.Users().SetActive(ctx, deactivated.id, dv, false)

				return err
			}

			_, err := pf.Assignments().RemoveAssignment(ctx, stripped.id, sv, grant)

			return err
		})

		var ok, refused int

		for i, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, admin.ErrLastHolder):
				refused++
			default:
				assert.Failf(t, "unexpected error", "round %d, write %d: %v", round, i, err)
			}
		}

		assert.Equal(t, 1, ok, "round %d: exactly one of the two writes must succeed: %v", round, errs)
		assert.Equal(t, 1, refused, "round %d: exactly one of the two writes must be refused: %v", round, errs)

		holders := 0
		for _, u := range []holderUser{w.root, ops} {
			if w.holds(ctx, t, pf, u, w.admin) {
				holders++
			}
		}

		require.Equal(t, 1, holders, "round %d: exactly one holder must remain", round)
	}
}

// waitPoll is how often whileHeld reads how many calls wait.
const waitPoll = 10 * time.Millisecond

// whileHeld runs fn n times concurrently while hold is held, waits until all
// n calls wait for the held point, then releases it and returns each call's
// error by index. A call that returns while the point is held did not wait
// for it, which fails the case: the store has no serialisation point there,
// so the writes could interleave. It fails the case too when the calls do not
// all wait, or do not all return, within raceBound.
func whileHeld(t *testing.T, hold ProtectionHold, n int, fn func(i int) error) []error {
	t.Helper()

	type result struct {
		i   int
		err error
	}

	// Buffered for every call, so a call returning after the case failed
	// never blocks.
	results := make(chan result, n)

	var release sync.Once

	releaseHold := func() {
		release.Do(func() { assert.NoError(t, hold.Release(), "the held serialisation point could not be released") })
	}
	defer releaseHold()

	for i := range n {
		go func() { results <- result{i: i, err: fn(i)} }()
	}

	deadline := time.Now().Add(raceBound)

	for {
		select {
		case r := <-results:
			releaseHold()
			require.FailNowf(t, "a judged write did not wait for the serialisation point",
				"write %d returned (%v) while the point was held, so concurrent judged writes are not "+
					"judged one after another", r.i, r.err)
		default:
		}

		waiting, err := hold.Waiting(t.Context())
		require.NoError(t, err, "the case could not read how many writes wait")

		if waiting >= n {
			break
		}

		if time.Now().After(deadline) {
			require.FailNowf(t, "the judged writes never waited",
				"%d of %d writes waited for the serialisation point after %v", waiting, n, raceBound)
		}

		time.Sleep(waitPoll)
	}

	releaseHold()

	errs := make([]error, n)
	timer := time.NewTimer(raceBound)
	defer timer.Stop()

	for range n {
		select {
		case r := <-results:
			errs[r.i] = r.err
		case <-timer.C:
			require.FailNow(t, fmt.Sprintf("the judged writes had not all returned %v after the point was released",
				raceBound))
		}
	}

	return errs
}
