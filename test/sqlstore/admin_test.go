package sqlstore_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/pgschema"
	"github.com/kartaladev/scrty/store/sqlstore"
	admintest "github.com/kartaladev/scrty/test/admin"
	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestAdminUserStore runs the user and import store cases against the
// database/sql identity store over one migrated database.
func TestAdminUserStore(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	store := newIdentityStore(t, conn.DB)

	adminfix.Run(t, adminfix.Harness{Users: store, Imports: store, Assignments: store, Grants: store, DB: conn.DB,
		Ambient: adminfix.SQLAmbient(conn.DB, sqlstore.WithTx)})
}

// TestAdminStatementsMatchSchema prepares every administration statement
// against the migrated identity set, so a column or table the schema lacks
// fails here rather than at first use.
func TestAdminStatementsMatchSchema(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	stmts := map[string]string{
		"AdminUserByID":                pgschema.AdminUserByID,
		"LockAdminUser":                pgschema.LockAdminUser,
		"ListAdminUsers":               pgschema.ListAdminUsers,
		"CountAdminUsers":              pgschema.CountAdminUsers,
		"GrantsByUsers":                pgschema.GrantsByUsers,
		"AttributesByUsers":            pgschema.AttributesByUsers,
		"InsertAdminUser":              pgschema.InsertAdminUser,
		"UsernameTaken":                pgschema.UsernameTaken,
		"UserIDTaken":                  pgschema.UserIDTaken,
		"SetUserActive":                pgschema.SetUserActive,
		"SoftDeleteUser":               pgschema.SoftDeleteUser,
		"SetUserPassword":              pgschema.SetUserPassword,
		"CurrentPassword":              pgschema.CurrentPassword,
		"DeleteAttributesByUser":       pgschema.DeleteAttributesByUser,
		"InsertAttribute":              pgschema.InsertAttribute,
		"LockImportUser":               pgschema.LockImportUser,
		"LockImportIdentifier":         pgschema.LockImportIdentifier,
		"LockAdminRoleFlag":            pgschema.LockAdminRoleFlag,
		"SetHolderSuperRole":           pgschema.SetHolderSuperRole,
		"UpdateImportedUser":           pgschema.UpdateImportedUser,
		"SetImportedUsername":          pgschema.SetImportedUsername,
		"RenameAdminUser":              pgschema.RenameAdminUser,
		"LockHistoryOwner":             pgschema.LockHistoryOwner,
		"ShareOrganization":            pgschema.ShareOrganization,
		"AdminGroupByID":               pgschema.AdminGroupByID,
		"ListAdminGroups":              pgschema.ListAdminGroups,
		"InsertAdminGroup":             pgschema.InsertAdminGroup,
		"LockAdminGroup":               pgschema.LockAdminGroup,
		"NoKeyUpdateAdminGroup":        pgschema.NoKeyUpdateAdminGroup,
		"UpdateAdminGroup":             pgschema.UpdateAdminGroup,
		"ShareGroup":                   pgschema.ShareGroup,
		"GroupNamedByOrganization":     pgschema.GroupNamedByOrganization,
		"DeleteAdminGroup":             pgschema.DeleteAdminGroup,
		"AdminOrganizationByID":        pgschema.AdminOrganizationByID,
		"ListAdminOrganizations":       pgschema.ListAdminOrganizations,
		"InsertAdminOrganization":      pgschema.InsertAdminOrganization,
		"LockAdminOrganization":        pgschema.LockAdminOrganization,
		"NoKeyUpdateAdminOrganization": pgschema.NoKeyUpdateAdminOrganization,
		"UpdateAdminOrganization":      pgschema.UpdateAdminOrganization,
		"OrganizationNamedByLiveUser":  pgschema.OrganizationNamedByLiveUser,
		"DeleteAdminOrganization":      pgschema.DeleteAdminOrganization,
		"KnownRoles":                   pgschema.KnownRoles,
		"ListAdminRoles":               pgschema.ListAdminRoles,
		"AdminRoleByName":              pgschema.AdminRoleByName,
		"InsertAdminRole":              pgschema.InsertAdminRole,
		"LockAdminRole":                pgschema.LockAdminRole,
		"ShareAdminRole":               pgschema.ShareAdminRole,
		"UpdateAdminRole":              pgschema.UpdateAdminRole,
		"BumpRoleVersion":              pgschema.BumpRoleVersion,
		"RoleHeldByLiveUser":           pgschema.RoleHeldByLiveUser,
		"LockRoleHolders":              pgschema.LockRoleHolders,
		"DeleteAssignmentsOfRole":      pgschema.DeleteAssignmentsOfRole,
		"DeletePrivilegesOfRole":       pgschema.DeletePrivilegesOfRole,
		"DeleteAdminRole":              pgschema.DeleteAdminRole,
		"GrantsOfRole":                 pgschema.GrantsOfRole,
		"DeleteResourcePrivileges":     pgschema.DeleteResourcePrivileges,
		"InsertResourcePrivilege":      pgschema.InsertResourcePrivilege,
		"AssignmentsOfUser":            pgschema.AssignmentsOfUser,
		"NextGrantPosition":            pgschema.NextGrantPosition,
		"ClearPrimaryGrant":            pgschema.ClearPrimaryGrant,
		"GrantOfUser":                  pgschema.GrantOfUser,
		"MarkPrimaryGrant":             pgschema.MarkPrimaryGrant,
		"DeleteGrantOfUser":            pgschema.DeleteGrantOfUser,
		"PromoteLowestGrant":           pgschema.PromoteLowestGrant,
		"SyncUserPrimaryRole":          pgschema.SyncUserPrimaryRole,
		"UsernameReserved":             pgschema.UsernameReserved,
		"ReserveUsername":              pgschema.ReserveUsername,
		"TakeBackUsername":             pgschema.TakeBackUsername,
		"PurgeUsernameReservations":    pgschema.PurgeUsernameReservations,
	}
	q, _ := pgschema.UpdateAdminUserQuery([]string{pgschema.ColumnName, pgschema.ColumnEmail,
		pgschema.ColumnEmailVerifiedAt, pgschema.ColumnOrganization}, []any{1, 2, 3, 4}, 5, 6)
	stmts["UpdateAdminUserQuery"] = q

	for name, stmt := range stmts {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, err := conn.DB.PrepareContext(t.Context(), stmt)
			require.NoError(t, err)
			require.NoError(t, s.Close())
		})
	}
}

// TestAdminConformance runs the whole administration conformance suite, the
// user, import, role, grant, assignment, group and organization parts, against
// the database/sql identity store.
func TestAdminConformance(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	store := newIdentityStore(t, conn.DB)
	at := func(now time.Time) (adminfix.Store, error) {
		return sqlstore.NewIdentityStore(conn.DB, sqlstore.WithClock(adminfix.FixedClock(now)))
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: conn.DB, T: t, StoreAt: at}
	}

	admintest.RunConformanceSuite(t, factory)

	// The required-audit part, over a database of its own: its last-holder
	// cases need no super-role holder the parts above leave behind. A failing,
	// panicking or timed-out audit sink undoes the write, with the write
	// guards and last-holder protection on or off.
	t.Run("audit", func(t *testing.T) {
		auditConn := migratedIdentityDB(t)
		auditStore := newIdentityStore(t, auditConn.DB)
		guard := func(logger *slog.Logger) (adminfix.Store, error) {
			return sqlstore.NewIdentityStore(auditConn.DB, sqlstore.WithWriteGuards(), sqlstore.WithLogger(logger))
		}
		protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
			return sqlstore.NewIdentityStore(auditConn.DB, sqlstore.WithProtectedPrivileges(ps...), sqlstore.WithLogger(logger))
		}

		admintest.RunAuditSuite(t, func(t *testing.T) admintest.Fixture {
			return adminfix.Fixture{Store: auditStore, DB: auditConn.DB, T: t, Guard: guard, Protect: protect}
		})
	})
}

// TestAdminLastHolderConformance runs the administration conformance suite's
// last-holder part against the database/sql identity store, over a database
// of its own: a super-role holder the other parts leave behind would hold
// every privilege its cases protect.
func TestAdminLastHolderConformance(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	store := newIdentityStore(t, conn.DB)
	protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		return sqlstore.NewIdentityStore(conn.DB, sqlstore.WithProtectedPrivileges(ps...), sqlstore.WithLogger(logger))
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: conn.DB, T: t, Protect: protect}
	}

	admintest.RunLastHolderSuite(t, factory)
}

// TestAdminWriteGuardConformance runs the administration conformance suite's
// write-guard part against the database/sql identity store built with
// WithWriteGuards, over a database of its own: whether a super-role holder
// exists is a property of the whole database. The guarded store runs on a
// second handle whose actor-role read can be made to fail, for the suite's
// storage-failure case.
func TestAdminWriteGuardConformance(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	store := newIdentityStore(t, conn.DB)
	faultDB, faults, err := adminfix.OpenRoleFaultDB(t, conn.DB, conn.DSN, poolSize/2)
	require.NoError(t, err)

	guard := func(logger *slog.Logger) (adminfix.Store, error) {
		return sqlstore.NewIdentityStore(faultDB, sqlstore.WithWriteGuards(), sqlstore.WithLogger(logger))
	}

	admintest.RunWriteGuardSuite(t, adminfix.Fixture{Store: store, DB: conn.DB, T: t, Guard: guard, RoleFaults: faults})
}

// TestAdminLastHolderWithGuardsConformance runs the last-holder part against
// the database/sql identity store built with both WithWriteGuards and
// WithProtectedPrivileges, over a database of its own, so the settled
// last-holder behaviour, "a write that cannot remove a holder does not wait"
// included, is unchanged with the guards on. Every write the suite makes
// through the protected store runs under a principal whose active role is a
// stored super role that no user holds: the guards judge it and let it
// through, take the actor's role-row lock, and never make it a super-role
// holder that would hold every privilege the cases protect.
func TestAdminLastHolderWithGuardsConformance(t *testing.T) {
	t.Parallel()

	conn := migratedIdentityDB(t)
	store := newIdentityStore(t, conn.DB)

	const actorRole = "lh-guard-actor"
	_, err := store.CreateRole(t.Context(), admin.Role{Name: actorRole, SuperRole: true})
	require.NoError(t, err)

	actor := &identity.Principal{
		ID:         identity.UserID(freshID(t)),
		Username:   "lh-guard-actor",
		ActiveRole: &identity.AssignedRole{Name: actorRole, Primary: true, SuperRole: true},
	}
	act := func(ctx context.Context) context.Context { return identity.WithPrincipal(ctx, actor) }

	protect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		s, err := sqlstore.NewIdentityStore(conn.DB, sqlstore.WithProtectedPrivileges(ps...),
			sqlstore.WithWriteGuards(), sqlstore.WithLogger(logger))
		if err != nil {
			return nil, err
		}

		return adminfix.ActingStore{FullStore: s, Act: act}, nil
	}
	factory := func(t *testing.T) admintest.Fixture {
		return adminfix.Fixture{Store: store, DB: conn.DB, T: t, Protect: protect}
	}

	t.Run("principal", func(t *testing.T) {
		admintest.RunLastHolderSuite(t, factory)
	})

	// The system actor path: no principal, so no actor-role lock; guards and
	// protection stay on.
	systemProtect := func(logger *slog.Logger, ps ...admin.ProtectedPrivilege) (adminfix.Store, error) {
		s, err := sqlstore.NewIdentityStore(conn.DB, sqlstore.WithProtectedPrivileges(ps...),
			sqlstore.WithWriteGuards(), sqlstore.WithLogger(logger))
		if err != nil {
			return nil, err
		}

		return adminfix.ActingStore{FullStore: s, Act: func(ctx context.Context) context.Context {
			return admin.WithSystemActor(ctx, "lh-guard-system")
		}}, nil
	}
	t.Run("system actor", func(t *testing.T) {
		admintest.RunLastHolderSuite(t, func(t *testing.T) admintest.Fixture {
			return adminfix.Fixture{Store: store, DB: conn.DB, T: t, Protect: systemProtect}
		})
	})
}
