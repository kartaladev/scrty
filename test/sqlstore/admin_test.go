package sqlstore_test

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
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
