package sqlstore_test

import (
	"context"
	"database/sql"
	"errors"
	"log"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// ExampleWithProtectedPrivileges protects the privilege that lets an
// administrator manage roles, so no administrative call can take it from
// its last holder. It needs a PostgreSQL database with the identity
// migrations applied, so it has no output to check.
func ExampleWithProtectedPrivileges() {
	ctx := context.Background()

	db, err := sql.Open("pgx", "postgres://app@primary.db.internal/app")
	if err != nil {
		log.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Without the option nothing is protected. Every store instance that
	// writes the identity tables should be given the same privileges.
	store, err := sqlstore.NewIdentityStore(db,
		sqlstore.WithProtectedPrivileges(admin.ProtectedPrivilege{
			Group: "settings", Resource: "roles", Privilege: "update",
		}),
	)
	if err != nil {
		log.Fatal(err)
	}

	users, err := admin.NewUsers(store)
	if err != nil {
		log.Fatal(err)
	}

	// Deactivating the last holder is refused and changes nothing. Map the
	// error to 409 Conflict in the application's administration API.
	_, err = users.Deactivate(admin.WithSystemActor(ctx, "ops"), "user-id", 1)
	if errors.Is(err, admin.ErrLastHolder) {
		log.Println("refused:", err)
	}
}
