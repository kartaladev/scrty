package admin_test

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/store/sqlstore"
)

// Example_writeGuards wires the write guards: an identity store built with
// WithWriteGuards judges every administrative write made through it, and the
// application maps a refusal to a status. It needs a live database, so it is
// compiled but not run.
func Example_writeGuards() {
	var db *sql.DB // the application's PostgreSQL pool

	store, err := sqlstore.NewIdentityStore(db, sqlstore.WithWriteGuards())
	if err != nil {
		panic(err)
	}

	users, err := admin.NewUsers(store)
	if err != nil {
		panic(err)
	}

	// The actor is the authenticated principal; its active role must be a
	// super role as stored at the time of the write.
	ctx := identity.WithPrincipal(context.Background(), &identity.Principal{
		ID:         "5f0c2a3e-0000-4000-8000-000000000001",
		ActiveRole: &identity.AssignedRole{Name: "ops", SuperRole: true},
	})

	_, err = users.Deactivate(ctx, "5f0c2a3e-0000-4000-8000-000000000002", 1)

	switch {
	case errors.Is(err, admin.ErrEscalation):
		_ = http.StatusForbidden // the actor may not make this change
	case errors.Is(err, admin.ErrLastHolder):
		_ = http.StatusConflict // the change would remove the last holder
	}
}
