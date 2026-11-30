package admin_test

import (
	"context"
	"fmt"
	"time"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/identity"
)

// ExampleWithUsernameReservation reserves the username a rename gives up for
// two hours, the longest a token naming it may live, and exposes the purge of
// ended reservations as an expiry task for the deployment to schedule. The
// example store records no reservations; a scrty store does.
func ExampleWithUsernameReservation() {
	users, err := admin.NewUsers(&exampleUserStore{users: map[identity.UserID]admin.User{}},
		admin.WithUsernameReservation(2*time.Hour))
	if err != nil {
		panic(err)
	}

	ctx := admin.WithSystemActor(context.Background(), "directory-sync")

	ada, err := users.Create(ctx, admin.NewUser{Username: "ada", Name: "Ada"})
	if err != nil {
		panic(err)
	}

	newName := "ada.lovelace"
	if _, err := users.Update(ctx, ada.ID, ada.Version, admin.UserChange{Username: &newName}); err != nil {
		panic(err)
	}

	task := admin.UsernameReservationExpiryTask(users)
	_ = []expiry.Task{task}

	fmt.Println(task.Name)
	// Output: username-reservations
}
