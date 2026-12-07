package passwordreset

//go:generate mockgen -source=ports.go -destination=ports_mock_test.go -package=passwordreset_test -typed
//go:generate mockgen -destination=sender_mock_test.go -package=passwordreset_test -typed github.com/kartaladev/scrty/notify Sender,NonBlocking
//go:generate mockgen -destination=tokenstore_mock_test.go -package=passwordreset_test -typed -mock_names=Store=MockTokenStore github.com/kartaladev/scrty/token/onetime Store
//go:generate mockgen -destination=charger_mock_test.go -package=passwordreset_test -typed github.com/kartaladev/scrty/ratelimit Charger
//go:generate mockgen -destination=history_mock_test.go -package=passwordreset_test -typed github.com/kartaladev/scrty/authenticate/password History

import (
	"context"

	"github.com/kartaladev/scrty/identity"
)

// Users is the user store a reset reads and writes.
//
// It looks a requester up by verified email, loads the user a token was issued
// for by reference, and writes the new password with a conditional Update. The
// library's identity stores (sqlstore, pgxstore, gormstore) implement it.
//
// Update must honour identity.WithUserPasswordIf: the write happens only while
// the stored hash is still the one the reset loaded, and otherwise returns
// identity.ErrNotUpdated. That condition is what keeps a password changed
// between the load and the write from being overwritten.
type Users interface {
	identity.UserLoader
	identity.EmailLoader

	// Update amends an existing user, as identity.UserProvisioner.Update does.
	Update(ctx context.Context, username string, opts ...identity.UserOption) (*identity.Details, error)
}

// SessionEnder ends every session of a user. *session.Sessions satisfies it.
//
// A completed reset ends the user's sessions unless WithoutSessionRevocation
// was given: whoever knew the old password may hold one.
type SessionEnder interface {
	// DeleteByUser removes every session of user.
	DeleteByUser(ctx context.Context, user identity.UserID) error
}

// GrantRevoker revokes every application grant of a user, offline ones
// included. *oidcprovider.Provider satisfies it.
//
// Revoking what is already revoked must not be an error.
type GrantRevoker interface {
	// RevokeUserGrants revokes every grant of user, recording cause.
	RevokeUserGrants(ctx context.Context, user identity.UserID, cause string) error
}
