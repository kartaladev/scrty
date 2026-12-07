package pgschema

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestLastSuperLockClass pins the last-super lock to the two-key form, under
// a class that neither the protected-privilege lock nor the import lock
// shares, and its SQL text to the constant.
func TestLastSuperLockClass(t *testing.T) {
	t.Parallel()

	assert.Equal(t, fmt.Sprintf("%d::int4", LastSuperLockClass), lastSuperLockClassSQL)
	assert.NotEqual(t, lastHolderLockClass, LastSuperLockClass)
	assert.NotEqual(t, ImportLockClass, LastSuperLockClass)
	assert.Contains(t, LockLastSuper, lastSuperLockClassSQL+", 0)")
}

// TestActorRoleSuperLockModes pins the lock clause of each mode, and that an
// unknown mode takes the strongest.
func TestActorRoleSuperLockModes(t *testing.T) {
	t.Parallel()

	assert.Contains(t, ActorRoleSuper(LockShare), "FOR SHARE")
	assert.Contains(t, ActorRoleSuper(LockUpdate), "FOR UPDATE")
	assert.Contains(t, ActorRoleSuper(LockMode(99)), "FOR UPDATE")
}

// TestActorRoleSuperUnlocked pins the target checks' read of the actor's role:
// the same exact-name read of the flag alone, with no row lock.
func TestActorRoleSuperUnlocked(t *testing.T) {
	t.Parallel()

	got := ActorRoleSuperUnlocked()
	assert.Equal(t, `SELECT super_role FROM scrty_roles WHERE name = $1::text`, got)
	assert.NotContains(t, got, "FOR ")
	assert.NotEqual(t, ActorRoleSuper(LockShare), got)
	assert.NotEqual(t, ActorRoleSuper(LockUpdate), got)
}
