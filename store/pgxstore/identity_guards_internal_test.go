package pgxstore

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/admin"
	"github.com/kartaladev/scrty/identity"
)

// TestJudgeActorRefusesRolesWithoutPresence pins the guard's own wiring
// check: a write naming role rows but no presence record could not learn
// which roles the ordered pass found absent, so the guard refuses it before
// any statement rather than let it lock a late role out of name order. A nil
// q proves no statement runs.
func TestJudgeActorRefusesRolesWithoutPresence(t *testing.T) {
	t.Parallel()

	actor := &identity.Principal{ID: "actor", ActiveRole: &identity.AssignedRole{Name: "ops"}}
	w := judgedWrite{op: "update role", administrative: true, roles: []roleRow{{name: "ops", lock: roleUpdate}}}

	err := judgeActor(t.Context(), nil, w, actor)
	require.Error(t, err)
	assert.NotErrorIs(t, err, admin.ErrEscalation)
	assert.ErrorContains(t, err, "records no presence")
}

// TestRolePresence pins what the write reads back from the ordered pass: a
// nil record and an empty one report nothing missing, and a marked name is
// missing alone or among others.
func TestRolePresence(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		build  func() *rolePresence
		assert func(t *testing.T, p *rolePresence)
	}

	cases := []testCase{
		{name: "a nil record reports nothing missing", build: func() *rolePresence { return nil },
			assert: func(t *testing.T, p *rolePresence) { assert.False(t, p.missing("ops")) }},
		{name: "an empty record reports nothing missing", build: newRolePresence,
			assert: func(t *testing.T, p *rolePresence) { assert.False(t, p.missing("ops", "sec")) }},
		{name: "a marked role is missing, alone or among others", build: func() *rolePresence {
			p := newRolePresence()
			p.markAbsent("late")
			return p
		}, assert: func(t *testing.T, p *rolePresence) {
			assert.True(t, p.missing("late"))
			assert.True(t, p.missing("ops", "late"))
			assert.False(t, p.missing("ops"))
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.assert(t, tc.build())
		})
	}
}
