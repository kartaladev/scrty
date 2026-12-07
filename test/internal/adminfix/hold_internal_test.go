package adminfix

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingConnector is a driver.Connector whose every connection fails, so a
// query through it returns the error without a database.
type failingConnector struct{ err error }

func (c failingConnector) Connect(context.Context) (driver.Conn, error) { return nil, c.err }
func (c failingConnector) Driver() driver.Driver                        { return nil }

// TestProtectionHoldWaitingNamesTheHold pins that a failed count of waiters
// names the hold it counted for, not another hold's.
func TestProtectionHoldWaitingNamesTheHold(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		what string
	}

	cases := []testCase{
		{name: "a protection hold", what: "hold protection"},
		{name: "a role hold", what: "hold role"},
		{name: "a last-super hold", what: "hold last super"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			boom := errors.New("connection refused")
			db := sql.OpenDB(failingConnector{err: boom})
			t.Cleanup(func() { _ = db.Close() })

			h := &protectionHold{db: db, what: tc.what}
			n, err := h.Waiting(t.Context())

			require.Error(t, err)
			assert.Zero(t, n)
			assert.ErrorIs(t, err, boom)
			assert.ErrorContains(t, err, "adminfix: "+tc.what+": count waiters")
		})
	}
}
