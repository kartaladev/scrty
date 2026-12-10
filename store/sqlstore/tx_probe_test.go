package sqlstore

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// codedError is a driver error reporting a SQLSTATE through SQLState, as
// pgconn.PgError does.
type codedError struct{ state string }

func (e *codedError) Error() string    { return "driver: " + e.state }
func (e *codedError) SQLState() string { return e.state }

// TestRequireTransaction pins how the savepoint probe reads a handle that is
// not a *sql.Tx: only SQLSTATE 25P01 is a refusal, whatever wraps it, and
// every other failure is the error itself, never mistaken for a refusal.
func TestRequireTransaction(t *testing.T) {
	t.Parallel()

	errLost := errors.New("connection lost")

	type testCase struct {
		name   string
		tx     *sql.Tx
		script func(q *MockDBTX)
		assert func(t *testing.T, err error)
	}

	cases := []testCase{
		{
			name: "a *sql.Tx is trusted and runs no statement",
			tx:   &sql.Tx{},
			assert: func(t *testing.T, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "a savepoint and its release succeeding is a transaction",
			script: func(q *MockDBTX) {
				gomock.InOrder(
					q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").Return(nil, nil),
					q.EXPECT().ExecContext(gomock.Any(), "RELEASE SAVEPOINT scrty_tx_probe").Return(nil, nil),
				)
			},
			assert: func(t *testing.T, err error) {
				require.NoError(t, err)
			},
		},
		{
			name: "SQLSTATE 25P01 is a refusal",
			script: func(q *MockDBTX) {
				q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").Return(nil, &codedError{state: "25P01"})
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, ErrNotATransaction)
			},
		},
		{
			name: "SQLSTATE 25P01 wrapped by the consumer's handle is still a refusal",
			script: func(q *MockDBTX) {
				q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").
					Return(nil, fmt.Errorf("handle: %w", &codedError{state: "25P01"}))
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, ErrNotATransaction)
			},
		},
		{
			name: "another SQLSTATE is returned as it is, not a refusal",
			script: func(q *MockDBTX) {
				q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").Return(nil, &codedError{state: "25P02"})
			},
			assert: func(t *testing.T, err error) {
				var coded *codedError
				require.ErrorAs(t, err, &coded)
				assert.Equal(t, "25P02", coded.state)
				assert.NotErrorIs(t, err, ErrNotATransaction)
			},
		},
		{
			name: "an error with no SQLSTATE is returned as it is, not a refusal",
			script: func(q *MockDBTX) {
				q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").Return(nil, errLost)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errLost)
				assert.NotErrorIs(t, err, ErrNotATransaction)
			},
		},
		{
			name: "a failed release is returned, and nothing runs after it",
			script: func(q *MockDBTX) {
				gomock.InOrder(
					q.EXPECT().ExecContext(gomock.Any(), "SAVEPOINT scrty_tx_probe").Return(nil, nil),
					q.EXPECT().ExecContext(gomock.Any(), "RELEASE SAVEPOINT scrty_tx_probe").Return(nil, errLost),
				)
			},
			assert: func(t *testing.T, err error) {
				require.ErrorIs(t, err, errLost)
				assert.NotErrorIs(t, err, ErrNotATransaction)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			q := NewMockDBTX(gomock.NewController(t))
			if tc.script != nil {
				tc.script(q)
			}

			tc.assert(t, requireTransaction(t.Context(), q, tc.tx))
		})
	}
}
