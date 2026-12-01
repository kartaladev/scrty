package admin_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/admin"
)

// revHostileText is the text every hostile revoker error here returns.
const revHostileText = "revoker-hostile-text"

type revCycleOne struct{}

func (*revCycleOne) Error() string   { return revHostileText }
func (c *revCycleOne) Unwrap() error { return c }

type revCycleMany struct{}

func (*revCycleMany) Error() string     { return revHostileText }
func (c *revCycleMany) Unwrap() []error { return []error{c} }

type revPanicUnwrap struct{}

func (revPanicUnwrap) Error() string { return revHostileText }
func (revPanicUnwrap) Unwrap() error { panic("test: Unwrap panicked") }

type revPanicNilUnwrap struct{}

func (revPanicNilUnwrap) Error() string { return revHostileText }
func (revPanicNilUnwrap) Unwrap() error { panic(nil) } //nolint:govet // the hostile case under test

// revFanOut joins an error with itself depth times: a finite chain whose walk
// is far past any budget.
func revFanOut(depth int) error {
	err := errors.New(revHostileText)
	for range depth {
		err = errors.Join(err, err)
	}

	return err
}

// revInspection is what inspecting a returned error produced.
type revInspection struct {
	notRevoked, deadline bool
	panicked             any
}

// TestUsers_RevokerHostileErrors pins that an error a revoker returns is
// sanitised before it joins the call's error: whatever its chain does, the
// caller can inspect the result with errors.Is without a hang or a panic.
//
// An error whose Is method panics is not a row: the sanitising walk calls
// Unwrap only, and passes such an error through, which is porterr's stated
// limit for every port of the library.
//
// The rows form a uniform-invariant matrix: each only provokes a different
// hostile error, from both revokers at once.
func TestUsers_RevokerHostileErrors(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		err  error
	}

	cases := []testCase{
		{name: "self-unwrapping error", err: &revCycleOne{}},
		{name: "self-unwrapping error list", err: &revCycleMany{}},
		{name: "panicking Unwrap", err: revPanicUnwrap{}},
		{name: "panic(nil) in Unwrap", err: revPanicNilUnwrap{}},
		{name: "fan-out past the walk's budget", err: revFanOut(64)},
		{name: "hostile error wrapped", err: fmt.Errorf("revoker: %w", &revCycleOne{})},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			store := NewMockUserStore(ctrl)
			sessions := NewMockSessionRevoker(ctrl)
			grants := NewMockGrantRevoker(ctrl)

			store.EXPECT().DeleteUser(gomock.Any(), ada, int64(4)).Return(nil)
			sessions.EXPECT().DeleteByUser(gomock.Any(), ada).Return(tc.err)
			grants.EXPECT().RevokeUserGrants(gomock.Any(), ada, gomock.Any()).Return(tc.err)

			users := newUsers(t, store, admin.WithLogger(discardLogger()),
				admin.WithSessionRevocation(sessions), admin.WithGrantRevocation(grants))

			done := make(chan revInspection, 1)

			go func() {
				var got revInspection

				defer func() {
					got.panicked = recover()
					done <- got
				}()

				err := users.Delete(principalCtx(t, root), ada, 4)
				got.notRevoked = errors.Is(err, admin.ErrSessionsNotRevoked)
				got.deadline = errors.Is(err, context.DeadlineExceeded)
			}()

			// Invariant: the call and the inspection of its error end, without
			// a panic, and the error still says the revocation failed.
			select {
			case got := <-done:
				require.Nil(t, got.panicked, "inspecting the error panicked")
				assert.True(t, got.notRevoked, "the error matches ErrSessionsNotRevoked")
				assert.False(t, got.deadline, "no deadline passed")
			case <-time.After(10 * time.Second):
				t.Fatal("inspecting the error did not end")
			}
		})
	}
}
