package httpsec

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/session"
)

func TestOutageOfRoot(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name   string
		err    func() error
		ctx    func(ctx context.Context) context.Context // nil means identity
		assert func(t *testing.T, outage bool)
	}

	deep := errors.New("dial tcp: connection refused")

	for range 999 {
		deep = errors.Join(deep)
	}

	cases := []testCase{
		{
			name: "the bare list sentinel is the outage",
			err:  func() error { return session.ErrListUnavailable },
			assert: func(t *testing.T, outage bool) {
				assert.True(t, outage)
			},
		},
		{
			name: "a fault of the list sentinel over a deep cause is the outage",
			err:  func() error { return diag.Wrap(deep, "listing failed", session.ErrListUnavailable) },
			assert: func(t *testing.T, outage bool) {
				assert.True(t, outage)
			},
		},
		{
			name: "a fault of the caller's cancellation is no outage",
			err:  func() error { return diag.Wrap(deep, "listing failed", context.Canceled) },
			assert: func(t *testing.T, outage bool) {
				assert.False(t, outage)
			},
		},
		{
			name: "a typed-nil fault does not panic and falls back to a live context: outage",
			err:  func() error { return (*diag.Fault)(nil) },
			assert: func(t *testing.T, outage bool) {
				assert.True(t, outage)
			},
		},
		{
			name: "another root with a live context is the outage",
			err:  func() error { return errors.New("store down") },
			assert: func(t *testing.T, outage bool) {
				assert.True(t, outage)
			},
		},
		{
			name: "another root with an ended context is no outage",
			err:  func() error { return errors.New("store down") },
			ctx: func(ctx context.Context) context.Context {
				cctx, cancel := context.WithCancel(ctx)
				cancel()

				return cctx
			},
			assert: func(t *testing.T, outage bool) {
				assert.False(t, outage)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			ex := NewExchange(ctx, nil, nil)
			tc.assert(t, outageOfRoot(ex, tc.err()))
		})
	}
}
