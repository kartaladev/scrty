package expiry_test

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/expiry"
)

// panicOnceHandler is a slog.Handler that, when armed, panics on its first
// record, and keeps every other one.
type panicOnceHandler struct {
	armed   bool
	mu      sync.Mutex
	calls   int
	records []slog.Record
}

func (*panicOnceHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *panicOnceHandler) Handle(_ context.Context, rec slog.Record) error {
	h.mu.Lock()
	h.calls++
	first := h.armed && h.calls == 1
	if !first {
		h.records = append(h.records, rec.Clone())
	}
	h.mu.Unlock()

	if first {
		panic("handler: consumer logger panicked")
	}

	return nil
}

func (h *panicOnceHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *panicOnceHandler) WithGroup(string) slog.Handler      { return h }

// finished reports whether a "task finished" record naming task was kept.
func (h *panicOnceHandler) finished(task string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()

	for _, rec := range h.records {
		if rec.Message != "expiry task finished" {
			continue
		}
		found := false
		rec.Attrs(func(a slog.Attr) bool {
			found = a.Key == "task" && a.Value.String() == task
			return !found
		})
		if found {
			return true
		}
	}

	return false
}

func (h *panicOnceHandler) errors() int {
	h.mu.Lock()
	defer h.mu.Unlock()

	n := 0
	for _, rec := range h.records {
		if rec.Level == slog.LevelError {
			n++
		}
	}

	return n
}

// TestRunner_ReportPanicDoesNotStopLaterTasks: an observer or a logger handler
// that panics while a result is reported is recovered and logged once. The
// runner's later tasks still run, and the panic does not reach the goroutine
// that called the runner, which a scheduler runs with no recovery of its own.
func TestRunner_ReportPanicDoesNotStopLaterTasks(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// armed makes the logger's handler panic on its first record.
		armed bool
		// observer installs an observer that records every result and panics on the first.
		observer bool
		assert   func(t *testing.T, bRan int32, errorRecords int, observed []string, h *panicOnceHandler)
	}

	cases := []testCase{
		{
			name:     "an observer that panics on the first result",
			observer: true,
			assert: func(t *testing.T, bRan int32, errorRecords int, observed []string, _ *panicOnceHandler) {
				assert.Equal(t, []string{"a", "b"}, observed, "the observer was not given b's result after the panic")
				assert.EqualValues(t, 1, bRan, "the task after the panicking report did not run")
				assert.Equal(t, 1, errorRecords, "the recovered panic was not logged exactly once")
			},
		},
		{
			name:  "a logger handler that panics on the first record",
			armed: true,
			assert: func(t *testing.T, bRan int32, errorRecords int, _ []string, h *panicOnceHandler) {
				assert.True(t, h.finished("b"), "b's result was not logged after the logger panicked")
				assert.EqualValues(t, 1, bRan, "the task after the panicking report did not run")
				assert.Equal(t, 1, errorRecords, "the recovered panic was not logged exactly once")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			handler := &panicOnceHandler{armed: tc.armed}
			var bRan atomic.Int32
			tasks := []expiry.Task{
				{Name: "a", Run: func(context.Context) (int, error) { return 1, nil }},
				{Name: "b", Run: func(context.Context) (int, error) { bRan.Add(1); return 1, nil }},
			}
			opts := []expiry.Option{expiry.WithLogger(slog.New(handler))}
			var omu sync.Mutex
			var observed []string
			if tc.observer {
				opts = append(opts, expiry.WithObserver(func(res expiry.Result) {
					omu.Lock()
					observed = append(observed, res.Task)
					first := len(observed) == 1
					omu.Unlock()
					if first {
						panic("observer: consumer observer panicked")
					}
				}))
			}
			r, err := expiry.NewRunner(tasks, opts...)
			require.NoError(t, err)

			require.NotPanics(t, func() { _, _ = r.RunOnce(t.Context()) })

			omu.Lock()
			defer omu.Unlock()
			tc.assert(t, bRan.Load(), handler.errors(), observed, handler)
		})
	}
}
