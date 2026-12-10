package sweep_test

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/expiry"
	"github.com/kartaladev/scrty/expiry/sweep"
)

// observerPanicChildEnv is set in the child process of
// TestSweeper_ObserverPanicDoesNotEndTheProcess, and empty in the parent.
const observerPanicChildEnv = "SCRTY_SWEEP_OBSERVER_PANIC_CHILD"

// observerPanicSurvivedMarker is the line the child prints once two scheduled
// runs have each had their observer panic and the process was still alive.
const observerPanicSurvivedMarker = "SCRTY_SWEEP_OBSERVER_PANIC_SURVIVED"

// TestSweeper_ObserverPanicDoesNotEndTheProcess: a consumer's observer that
// panics on a scheduled run is recovered by the runner, because gocron runs
// the task on a goroutine of its own with no recovery, where an unrecovered
// panic ends the whole process. The child schedules a task every 20ms whose
// observer always panics, waits for two runs and exits 0; the parent holds it
// to exiting 0 after printing its marker.
func TestSweeper_ObserverPanicDoesNotEndTheProcess(t *testing.T) { //nolint:paralleltest // a child re-runs this test
	if os.Getenv(observerPanicChildEnv) != "" {
		var observed atomic.Int32

		runner, err := expiry.NewRunner([]expiry.Task{{
			Name: "sessions", Interval: 20 * time.Millisecond,
			Run: func(context.Context) (int, error) { return 0, nil },
		}},
			expiry.WithLogger(slog.New(slog.DiscardHandler)),
			expiry.WithObserver(func(expiry.Result) {
				observed.Add(1)
				panic("observer: consumer observer panicked")
			}))
		require.NoError(t, err)

		s, err := sweep.New(runner, sweep.WithStopTimeout(time.Second), sweep.WithLogger(slog.New(slog.DiscardHandler)))
		require.NoError(t, err)
		require.NoError(t, s.Start(t.Context()))
		require.Eventually(t, func() bool { return observed.Load() >= 2 }, waitLimit, 10*time.Millisecond)
		require.NoError(t, s.Shutdown(context.WithoutCancel(t.Context())))

		_, _ = os.Stdout.WriteString(observerPanicSurvivedMarker + "\n")

		return
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()

	//nolint:gosec // G204: re-runs this test binary with this test's own name
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSweeper_ObserverPanicDoesNotEndTheProcess$", "-test.count=1")
	cmd.Env = append(os.Environ(), observerPanicChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	require.NoError(t, ctx.Err(), "the child did not finish within a minute")

	require.NoError(t, err, "the child process died:\n%s", out)
	assert.Contains(t, splitLines(string(out)), observerPanicSurvivedMarker)
}
