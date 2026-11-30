package httpsectest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewRealm_RefusesOutsideTestBinary swaps the package-level inTestBinary
// seam, so it and its subtests must never call t.Parallel: a parallel test
// that builds a realm while the seam is swapped would see the wrong answer
// (and race on it). No other test in this package may build a realm from a
// test that runs in parallel with this one; the other top-level tests are
// parallel, and the runtime only resumes them after every sequential test has
// finished, so they never overlap with the swap.
func TestNewRealm_RefusesOutsideTestBinary(t *testing.T) {
	type testCase struct {
		name   string
		inTest bool
		tb     func(t *testing.T) testing.TB
		assert func(t *testing.T, panicked any)
	}

	cases := []testCase{
		{
			name:   "not a test binary",
			inTest: false,
			tb:     func(t *testing.T) testing.TB { return t },
			assert: func(t *testing.T, panicked any) {
				require.NotNil(t, panicked, "NewRealm must refuse to build")
				assert.Contains(t, panicked, "test-only")
			},
		},
		{
			name:   "no testing.TB at all",
			inTest: true,
			tb:     func(*testing.T) testing.TB { return nil },
			assert: func(t *testing.T, panicked any) {
				require.NotNil(t, panicked, "NewRealm must refuse a nil testing.TB")
				assert.Contains(t, panicked, "test-only")
			},
		},
		{
			name:   "test binary with a testing.TB builds",
			inTest: true,
			tb:     func(t *testing.T) testing.TB { return t },
			assert: func(t *testing.T, panicked any) {
				assert.Nil(t, panicked)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			saved := inTestBinary
			inTestBinary = func() bool { return tc.inTest }

			t.Cleanup(func() { inTestBinary = saved })

			tb := tc.tb(t)
			tc.assert(t, recovered(func() { NewRealm(tb, User("u")) }))
		})
	}
}

// recovered runs f and returns the value it panicked with, nil when it did not.
func recovered(f func()) (v any) {
	defer func() { v = recover() }()

	f()

	return nil
}

func TestNewRealm_PanicsInBuiltBinary(t *testing.T) {
	t.Parallel()

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go is not on PATH, so the probe program cannot be built: %v", err)
	}

	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	rootMod, err := os.ReadFile(filepath.Join(root, "go.mod")) //nolint:gosec // a fixed path under the repository
	require.NoError(t, err, "the repository root is two levels above this package")
	require.Contains(t, string(rootMod), "module github.com/kartaladev/scrty\n")

	sum, err := os.ReadFile(filepath.Join(root, "go.sum")) //nolint:gosec // a fixed path under the repository
	require.NoError(t, err)

	goVersion := goDirective(t, string(rootMod))

	dir := t.TempDir()

	files := map[string]string{
		"go.mod": "module example.com/guardprobe\n\ngo " + goVersion + "\n\n" +
			"require github.com/kartaladev/scrty v0.0.0\n\n" +
			"replace github.com/kartaladev/scrty => " + root + "\n",
		"go.sum": string(sum),
		"main.go": `package main

import (
	"testing"

	"github.com/kartaladev/scrty/httpsec/httpsectest"
)

// fakeTB satisfies testing.TB through the embedded nil interface: the guard
// must refuse before any method is called, so a program cannot bypass it by
// passing a fake instead of a real test.
type fakeTB struct{ testing.TB }

func main() {
	httpsectest.NewRealm(fakeTB{}, httpsectest.User("u"))
}
`,
	}
	for name, body := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
	}

	// Only the module cache this test run already filled is used: no workspace,
	// no proxy, no checksum database, so the network is never reached.
	env := append(os.Environ(),
		"GOWORK=off", "GOFLAGS=-mod=mod", "GOPROXY=off", "GOSUMDB=off")

	bin := filepath.Join(dir, "probe")

	build := exec.CommandContext(t.Context(), goBin, "build", "-o", bin, ".") //nolint:gosec // the go tool found on PATH, building the probe this test wrote
	build.Dir = dir
	build.Env = env

	out, err := build.CombinedOutput()
	require.NoError(t, err, "building the probe program failed:\n%s", out)

	run := exec.CommandContext(t.Context(), bin) //nolint:gosec // the probe this test just built
	out, err = run.CombinedOutput()

	var exit *exec.ExitError

	require.ErrorAs(t, err, &exit, "the probe must exit non-zero, output:\n%s", out)
	assert.NotZero(t, exit.ExitCode())
	assert.True(t, strings.Contains(string(out), "test-only"), "stderr must name the reason, got:\n%s", out)
}

// goDirective returns the version on the go line of a go.mod, so the probe
// module is built with the language version the repository itself uses.
func goDirective(t *testing.T, mod string) string {
	t.Helper()

	for _, line := range strings.Split(mod, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "go "); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}

	t.Fatal("the repository go.mod has no go directive")

	return ""
}
