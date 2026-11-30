package httpsectest

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// childEnv marks a process runChild started. A child test calls childOnly
// first, so the ordinary run of the package skips it.
const childEnv = "HTTPSECTEST_CHILD"

// childOnly skips the calling test unless a parent started this process
// through runChild.
func childOnly(t *testing.T) {
	t.Helper()

	if os.Getenv(childEnv) == "" {
		t.Skip("child test: runChild starts it in a process of its own")
	}
}

// runChild re-executes the test binary to run one test, or one subtest when
// testName holds slashes, and reports its combined output and whether it
// failed. A real FailNow stops the goroutine it is called on, which a fake
// testing.TB cannot show, so a failure that ends the consumer's test is
// observed in a process of its own.
func runChild(t *testing.T, testName string) (output string, failed bool) {
	t.Helper()

	parts := strings.Split(testName, "/")
	for i, p := range parts {
		parts[i] = "^" + regexp.QuoteMeta(p) + "$"
	}

	cmd := exec.CommandContext(t.Context(), os.Args[0], //nolint:gosec // re-executes this very test binary
		"-test.run="+strings.Join(parts, "/"), "-test.count=1", "-test.v")
	cmd.Env = append(os.Environ(), childEnv+"=1")

	out, err := cmd.CombinedOutput()
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("starting the child test %q: %v", testName, err)
		}

		return string(out), true
	}

	return string(out), false
}

// recordingTB is a testing.TB whose Fatalf and Errorf record the message and
// return, as a fake that embeds the test's own does. It shows what code does
// when a failure report does not stop the goroutine.
type recordingTB struct {
	testing.TB
	failures []string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

func (r *recordingTB) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}
