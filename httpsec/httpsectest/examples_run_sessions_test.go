package httpsectest_test

import "testing"

// These runners execute the session examples' helpers, so the examples are
// run and not merely compiled (see examples_run_test.go).

func TestExample_recency(t *testing.T) { recency(t) }

func TestExample_sessionGates(t *testing.T) { sessionGates(t) }
