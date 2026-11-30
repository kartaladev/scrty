package fibersec_test

import "testing"

// Each whole-file example is a helper beside an Example function, which cannot
// receive a *testing.T. These runners execute the helpers, so the examples are
// run and not merely compiled.

func TestExample_realm(t *testing.T) { realmExample(t) }
