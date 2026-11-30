package httpsectest_test

import "testing"

// Each whole-file example is a helper beside an Example function, which cannot
// receive a *testing.T. These runners execute the helpers, so the examples are
// run and not merely compiled.

func TestExample_declare(t *testing.T) { declare(t) }

func TestExample_oneUserPerChain(t *testing.T) { oneUserPerChain(t) }

func TestExample_roles(t *testing.T) { roles(t) }

// TestExample_repositoryContext runs the helper of ExampleRealm_Context.
func TestExample_repositoryContext(t *testing.T) { repositoryContext(t) }

// TestExample_perRequestTable runs the helper of Example_perRequestTable.
func TestExample_perRequestTable(t *testing.T) { perRequestTable(t) }

// TestExample_anyClient runs the helper of Example_anyClient.
func TestExample_anyClient(t *testing.T) { anyClient(t) }

// TestExample_realCredential runs the helper of Example_realCredential.
func TestExample_realCredential(t *testing.T) { realCredential(t) }
