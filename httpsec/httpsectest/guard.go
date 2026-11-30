package httpsectest

import "testing"

// inTestBinary reports whether the running binary was built by go test.
//
// It is a variable so the package's own tests can exercise the refusal
// without building a second binary; nothing else reassigns it.
var inTestBinary = testing.Testing
