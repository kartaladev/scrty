package httpsectest

import (
	"fmt"

	"github.com/kartaladev/scrty/httpsec"
)

// ErrRealmClosed is the refusal of a request that reached a realm whose test
// has ended. It wraps httpsec.ErrConfig, so the chain answers 500: a realm
// outliving its test is a wiring mistake in the test, never a decision about
// the caller. The route does not run.
var ErrRealmClosed = fmt.Errorf("httpsectest: realm used after its test ended: %w", httpsec.ErrConfig)
