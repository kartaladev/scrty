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

// ErrUnknownSelection is the refusal of a request whose selection header this
// realm did not issue: another realm's selection, a user's key, an empty or
// malformed value, or the header sent more than once. It wraps
// httpsec.ErrConfig, so the chain answers 500, and the route does not run. Its
// text names neither the value nor a user.
var ErrUnknownSelection = fmt.Errorf("httpsectest: the request carried a selection this realm did not issue: %w", httpsec.ErrConfig)

// ErrIdentityConflict is the refusal of a request that carries a selection and
// already carried a caller when the realm ran: one a real first factor on the
// chain authenticated, one the consumer's own code put on the request's context
// (Realm.Context included), or an authentication result an interceptor set on
// the exchange. Two identities on one request is a test bug, and choosing one
// would hide it. It wraps httpsec.ErrConfig, so the chain answers 500, and the
// route does not run. Its text names neither a user nor a first factor.
var ErrIdentityConflict = fmt.Errorf("httpsectest: the request already carried a caller: %w", httpsec.ErrConfig)

// ErrSelectionNotRemovable is the refusal of a selected request whose
// httpsec.Request cannot remove headers: a consumer's own adapter without the
// optional DelHeaders method (see httpsec.Request). The realm refuses rather
// than let the route read the selection. It wraps httpsec.ErrConfig, so the
// chain answers 500, and the route does not run. Every adapter the library
// provides can remove headers, with or without trusted proxies.
var ErrSelectionNotRemovable = fmt.Errorf("httpsectest: the selection cannot be removed from the request: %w", httpsec.ErrConfig)
