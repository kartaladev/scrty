package httpsectest

import (
	"context"
	"testing"

	"github.com/kartaladev/scrty/httpsec"
)

// Context returns ctx with the declared user key published as the caller, for a
// test that calls a repository or a use case directly, with no HTTP request.
//
// The result is derived from ctx, so its values and its cancellation are kept.
// The Authentication it carries has an ID from the default id generator, the
// user's principal, and the realm's clock time (see WithClock).
//
// A user declared with a session option gets no session on the context, since
// httpsec offers no public way to put one there; the authentication time is
// the realm clock's now, as it is on a request.
//
// An undeclared key, a nil realm, a realm whose test has ended or a failure to
// number the authentication fails the calling test through t.Fatalf, naming the cause, and Context then
// returns ctx unchanged, with no caller published, even when the Fatalf did not
// stop the goroutine.
func (r *Realm) Context(tb testing.TB, ctx context.Context, key string) context.Context { //nolint:revive // testing.TB comes first, as in every helper of this package
	tb.Helper()

	d := r.lookup(tb, key)
	if d == nil {
		return ctx
	}

	if r.closed.Load() {
		tb.Fatalf("httpsectest: realm used after its test ended")

		return ctx
	}

	auth, err := r.authentication(d)
	if err != nil {
		tb.Fatalf("httpsectest: %v", err)

		return ctx
	}

	return httpsec.WithCaller(ctx, auth)
}
