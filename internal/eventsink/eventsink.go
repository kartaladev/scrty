// Package eventsink carries the security-event sink of a request to the
// components that decide outcomes below the HTTP chain, and delivers events to
// a sink safely.
//
// The chain puts an Emitter on every request's context when the consumer gave
// it a sink (httpsec.EnableSecurityEvents). A component that decides an
// outcome on that request, the chain's own interceptors and the
// account-lockout policy alike, reports it with Send, and reports nothing on a
// request no sink watches. The emitter fills in what the request knows and the
// component does not, such as the resolved client address.
package eventsink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"

	"github.com/kartaladev/scrty/authenticate/factor"
	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/event"
	"github.com/kartaladev/scrty/identity"
	"github.com/kartaladev/scrty/internal/diag"
	"github.com/kartaladev/scrty/internal/errwalk"
	"github.com/kartaladev/scrty/internal/hangup"
)

// MsgSinkPanicked is the record a recovered sink panic is logged with. Its
// attributes are the panic's Go type and the frames it happened in
// (diag.PanicAttrs), never the event's contents and never the panic's value,
// which a sink may have built from them.
const MsgSinkPanicked = "scrty: the security event sink panicked; the event was dropped"

// Emitter delivers one request's events.
type Emitter func(ctx context.Context, e event.Event)

// emitterKey is the context key the request's Emitter is stored under.
type emitterKey struct{}

// With returns ctx carrying emit.
func With(ctx context.Context, emit Emitter) context.Context {
	return context.WithValue(ctx, emitterKey{}, emit)
}

// From returns the Emitter ctx carries, and nil when it carries none.
func From(ctx context.Context) Emitter {
	emit, _ := ctx.Value(emitterKey{}).(Emitter)

	return emit
}

// Send reports e through the Emitter ctx carries, and does nothing when ctx
// carries none.
func Send(ctx context.Context, e event.Event) {
	if emit, ok := ctx.Value(emitterKey{}).(Emitter); ok && emit != nil {
		emit(ctx, e)
	}
}

// Enabled reports whether ctx carries an Emitter, so a component can skip work
// only an event needs.
func Enabled(ctx context.Context) bool {
	emit, ok := ctx.Value(emitterKey{}).(Emitter)

	return ok && emit != nil
}

// Deliver calls sink with e, on ctx without its cancellation, and does
// nothing for a nil sink.
//
// A panic in the sink is recovered and logged through log at ERROR as
// MsgSinkPanicked with the panic's type and frames, so the outcome the event
// reports stands, a maintainer can find the panicking sink, and nothing of the
// event reaches the log.
func Deliver(ctx context.Context, sink event.Sink, e event.Event, log *slog.Logger) {
	if sink == nil {
		return
	}

	defer func() {
		if r := recover(); r != nil && log != nil {
			log.LogAttrs(ctx, slog.LevelError, MsgSinkPanicked, diag.PanicAttrs(r)...)
		}
	}()

	sink(context.WithoutCancel(ctx), e)
}

// Own is the sink a component was given of its own, by its WithSecurityEvents
// option, for the outcomes it decides outside a chain. The zero value is no
// sink.
type Own struct {
	sink  event.Sink
	given int
}

// Set records the sink the option was given. Calling it a second time, or
// with a nil sink, is a configuration Err reports.
func (o *Own) Set(sink event.Sink) {
	o.sink = sink
	o.given++
}

// Err reports a configuration that is not one sink: option given a nil sink,
// or given more than once. The caller wraps it in its own configuration error.
func (o *Own) Err(option string) error {
	switch {
	case o.given > 1:
		return fmt.Errorf("%s was given %d times; a component reports to one sink", option, o.given)
	case o.given == 1 && o.sink == nil:
		return fmt.Errorf("%s was given no sink: give it the function that receives the events, "+
			"or leave the option out to report none", option)
	}

	return nil
}

// Sink is the sink Set recorded, and nil when none was.
func (o *Own) Sink() event.Sink { return o.sink }

// Report reports e, an outcome the component decided on ctx, exactly once:
// through the chain's delivery when ctx carries one, so a component a chain
// runs reports where the chain's other events go and its own sink is not
// called; otherwise to the component's own sink, through Deliver. With
// neither, nothing is reported.
func (o *Own) Report(ctx context.Context, e event.Event, log *slog.Logger) {
	if emit, ok := ctx.Value(emitterKey{}).(Emitter); ok && emit != nil {
		emit(ctx, e)

		return
	}

	Deliver(ctx, o.sink, e, log)
}

// GuardRefused reports err, a route guard's refusal, as event.AuthzFail
// when it is an authorization denial (authorize.ErrAccessDenied) and the
// request's own context had not ended, naming the caller ctx carries. Any
// other refusal, a caller that has not authenticated or an authorizer that
// could not answer, reports nothing. A request that carries no Emitter is not
// inspected at all, and nil is returned.
//
// err is the consumer's authorizer's or extractor's, so it is walked under the
// library's bounded, recovering walk, the hang-up check included. An err the
// walk gives up on, a cyclic chain, a fan-out of joins or a link whose Unwrap
// or Is method panics, reports no event: its match is not guessed from a
// partial walk. The abort that stopped the walk is returned, one of errwalk's
// own values, unwrapped, and nil when none did.
//
// GuardRefused writes no record of an abort. The guard decides whether one is
// written, because only the guard knows whether its own classification of err
// will meet and report the same abort: a link whose Is method panics only for
// the sentinel asked here is one that classification may never meet, and a
// consumer's guard error handler classifies nothing.
func GuardRefused(ctx context.Context, err error) (abort error) {
	if !Enabled(ctx) {
		return nil
	}

	denied, abort := guardDenied(ctx, err)
	if abort != nil || !denied {
		return abort
	}

	e := event.Event{Name: event.AuthzFail, Outcome: event.OutcomeFailure}
	if p, ok := identity.PrincipalFromContext(ctx); ok && p != nil {
		e.User = p.ID
	}

	Send(ctx, e)

	return nil
}

// guardDenied reports whether err is a denial GuardRefused reports: it matches
// authorize.ErrAccessDenied and is not ctx's own ending. It also returns the
// abort that stopped either walk, nil when none did; denied is false then.
func guardDenied(ctx context.Context, err error) (denied bool, abort error) {
	chain, abort := errwalk.Flatten(err)
	if abort != nil {
		return false, abort
	}

	matched, abort := errwalk.Is(chain, authorize.ErrAccessDenied)
	if abort != nil || !matched {
		return false, abort
	}

	hungUp, abort := hangup.ByCallerWalk(ctx, err)
	if abort != nil || hungUp {
		return false, abort
	}

	return true, nil
}

// factorKey is the context key the first factor a request is judging is
// stored under.
type factorKey struct{}

// WithFactor returns ctx naming kind as the first factor the request is
// judging, so a component below the chain that reports on it, the
// account-lockout policy recording a failed password, can say which factor
// failed without being told by its caller's signature.
func WithFactor(ctx context.Context, kind factor.Kind) context.Context {
	return context.WithValue(ctx, factorKey{}, kind)
}

// FactorOf is the first factor WithFactor named on ctx, and empty when none
// was.
func FactorOf(ctx context.Context) factor.Kind {
	kind, _ := ctx.Value(factorKey{}).(factor.Kind)

	return kind
}

// SessionDigest is the lower-case hexadecimal SHA-256 digest of a session
// identifier, the form event.Event.Session carries, and empty for an empty
// identifier. A session identifier is a high-entropy random credential, so its
// digest names the session without revealing it.
func SessionDigest(id string) string {
	if id == "" {
		return ""
	}

	sum := sha256.Sum256([]byte(id))

	return hex.EncodeToString(sum[:])
}
