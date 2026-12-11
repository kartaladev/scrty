package guardauth

import "context"

// runContextOf answers RunContext. The chain's package installs it once, from
// its init, before any request can reach an adapter; nothing writes it after,
// so reading it needs no lock.
var runContextOf func(exchange any) context.Context

// SetRunContext installs how RunContext reads the context of the run a chain
// made on an exchange. Only the chain's package calls it, once, from its init:
// the exchange's record of its run is not part of its public API, and the
// adapters reach it here, inside the module, instead. A nil f is refused with a
// panic, at init, so a wiring mistake cannot pass for "no run".
func SetRunContext(f func(exchange any) context.Context) {
	if f == nil {
		panic("guardauth: SetRunContext needs a function")
	}

	runContextOf = f
}

// RunContext returns the context of the outermost chain run made on exchange,
// which answers the chain's status lookup (LookupKey) and its logger, and nil
// when no run was made on it or exchange is not one.
//
// An adapter answers a refusal an interceptor made before the route ran after
// the chain's step has returned, by when the exchange's own context has been
// put back to the one the run began on and no longer answers either. It reads
// this instead, so the refusal is classified and reported as the chain would.
func RunContext(exchange any) context.Context {
	if runContextOf == nil {
		return nil
	}

	return runContextOf(exchange)
}

// answerContextOf answers AnswerContext. Like runContextOf, the chain's
// package installs it once, from its init, and nothing writes it after.
var answerContextOf func(exchange any) context.Context

// SetAnswerContext installs how AnswerContext reads the context a refusal of
// an exchange's run is answered on. Only the chain's package calls it, once,
// from its init, for the reason SetRunContext exists. A nil f is refused with
// a panic, at init, so a wiring mistake cannot pass for "not an exchange".
func SetAnswerContext(f func(exchange any) context.Context) {
	if f == nil {
		panic("guardauth: SetAnswerContext needs a function")
	}

	answerContextOf = f
}

// AnswerContext returns the context a refusal of exchange's outermost run is
// answered on, the one the net/http adapter hands its error handler: the
// context the run's step ended with, else the exchange's own when no run has
// returned on it, both without their cancellation or deadline. It carries every
// value the run resolved (the client, the CSP nonce, the chain's logger and
// status lookup), so an adapter answering after the run returned hands its
// consumer what net/http's does. It is nil when exchange is not an exchange of
// the chain's package, a nil one included, and when nothing installed a
// reader.
func AnswerContext(exchange any) context.Context {
	if answerContextOf == nil {
		return nil
	}

	return answerContextOf(exchange)
}
