package httpsec

// RequestMatcher reports whether a Request is one a rule, or another matcher,
// applies to. It is a plain function, so a consumer writes its own predicate
// as a function literal and converts it, and it is assignable to the Match
// field of authorize.Rule[Request] without a wrapper.
//
// The constructors and combinators in this package panic with an error
// wrapping ErrConfig when they are given a wiring mistake, such as a nil
// matcher or an invalid argument. They do so when the matcher is built, at
// startup, and never later when a request is matched. A matcher that was
// built is safe to call concurrently provided the predicates it was built
// from are.
//
// The matchers in this package read only the request's method, path, host,
// scheme and headers. A consumer predicate that reads the body makes the
// request buffer it, and a predicate that panics propagates that panic: the
// combinators add no recovery.
type RequestMatcher func(r Request) bool

// AnyRequest returns a matcher that accepts every request. It is the match of
// a trailing catch-all rule, such as one that permits whatever no earlier rule
// covered.
func AnyRequest() RequestMatcher { return func(Request) bool { return true } }

// And returns a matcher that accepts a request when both m and other do.
// It evaluates m first and does not call other when m refuses, so the order
// is observable to a predicate with side effects.
//
// And panics with an error wrapping ErrConfig when m or other is nil. The
// operands are captured: reassigning a variable that held one afterwards does
// not change the returned matcher.
func (m RequestMatcher) And(other RequestMatcher) RequestMatcher {
	if m == nil || other == nil {
		panic(newConfigError("RequestMatcher.And was given a nil matcher, as receiver or operand; supply both"))
	}

	return func(r Request) bool { return m(r) && other(r) }
}

// Or returns a matcher that accepts a request when m or other does.
// It evaluates m first and does not call other when m accepts, so the order
// is observable to a predicate with side effects.
//
// Or panics with an error wrapping ErrConfig when m or other is nil. The
// operands are captured: reassigning a variable that held one afterwards does
// not change the returned matcher.
func (m RequestMatcher) Or(other RequestMatcher) RequestMatcher {
	if m == nil || other == nil {
		panic(newConfigError("RequestMatcher.Or was given a nil matcher, as receiver or operand; supply both"))
	}

	return func(r Request) bool { return m(r) || other(r) }
}

// Not returns a matcher that accepts exactly the requests m refuses.
//
// Not panics with an error wrapping ErrConfig when m is nil.
func (m RequestMatcher) Not() RequestMatcher {
	if m == nil {
		panic(newConfigError("RequestMatcher.Not was given a nil matcher as receiver; supply one"))
	}

	return func(r Request) bool { return !m(r) }
}
