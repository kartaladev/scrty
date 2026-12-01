package httpsec

// AcceptedBuiltIn reports whether a request in method to path is one that eps,
// a chain's endpoint inventory, answers: the built-in half of what a confined
// session reference is accepted on (WithSessionBearerRequests).
func AcceptedBuiltIn(eps []Endpoint, method, path string) bool {
	return newAcceptedRequests(eps).match(method, path)
}

// AcceptedBuiltInMatcher is AcceptedBuiltIn with the set built once, as the
// chain builds it, so a test can measure matching alone.
func AcceptedBuiltInMatcher(eps []Endpoint) func(method, path string) bool {
	return newAcceptedRequests(eps).match
}

// FirstSegment is the path segment a confinement refusal is logged with.
func FirstSegment(path string) string { return firstSegment(path) }
