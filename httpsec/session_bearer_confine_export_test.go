package httpsec

import "net/url"

// AcceptedBuiltIn reports whether a request in method to path is one that eps,
// a chain's endpoint inventory, answers: the built-in half of what a confined
// session reference is accepted on (WithSessionBearerRequests).
//
// The path is the decoded path; its escaped form is taken to be the same
// path escaped by net/url, which AcceptedBuiltInEscaped replaces with the form
// a test gives.
func AcceptedBuiltIn(eps []Endpoint, method, path string) bool {
	return newAcceptedRequests(eps).match(method, path, (&url.URL{Path: path}).EscapedPath())
}

// AcceptedBuiltInEscaped is AcceptedBuiltIn for a request whose escaped path
// (Request.EscapedPath) is given as sent, so a template endpoint is matched
// against it.
func AcceptedBuiltInEscaped(eps []Endpoint, method, path, escaped string) bool {
	return newAcceptedRequests(eps).match(method, path, escaped)
}

// WithTemplateTestEndpoint declares a template endpoint at path on the
// test-only built-in, answering methods and passing every other method
// through. The built-in sits after the session-reference authenticator
// (OrderSessionRenewal), as the built-ins a session reference is presented to
// do, so a confined reference is judged before the endpoint answers.
func WithTemplateTestEndpoint(id, path string, methods ...string) Option {
	f := &templateTestFeature{}
	e := declare("EnableTemplateTest", "WithTemplateTestPath", id, path, MatchTemplate,
		OtherMethodsPassThrough, RequiresNothing, methods...)

	return func(c *config) error {
		f.eps = append(f.eps, e)

		var p endpointPath
		p.give("WithTemplateTestPath", e.Path)
		f.declared = append(f.declared, p)

		c.enable("EnableFormLogin", func() error { return nil })
		c.register(f, OrderSessionRenewal)

		return nil
	}
}

// AcceptedBuiltInMatcher is AcceptedBuiltIn with the set built once, as the
// chain builds it, so a test can measure matching alone.
func AcceptedBuiltInMatcher(eps []Endpoint) func(method, path, escaped string) bool {
	return newAcceptedRequests(eps).match
}

// FirstSegment is the path segment a confinement refusal is logged with.
func FirstSegment(path string) string { return firstSegment(path) }
