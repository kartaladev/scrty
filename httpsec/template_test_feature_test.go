package httpsec

import (
	"net/http"
	"slices"
	"sync"
)

// templateCall is one request the test built-in answered: the operation it
// was declared as and the parameter values read from the path, in path order.
type templateCall struct {
	operationID string
	values      []string
}

// templateHandler answers a request the test built-in matched, given the
// operation it was declared as and the parameter values read from the path.
type templateHandler func(ex *Exchange, operationID string, values []string) error

// templateTestFeature is a built-in stand-in that declares template
// endpoints, so the template kind can be driven end to end before any real
// built-in uses it. It exists only in test files and never ships. It is a
// hand-written stateful fake, not a generated mock: it drives dispatch end to
// end, and an expectation mock cannot express the matching.
type templateTestFeature struct {
	declared []endpointPath
	eps      []Endpoint

	// handle, when set, answers a dispatched request after it is recorded;
	// unset, the request is answered 204.
	handle templateHandler

	mu    sync.Mutex
	calls []templateCall
}

// Intercept dispatches the request through templateMatch, the way a built-in
// on a template endpoint does: each template entry is matched at its declared,
// base-resolved path against the escaped request path.
//
// A declared method on a matching path is recorded and answered. A value that
// decodes to a slash is refused on a declared method, and on any method when
// other methods are refused, since the request is malformed whatever its
// method. Another method on a matching path is refused 405 under
// OtherMethodsRefused and passes through otherwise. An entry requiring
// authentication refuses a request with none. Everything else passes through.
func (f *templateTestFeature) Intercept(ex *Exchange, next Next) error {
	method, escaped := ex.Request.Method(), ex.Request.EscapedPath()

	for i, e := range f.eps {
		if e.Match != MatchTemplate {
			continue
		}

		values, ok, err := templateMatch(f.declared[i].at(), escaped)
		declared := slices.Contains(e.Methods, method)

		switch {
		case err != nil && (declared || e.OtherMethods == OtherMethodsRefused):
			return err
		case err != nil, !ok:
			continue
		case !declared && e.OtherMethods == OtherMethodsRefused:
			ex.Writer.WriteHeader(http.StatusMethodNotAllowed)

			return nil
		case !declared:
			continue
		case e.Requires == RequiresAuthentication && ex.Authentication == nil:
			return ErrAuthenticationRequired
		}

		f.record(e.OperationID, values)

		if f.handle != nil {
			return f.handle(ex, e.OperationID, values)
		}

		ex.Writer.WriteHeader(http.StatusNoContent)

		return nil
	}

	return next(ex)
}

// record notes one answered request.
func (f *templateTestFeature) record(operationID string, values []string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.calls = append(f.calls, templateCall{operationID: operationID, values: append([]string(nil), values...)})
}

// recorded returns a copy of the calls so far.
func (f *templateTestFeature) recorded() []templateCall {
	f.mu.Lock()
	defer f.mu.Unlock()

	return append([]templateCall(nil), f.calls...)
}

// resolvePaths places every declared path under base, as a built-in does.
func (f *templateTestFeature) resolvePaths(base string) {
	for i := range f.declared {
		f.declared[i].resolve(base)
	}
}

// endpoints returns the declared entries with each path as declared, resolved
// under the base path when resolvePaths has run.
func (f *templateTestFeature) endpoints() []Endpoint {
	out := make([]Endpoint, len(f.eps))
	for i, e := range f.eps {
		e.Path = f.declared[i].at()
		out[i] = e
	}

	return out
}

// templateEndpoint is a complete test entry at path, answering POST.
func templateEndpoint(id, path string) Endpoint {
	return declare(testFeature, testSetting, id, path, MatchTemplate,
		OtherMethodsPassThrough, RequiresNothing, http.MethodPost)
}

// withTestEndpoints registers a test-only built-in declaring eps, at the
// slot of the form login. Each entry's path is a declared path, resolved
// under the base path like a built-in's.
func withTestEndpoints(eps ...Endpoint) Option {
	return withTestFeature(OrderFormLogin, &templateTestFeature{}, eps...)
}

// withTestFeature registers f at order, declaring eps, so a test keeps the
// feature to read what it recorded.
func withTestFeature(order Order, f *templateTestFeature, eps ...Endpoint) Option {
	return func(c *config) error {
		f.eps = append(f.eps, eps...)
		for _, e := range eps {
			var p endpointPath
			p.give(testSetting, e.Path)
			f.declared = append(f.declared, p)
		}

		// The base path is refused on a chain that enables no built-in endpoint,
		// so the test built-in counts itself as one that answers a path, under
		// an Enable name endpointAnswering already classifies as such.
		c.enable("EnableFormLogin", func() error { return nil })
		c.register(f, order)

		return nil
	}
}
