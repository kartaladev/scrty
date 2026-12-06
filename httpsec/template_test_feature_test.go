package httpsec

import (
	"net/http"
	"sync"
)

// templateCall is one request the test built-in answered: the operation it
// was declared as and the parameter values read from the path, in path order.
type templateCall struct {
	operationID string
	values      []string
}

// templateTestFeature is a built-in stand-in that declares template
// endpoints, so the template kind can be driven end to end before any real
// built-in uses it. It exists only in test files and never ships.
type templateTestFeature struct {
	declared []endpointPath
	eps      []Endpoint

	// handle, when set, answers a dispatched request. Dispatch through the
	// template matcher reads it once the matcher exists.
	handle func(ex *Exchange, operationID string, values []string) error

	mu    sync.Mutex
	calls []templateCall
}

func (f *templateTestFeature) Intercept(ex *Exchange, next Next) error { return next(ex) }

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
	return declare("EnableTemplateTest", "WithTemplateTestPath", id, path, MatchTemplate,
		OtherMethodsPassThrough, RequiresNothing, http.MethodPost)
}

// withTestEndpoints registers a test-only built-in declaring eps, at the
// slot of the form login. Each entry's path is a declared path, resolved
// under the base path like a built-in's.
func withTestEndpoints(eps ...Endpoint) Option {
	return withTestFeature(&templateTestFeature{}, eps...)
}

// withTestFeature registers f declaring eps, so a test keeps the feature to
// read what it recorded.
func withTestFeature(f *templateTestFeature, eps ...Endpoint) Option {
	return func(c *config) error {
		f.eps = append(f.eps, eps...)
		for _, e := range eps {
			var p endpointPath
			p.give("WithTemplateTestPath", e.Path)
			f.declared = append(f.declared, p)
		}

		// The base path is refused on a chain that enables no built-in endpoint,
		// so the test built-in counts itself as one that answers a path, under
		// an Enable name endpointAnswering already classifies as such.
		c.enable("EnableFormLogin", func() error { return nil })
		c.register(f, OrderFormLogin)

		return nil
	}
}
