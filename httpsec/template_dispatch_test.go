package httpsec

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// templateOutcome is what one request through a chain with the test built-in
// produced: the response, the calls the built-in recorded, and whether the
// consumer's handler ran.
type templateOutcome struct {
	status   int
	calls    []templateCall
	consumer bool
}

// serveTemplate builds a chain over f, declaring eps, with opts, and serves
// one request to it. Its six parameters are spelled out one per line because
// the test files that call it share it as it stands.
func serveTemplate(
	t *testing.T,
	f *templateTestFeature,
	eps []Endpoint,
	opts []Option,
	method string,
	target string,
) templateOutcome {
	t.Helper()

	c, err := New(append([]Option{withTestFeature(OrderFormLogin, f, eps...)}, opts...)...)
	require.NoError(t, err)

	var out templateOutcome

	h := c.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		out.consumer = true

		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), method, target, nil))

	out.status = rec.Code
	out.calls = f.recorded()

	return out
}

// answeredWith asserts the built-in, not the consumer, answered the request
// once, as operation id with values.
func answeredWith(id string, values ...string) func(t *testing.T, got templateOutcome) {
	return func(t *testing.T, got templateOutcome) {
		t.Helper()
		assert.Equal(t, http.StatusNoContent, got.status)
		assert.False(t, got.consumer, "the consumer's handler ran")
		assert.Equal(t, []templateCall{{operationID: id, values: values}}, got.calls)
	}
}

// passedThrough asserts the built-in did not answer and the consumer did.
func passedThrough(t *testing.T, got templateOutcome) {
	t.Helper()
	assert.Equal(t, http.StatusOK, got.status)
	assert.True(t, got.consumer, "the consumer's handler did not run")
	assert.Empty(t, got.calls, "the built-in answered")
}

// refusedBadRequest asserts a 400 that neither the built-in nor the consumer
// answered.
func refusedBadRequest(t *testing.T, got templateOutcome) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, got.status)
	assert.False(t, got.consumer, "the consumer's handler ran")
	assert.Empty(t, got.calls, "the built-in answered")
}

// TestTemplateEndpointDispatch drives requests through a chain whose only
// built-in declares template endpoints, and pins which requests the built-in
// answers, which it refuses and which pass through to the consumer.
func TestTemplateEndpointDispatch(t *testing.T) {
	t.Parallel()

	const id = "scrty.test.archive"

	archive := []Endpoint{templateEndpoint(id, archiveTemplate)}

	type testCase struct {
		name   string
		eps    []Endpoint
		opts   []Option
		handle templateHandler
		method string
		target string
		assert func(t *testing.T, got templateOutcome)
	}

	cases := []testCase{
		{name: "nested operation answers", eps: archive, method: http.MethodPost, target: "/things/42/archive",
			assert: answeredWith(id, "42")},
		{name: "deeper path", eps: archive, method: http.MethodPost, target: "/things/42/archive/now",
			assert: passedThrough},
		{name: "shallower path", eps: archive, method: http.MethodPost, target: "/things/archive",
			assert: passedThrough},
		{name: "another method passes through", eps: archive, method: http.MethodGet, target: "/things/42/archive",
			assert: passedThrough},
		{name: "under a base path", eps: archive, opts: []Option{WithBasePath("/auth")},
			method: http.MethodPost, target: "/auth/things/42/archive", assert: answeredWith(id, "42")},
		{name: "outside the base path", eps: archive, opts: []Option{WithBasePath("/auth")},
			method: http.MethodPost, target: "/things/42/archive", assert: passedThrough},
		{name: "base path repeating a template literal answers once", eps: archive,
			opts: []Option{WithBasePath("/things")}, method: http.MethodPost, target: "/things/things/42/archive",
			assert: answeredWith(id, "42")},
		{name: "base path repeating a template literal, path without the base", eps: archive,
			opts: []Option{WithBasePath("/things")}, method: http.MethodPost, target: "/things/42/archive",
			assert: passedThrough},
		{name: "encoded slash inside a value", eps: archive, method: http.MethodPost, target: "/things/a%2Fb/archive",
			assert: refusedBadRequest},
		{name: "lower-case encoded slash inside a value", eps: archive, method: http.MethodPost,
			target: "/things/a%2fb/archive", assert: refusedBadRequest},
		{name: "encoded other character", eps: archive, method: http.MethodPost, target: "/things/a%20b/archive",
			assert: answeredWith(id, "a b")},
		{name: "encoded percent decoded once", eps: archive, method: http.MethodPost, target: "/things/%2525/archive",
			assert: answeredWith(id, "%25")},
		{
			name: "the matching operation of several answers",
			eps: []Endpoint{
				templateEndpoint(id, archiveTemplate),
				templateEndpoint("scrty.test.restore", "/things/{id}/restore"),
			},
			method: http.MethodPost, target: "/things/7/restore", assert: answeredWith("scrty.test.restore", "7"),
		},
		{
			name: "the first of several answers",
			eps: []Endpoint{
				templateEndpoint(id, archiveTemplate),
				templateEndpoint("scrty.test.restore", "/things/{id}/restore"),
			},
			method: http.MethodPost, target: "/things/7/archive", assert: answeredWith(id, "7"),
		},
		{
			name: "the handler is handed the values and answers",
			eps:  archive,
			handle: func(ex *Exchange, operationID string, values []string) error {
				if operationID != id || len(values) != 1 || values[0] != "42" {
					return ErrMalformedRequest
				}

				ex.Writer.WriteHeader(http.StatusAccepted)

				return nil
			},
			method: http.MethodPost, target: "/things/42/archive",
			assert: func(t *testing.T, got templateOutcome) {
				t.Helper()
				assert.Equal(t, http.StatusAccepted, got.status)
				assert.False(t, got.consumer, "the consumer's handler ran")
				assert.Equal(t, []templateCall{{operationID: id, values: []string{"42"}}}, got.calls)
			},
		},
		{
			name: "the handler's refusal is answered",
			eps:  archive,
			handle: func(*Exchange, string, []string) error {
				return ErrMalformedRequest
			},
			method: http.MethodPost, target: "/things/42/archive",
			assert: func(t *testing.T, got templateOutcome) {
				t.Helper()
				assert.Equal(t, http.StatusBadRequest, got.status)
				assert.False(t, got.consumer, "the consumer's handler ran")
				assert.Len(t, got.calls, 1)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := &templateTestFeature{handle: tc.handle}
			tc.assert(t, serveTemplate(t, f, tc.eps, tc.opts, tc.method, tc.target))
		})
	}
}
