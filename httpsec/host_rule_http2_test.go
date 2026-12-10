package httpsec_test

import (
	"bufio"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/kartaladev/scrty/authorize"
	"github.com/kartaladev/scrty/httpsec"
)

// TestHostRule_SelectsWhatTheRouterRoutes pins, end to end, that a rule
// permitting by host never selects a request the router does not route to
// that host. An HTTP/2 request may carry a non-ASCII :authority, which
// net/http hands on as the request's Host; the router compares hosts exactly,
// so "docſ.example" reaches the private application, and the chain must judge
// it as that application, not as the public "docs.example".
//
// The request is written as raw HTTP/2 frames, because net/http's own client
// rewrites a non-ASCII host into its punycode form and so cannot send it.
func TestHostRule_SelectsWhatTheRouterRoutes(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string

		// permit is the host the public rule names; authority the request's.
		permit    string
		authority string
		assert    func(t *testing.T, status int, route string)
	}

	cases := []testCase{
		{
			name:      "the public host is permitted",
			permit:    "docs.example",
			authority: "docs.example",
			assert: func(t *testing.T, status int, route string) {
				assert.Equal(t, http.StatusOK, status)
				assert.Equal(t, "public", route)
			},
		},
		{
			name:      "a long s host routed to the private application needs authentication",
			permit:    "docs.example",
			authority: "docſ.example",
			assert: func(t *testing.T, status int, route string) {
				assert.Equal(t, http.StatusUnauthorized, status)
				assert.Empty(t, route, "no application handler may run for an anonymous request")
			},
		},
		{
			name:      "a Kelvin sign host routed to the private application needs authentication",
			permit:    "dock.example",
			authority: "docK.example",
			assert: func(t *testing.T, status int, route string) {
				assert.Equal(t, http.StatusUnauthorized, status)
				assert.Empty(t, route)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rules := []authorize.Rule[httpsec.Request]{
				{Match: httpsec.RequestWithHost("docs.example"), Require: authorize.PermitAll()},
				{Match: httpsec.AnyRequest(), Require: authorize.Authenticated()},
			}
			if tc.authority == "docK.example" {
				rules[0].Match = httpsec.RequestWithHost("dock.example")
			}

			chain, err := httpsec.New(httpsec.EnableAuthorization(NewMockAuthorizer(gomock.NewController(t)), rules...))
			require.NoError(t, err)

			type served struct {
				status int
				route  string
			}

			done := make(chan served, 1)

			// The router compares hosts exactly, as net/http's ServeMux does.
			mux := http.NewServeMux()
			routed := ""
			mux.HandleFunc(tc.permit+"/", func(w http.ResponseWriter, _ *http.Request) { routed = "public"; w.WriteHeader(http.StatusOK) })
			mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { routed = "private"; w.WriteHeader(http.StatusOK) })

			protected := chain.Middleware()(mux)

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := &statusRecorder{ResponseWriter: w}
				protected.ServeHTTP(rec, r)
				done <- served{status: rec.status, route: routed}
			}))

			var protocols http.Protocols
			protocols.SetHTTP1(true)
			protocols.SetUnencryptedHTTP2(true)
			srv.Config.Protocols = &protocols
			srv.Start()
			t.Cleanup(srv.Close)

			sendHTTP2Get(t, srv.Listener.Addr().String(), tc.authority)

			select {
			case got := <-done:
				tc.assert(t, got.status, got.route)
			case <-time.After(10 * time.Second):
				require.FailNow(t, "the server never served the HTTP/2 request")
			}
		})
	}
}

// statusRecorder records the status a handler wrote, 200 when it wrote none.
type statusRecorder struct {
	http.ResponseWriter

	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}

	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}

	return s.ResponseWriter.Write(b)
}

// sendHTTP2Get opens a prior-knowledge cleartext HTTP/2 connection to addr and
// sends one GET / whose :authority is authority, exactly as given. The
// connection stays open until the test ends, so the server serves the stream.
func sendHTTP2Get(t *testing.T, addr, authority string) {
	t.Helper()

	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// The header block: :method GET, :scheme http and :path / from the HPACK
	// static table (indices 2, 6 and 4), then :authority as a literal without
	// indexing whose name is static index 1, its value raw (no Huffman).
	size := len(authority)
	if size < 0 || size >= 127 {
		t.Fatalf("the :authority literal is %d bytes; its length must fit a 7-bit prefix", size)

		return
	}

	block := []byte{0x82, 0x86, 0x84, 0x01, byte(size)}
	block = append(block, authority...)

	w := bufio.NewWriter(conn)
	_, err = w.WriteString("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	require.NoError(t, err)

	writeFrame(t, w, 0x4, 0x0, 0, nil)   // SETTINGS, empty
	writeFrame(t, w, 0x1, 0x5, 1, block) // HEADERS, END_STREAM | END_HEADERS, stream 1
	require.NoError(t, w.Flush())

	// The server's frames are drained so its writes never block on a full
	// socket buffer while the test waits for the handler.
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
}

// writeFrame writes one HTTP/2 frame header and its payload.
func writeFrame(t *testing.T, w *bufio.Writer, kind, flags byte, stream uint32, payload []byte) {
	t.Helper()

	var header [9]byte

	n := len(payload)
	if n < 0 || n > 1<<14 {
		t.Fatalf("a %d-byte payload does not fit the default maximum frame size", n)

		return
	}

	var length [4]byte

	binary.BigEndian.PutUint32(length[:], uint32(n))
	copy(header[:3], length[1:])
	header[3], header[4] = kind, flags
	binary.BigEndian.PutUint32(header[5:], stream&0x7fffffff)

	_, err := w.Write(header[:])
	require.NoError(t, err)
	_, err = w.Write(payload)
	require.NoError(t, err)
}
