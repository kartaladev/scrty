package adminfix_test

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kartaladev/scrty/test/internal/adminfix"
)

// TestRecordLog checks that RecordLog keeps a record with the attributes and
// groups of the logger that wrote it, as slog.Handler requires: attributes
// added before a group stay outside it, attributes added after it go inside,
// and groups nest. slog's own JSONHandler is the oracle.
func TestRecordLog(t *testing.T) {
	t.Parallel()

	type testCase struct {
		name string
		// build derives the logger the case writes through from h.
		build func(h slog.Handler) *slog.Logger
	}

	cases := []testCase{
		{
			name:  "record attributes only",
			build: slog.New,
		},
		{
			name: "attributes added before a group stay outside it",
			build: func(h slog.Handler) *slog.Logger {
				return slog.New(h).With("before", 1).WithGroup("g")
			},
		},
		{
			name: "attributes added after a group go inside it",
			build: func(h slog.Handler) *slog.Logger {
				return slog.New(h).With("before", 1).WithGroup("g").With("inside", 2)
			},
		},
		{
			name: "nested groups nest",
			build: func(h slog.Handler) *slog.Logger {
				return slog.New(h).WithGroup("outer").With("a", 1).WithGroup("inner").With("b", 2)
			},
		},
		{
			name: "an empty group name changes nothing",
			build: func(h slog.Handler) *slog.Logger {
				return slog.New(h).WithGroup("").With("a", 1)
			},
		},
	}

	// noTime drops the time, which the two handlers stamp at different
	// moments.
	noTime := &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			return slog.Attr{}
		}

		return a
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			log := adminfix.NewRecordLog()
			tc.build(log).Info("message", "rec", "value")

			var want bytes.Buffer
			tc.build(slog.NewJSONHandler(&want, noTime)).Info("message", "rec", "value")

			// Invariant: the kept record, written through a bare JSONHandler,
			// reads as slog's own handler wrote it through the same logger.
			records := log.Records()
			require.Len(t, records, 1)

			var got bytes.Buffer
			require.NoError(t, slog.NewJSONHandler(&got, noTime).Handle(t.Context(), records[0]))
			assert.JSONEq(t, want.String(), got.String())
		})
	}
}
