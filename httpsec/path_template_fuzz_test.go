package httpsec

import (
	"errors"
	"strings"
	"testing"
)

// FuzzTemplateMatch fuzzes the template matcher and the backstop built on the
// same walk, both of which read a hostile request path before anything else
// judges it. Whatever the template and the path, neither panics; the
// allocation-free form agrees with the full one; a refusal wraps
// ErrMalformedRequest and is never reported as a match; and a matched value is
// one segment: it holds no "/" and is not a dot segment.
func FuzzTemplateMatch(f *testing.F) {
	templates := []string{archiveTemplate, "/u/{a}/r/{b}/p", "/things/{id}", "/kinds/{id}/p"}

	for _, tc := range templateMatchCases() {
		f.Add(tc.tmpl, tc.path)
	}

	for _, p := range []string{
		"/things/x%2Farchive/", "/things/%25%2Farchive", "/THINGS/x%2Farchive", "/U/1/R/2%2FP",
		"/%E2%84%AAinds/x%2Fp", "/things/x\"%2Farchive", "/things/x\xc3\xa9%2Farchive", "/things/%2E%2E/archive/",
		"/things/%2e./archive", "/things/x%2F%61rchive", "/%74hings/42/archive", "/things/x%2Farchive//",
	} {
		for _, tmpl := range templates {
			f.Add(tmpl, p)
		}
	}

	f.Fuzz(func(t *testing.T, tmpl, path string) {
		values, ok, err := templateMatch(tmpl, path)

		if got := templateMatches(tmpl, path); got != (ok && err == nil) {
			t.Fatalf("templateMatches = %t, templateMatch = (%t, %v)", got, ok, err)
		}

		if err != nil {
			if !errors.Is(err, ErrMalformedRequest) {
				t.Fatalf("refusal %v does not wrap ErrMalformedRequest", err)
			}

			if ok || values != nil {
				t.Fatalf("a refused path is reported as a match with %q", values)
			}
		}

		if ok {
			want := 0
			for seg := range strings.SplitSeq(tmpl, "/") {
				if isTemplateParam(seg) {
					want++
				}
			}

			if len(values) != want {
				t.Fatalf("%d values for a template of %d parameters", len(values), want)
			}

			for _, v := range values {
				if strings.Contains(v, "/") || v == "." || v == ".." {
					t.Fatalf("matched value %q is not one segment's value", v)
				}
			}
		}

		for _, foldCase := range []bool{false, true} {
			err := refuseTemplateLookalike([]string{tmpl}, path, foldCase)
			if err != nil && !errors.Is(err, ErrMalformedRequest) {
				t.Fatalf("backstop refusal %v (case folded %t) does not wrap ErrMalformedRequest", err, foldCase)
			}
		}
	})
}
