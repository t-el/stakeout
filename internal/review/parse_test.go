package review

import (
	"errors"
	"testing"
	"time"
)

var now = time.Unix(0, 0)

func TestParseVariants(t *testing.T) {
	obj := `{"findings":[{"file":"model-said-other.go","line":12,"severity":"High","cwe":"89","title":"SQL injection","description":"d","fix":"f"}]}`
	tests := []struct {
		name, in string
		n        int
	}{
		{"plain object", obj, 1},
		{"fenced", "```json\n" + obj + "\n```", 1},
		{"prose around", "Sure! Here is the review:\n" + obj + "\nHope that helps {not json}", 1},
		{"bare array", `[{"title":"XSS","severity":"low"}]`, 1},
		{"empty findings", `{"findings":[]}`, 0},
		{"null findings", `{"findings":null}`, 0},
		{"bom", "\ufeff" + obj, 1},
		{"skips entries without title", `{"findings":[{"severity":"high"},{"title":"ok"}]}`, 1},
		{"leading junk braces", `{oops} ` + obj, 1},
	}
	for _, tt := range tests {
		got, err := Parse(tt.in, "a.go", now)
		if err != nil {
			t.Errorf("%s: %v", tt.name, err)
			continue
		}
		if len(got) != tt.n {
			t.Errorf("%s: got %d findings, want %d", tt.name, len(got), tt.n)
		}
	}
}

func TestParseNormalizesFields(t *testing.T) {
	in := `{"findings":[{"file":"x","line":"42-50","severity":"MODERATE","cwe":"cwe_79","title":" Reflected  XSS ","description":" d ","fix":" f "},
		{"line":-3,"severity":"banana","cwe":"n/a","title":"Weird"}]}`
	got, err := Parse(in, "web/app.js", now)
	if err != nil || len(got) != 2 {
		t.Fatalf("Parse: %v, %d findings", err, len(got))
	}
	a := got[0]
	if a.File != "web/app.js" || a.Line != 42 || a.Severity != Medium || a.CWE != "CWE-79" || a.Title != "Reflected  XSS" || a.Description != "d" || a.Fix != "f" {
		t.Errorf("unexpected normalization: %+v", a)
	}
	b := got[1]
	if b.Line != 0 || b.Severity != Medium || b.CWE != "" {
		t.Errorf("unexpected defaults: %+v", b)
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"", "I found no problems.", `{"summary":"fine"}`, `{"findings":[`} {
		if _, err := Parse(in, "a.go", now); !errors.Is(err, ErrNoJSON) {
			t.Errorf("Parse(%q) error = %v, want ErrNoJSON", in, err)
		}
	}
}

func TestFindingKeyIgnoresCaseAndSpacing(t *testing.T) {
	a := Finding{File: "a.go", Line: 3, CWE: "cwe-89", Title: "SQL  Injection"}
	b := Finding{File: "a.go", Line: 3, CWE: "CWE-89", Title: "sql injection"}
	if a.Key() != b.Key() {
		t.Errorf("keys differ: %q vs %q", a.Key(), b.Key())
	}
	b.Line = 4
	if a.Key() == b.Key() {
		t.Error("different lines should produce different keys")
	}
}

func TestSeverityJSONRoundTrip(t *testing.T) {
	var s Severity
	if err := s.UnmarshalText([]byte("Critical")); err != nil || s != Critical {
		t.Fatalf("got %v, %v", s, err)
	}
	if err := s.UnmarshalText([]byte("nope")); err == nil {
		t.Error("expected error for unknown severity")
	}
}
