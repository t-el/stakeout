package review

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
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

func TestFindingIDIgnoresCaseAndSpacing(t *testing.T) {
	a := Finding{File: "a.go", Line: 3, CWE: "cwe-89", Title: "SQL  Injection"}
	b := Finding{File: "a.go", Line: 3, CWE: "CWE-89", Title: "sql injection"}
	if a.ComputeID() != b.ComputeID() {
		t.Errorf("IDs differ: %q vs %q", a.ComputeID(), b.ComputeID())
	}
	if len(a.ComputeID()) != 12 {
		t.Errorf("ID %q should be 12 hex chars", a.ComputeID())
	}
	b.Line = 4
	if a.ComputeID() == b.ComputeID() {
		t.Error("different lines should produce different IDs")
	}
}

func TestParseTypedFields(t *testing.T) {
	in := `{"findings":[{"line":10,"end_line":14,"severity":"high","cwe":"CWE-89","title":"SQLi","description":"d","evidence":"db.Query(\"select \" + id)","fix":"f"},
		{"line":20,"end_line":5,"title":"Backwards range"},{"line":7,"title":"No end line"}]}`
	got, err := Parse(in, "a.go", time.Date(2026, 1, 2, 3, 4, 5, 999, time.FixedZone("x", 3600)))
	if err != nil || len(got) != 3 {
		t.Fatalf("Parse: %v, %d", err, len(got))
	}
	a := got[0]
	if a.Line != 10 || a.EndLine != 14 || a.Evidence != `db.Query("select " + id)` || a.Status != StatusOpen || a.ID != a.ComputeID() {
		t.Errorf("unexpected: %+v", a)
	}
	if !a.CreatedAt.Equal(time.Date(2026, 1, 2, 2, 4, 5, 0, time.UTC)) || a.CreatedAt.Location() != time.UTC {
		t.Errorf("created_at = %v, want UTC truncated to seconds", a.CreatedAt)
	}
	if got[1].EndLine != 20 || got[2].EndLine != 7 {
		t.Errorf("end_line defaults: %d, %d", got[1].EndLine, got[2].EndLine)
	}
}

func TestFindingJSONRoundTripAndLegacy(t *testing.T) {
	f := Finding{File: "a.go", Line: 3, EndLine: 5, Severity: High, Title: "T", CommitSHA: "abc", Provider: "p", Model: "m", ScannerVersion: "1", CreatedAt: time.Unix(100, 0).UTC()}
	f.Normalize()
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"id"`, `"commit_sha"`, `"end_line"`, `"created_at"`, `"status":"open"`, `"scanner_version"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("json missing %s: %s", key, b)
		}
	}
	var back Finding
	if err := json.Unmarshal(b, &back); err != nil || !reflect.DeepEqual(f, back) {
		t.Errorf("round trip: %v\n%+v\n%+v", err, f, back)
	}

	legacy := `{"time":"2026-11-28T21:21:54Z","file":"app.py","line":3,"severity":"high","cwe":"CWE-78","title":"OS command injection","description":"d","fix":"f"}`
	var old Finding
	if err := json.Unmarshal([]byte(legacy), &old); err != nil {
		t.Fatal(err)
	}
	if old.CreatedAt.IsZero() || old.EndLine != 3 || old.Status != StatusOpen || old.ID != old.ComputeID() || old.ID == "" {
		t.Errorf("legacy record not normalized: %+v", old)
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
