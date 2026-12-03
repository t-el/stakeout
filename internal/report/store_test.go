package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/t-el/stakeout/internal/review"
)

func finding(file string, line int, sev review.Severity, title string) review.Finding {
	f := review.Finding{File: file, Line: line, Severity: sev, CWE: "CWE-89", Title: title, Description: "d",
		Evidence: "code", CreatedAt: time.Unix(1000, 0).UTC()}
	f.Normalize()
	return f
}

func TestWriterDedupeAndPersistence(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := finding("a.go", 3, review.High, "SQLi")
	if isNew, err := w.Add(a); err != nil || !isNew {
		t.Fatalf("first Add = %v, %v", isNew, err)
	}
	if isNew, _ := w.Add(a); isNew {
		t.Error("duplicate should not be added")
	}
	w.Close()

	w, err = Open(dir) // restart: duplicates are detected from disk
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if isNew, _ := w.Add(a); isNew {
		t.Error("duplicate across restarts should not be added")
	}
	if isNew, _ := w.Add(finding("b.go", 1, review.Low, "XSS")); !isNew {
		t.Error("distinct finding should be added")
	}
	got, err := Load(dir)
	if err != nil || len(got) != 2 || got[0].ID != a.ID || got[0].Evidence != "code" {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	md, _ := os.ReadFile(filepath.Join(dir, MarkdownFile))
	if !strings.Contains(string(md), a.ID) || !strings.Contains(string(md), "code") {
		t.Errorf("markdown missing id or evidence:\n%s", md)
	}
}

func TestLoadLegacyRecords(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"time":"2026-11-28T21:21:54Z","file":"app.py","line":3,"severity":"high","cwe":"CWE-78","title":"OS command injection","description":"d","fix":"f"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, JSONLFile), []byte(legacy+legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dir)
	if err != nil || len(got) != 1 {
		t.Fatalf("Load = %+v, %v (duplicates must collapse)", got, err)
	}
	if got[0].ID == "" || got[0].Status != review.StatusOpen || got[0].EndLine != 3 || got[0].CreatedAt.IsZero() {
		t.Errorf("legacy record not upgraded: %+v", got[0])
	}
	w, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	same := got[0]
	same.ID = ""
	if isNew, _ := w.Add(same); isNew {
		t.Error("re-detecting a legacy finding must dedupe against it")
	}
}

func TestDismissReopenAndStats(t *testing.T) {
	dir := t.TempDir()
	w, _ := Open(dir)
	a, b, c := finding("a.go", 1, review.High, "A"), finding("b.go", 2, review.High, "B"), finding("c.go", 3, review.Low, "C")
	for _, f := range []review.Finding{a, b, c} {
		w.Add(f)
	}
	w.Close()

	d, err := Dismiss(dir, a.ID[:6], " false positive ")
	if err != nil || d.Status != review.StatusDismissed || d.DismissReason != "false positive" || d.DismissedAt == nil {
		t.Fatalf("Dismiss = %+v, %v", d, err)
	}
	got, _ := Load(dir)
	if got[0].Status != review.StatusDismissed || got[0].DismissReason != "false positive" || got[1].Status != review.StatusOpen {
		t.Errorf("dismissal not applied on read: %+v", got)
	}
	st := ComputeStats(got)
	if st.Total != 3 || st.Dismissed != 1 || st.Open != 2 || st.DismissalRate != 33.3 {
		t.Errorf("stats = %+v", st)
	}
	if h := st.BySeverity["high"]; h.Total != 2 || h.Open != 1 || h.Dismissed != 1 {
		t.Errorf("high = %+v", h)
	}

	if _, err := Reopen(dir, a.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = Load(dir)
	if got[0].Status != review.StatusOpen || got[0].DismissedAt != nil || ComputeStats(got).Dismissed != 0 {
		t.Errorf("reopen failed: %+v", got[0])
	}
	// The findings file is append-only: dismissals never rewrite it.
	if lines := strings.Count(string(mustRead(t, filepath.Join(dir, JSONLFile))), "\n"); lines != 3 {
		t.Errorf("findings.jsonl has %d lines, want 3", lines)
	}
}

func TestResolveErrors(t *testing.T) {
	fs := []review.Finding{{ID: "abcd1234"}, {ID: "abcd9999"}, {ID: "ffff0000"}}
	if f, err := Resolve(fs, "FFFF"); err != nil || f.ID != "ffff0000" {
		t.Errorf("unique prefix: %v %v", f, err)
	}
	if _, err := Resolve(fs, "abcd"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Errorf("ambiguous: %v", err)
	}
	if _, err := Resolve(fs, "zzzz"); err == nil {
		t.Error("unknown id should fail")
	}
	if _, err := Resolve(fs, "ab"); err == nil {
		t.Error("prefix shorter than 4 characters should not match")
	}
	if _, err := Dismiss(t.TempDir(), "abcd", ""); err == nil {
		t.Error("dismissing in an empty store should fail")
	}
}

func TestStatsEmpty(t *testing.T) {
	st := ComputeStats(nil)
	if st.Total != 0 || st.DismissalRate != 0 || st.BySeverity == nil {
		t.Errorf("empty stats = %+v", st)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
