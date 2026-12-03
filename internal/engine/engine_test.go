package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/t-el/stakeout/internal/config"
	"github.com/t-el/stakeout/internal/provider"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/review"
)

func TestUnifiedDiff(t *testing.T) {
	old := "a\nb\nc\nd\ne\nf\ng\nh\n"
	cur := "a\nb\nc\nd\nE\nf\ng\nh\n"
	d := unifiedDiff("pkg/x.go", old, cur)
	for _, want := range []string{"--- a/pkg/x.go", "+++ b/pkg/x.go", "-e", "+E", "@@"} {
		if !strings.Contains(d, want) {
			t.Errorf("diff missing %q:\n%s", want, d)
		}
	}
	if unifiedDiff("x", old, old) != "" {
		t.Error("identical content must produce an empty diff")
	}
}

type fakeProvider struct {
	mu      sync.Mutex
	replies []string
	prompts []string
}

func (f *fakeProvider) Name() string  { return "fake" }
func (f *fakeProvider) Model() string { return "fake-1" }
func (f *fakeProvider) Complete(_ context.Context, _, user string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompts = append(f.prompts, user)
	return f.replies[min(len(f.prompts)-1, len(f.replies)-1)], nil
}

func newTestEngine(t *testing.T, root string, prov provider.Provider) (*Engine, string) {
	t.Helper()
	cfg := config.Default()
	cfg.Model, cfg.APIKey, cfg.DebounceMS = "m", "k", 0
	rep, err := report.Open(cfg.ReportPath(root))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rep.Close() })
	e, err := New(root, cfg, prov, rep, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.Version = "9.9.9"
	return e, cfg.ReportPath(root)
}

// handlerSrc is padded so a one-line edit yields a diff smaller than the file.
var handlerSrc = "package api\n\nfunc RequireAuth() {}\n\n" + strings.Repeat("// filler\n", 40) + "func deleteUser(id string) {\n\tdb.Exec(\"DELETE \" + id)\n}\n"

func TestReviewStampsFindingsAndAddsCallerContext(t *testing.T) {
	root := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("handler.go", handlerSrc)
	write("routes.go", "package api\n\nfunc wire() { RequireAuth(); deleteUser(\"1\") }\n")
	run("init", "-q")
	run("add", ".")
	run("commit", "-q", "-m", "init")

	reply := `{"findings":[{"line":46,"end_line":46,"severity":"high","cwe":"CWE-89","title":"SQL injection","description":"d","evidence":"db.Exec(\"DELETE \" + id)","fix":"f"}]}`
	prov := &fakeProvider{replies: []string{reply, `{"findings":[]}`}}
	e, dir := newTestEngine(t, root, prov)
	abs := filepath.Join(root, "handler.go")

	got, err := e.reviewFile(context.Background(), abs)
	if err != nil || len(got) != 1 {
		t.Fatalf("first review = %v, %v", got, err)
	}
	f := got[0]
	if !strings.Contains(prov.prompts[0], "Mode: full file") || strings.Contains(prov.prompts[0], "Callers & Authorization") {
		t.Errorf("first sight must be a full-file review without caller context:\n%s", prov.prompts[0])
	}
	if f.ScannerVersion != "9.9.9" || f.Provider != "fake" || f.Model != "fake-1" || len(f.CommitSHA) != 40 || f.Status != review.StatusOpen || f.ID == "" || f.Evidence == "" {
		t.Errorf("finding not stamped: %+v", f)
	}

	write("handler.go", strings.Replace(handlerSrc, `"DELETE " + id`, `"DELETE FROM u WHERE id=" + id`, 1))
	if _, err := e.reviewFile(context.Background(), abs); err != nil {
		t.Fatal(err)
	}
	second := prov.prompts[1]
	for _, want := range []string{"unified diff", "Callers & Authorization Context", "Callers of deleteUser", "routes.go:3", "RequireAuth"} {
		if !strings.Contains(second, want) {
			t.Errorf("diff prompt missing %q:\n%s", want, second)
		}
	}

	stored, err := report.Load(dir)
	if err != nil || len(stored) != 1 || stored[0].ID != f.ID {
		t.Errorf("stored = %+v, %v", stored, err)
	}
}

func TestAuditFileGuardsPathsAndReusesDismissals(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte(handlerSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	reply := `{"findings":[{"line":46,"severity":"high","cwe":"89","title":"SQL injection"}]}`
	e, dir := newTestEngine(t, root, &fakeProvider{replies: []string{reply}})

	for _, bad := range []string{"../a.go", "/etc/passwd", "missing.go", ".stakeout.yaml", "README.md"} {
		if _, err := e.AuditFile(context.Background(), bad); err == nil {
			t.Errorf("AuditFile(%q) should fail", bad)
		}
	}
	got, err := e.AuditFile(context.Background(), "a.go")
	if err != nil || len(got) != 1 || got[0].Status != review.StatusOpen {
		t.Fatalf("audit = %+v, %v", got, err)
	}
	if _, err := report.Dismiss(dir, got[0].ID, "false positive"); err != nil {
		t.Fatal(err)
	}
	again, err := e.AuditFile(context.Background(), "a.go")
	if err != nil || len(again) != 1 || again[0].Status != review.StatusDismissed || again[0].DismissReason != "false positive" {
		t.Errorf("re-audit should carry the dismissal: %+v, %v", again, err)
	}
	if stored, _ := report.Load(dir); len(stored) != 1 {
		t.Errorf("duplicate audit must not add findings, got %d", len(stored))
	}
}
