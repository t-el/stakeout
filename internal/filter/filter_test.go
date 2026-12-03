package filter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatched(t *testing.T) {
	m := New(
		[]string{".go", ".PY", "Dockerfile", "*.tf", ".env*"},
		[]string{".git", "node_modules", "build/", "*.min.js", "docs/generated", "src/**/gen", "/rootonly"},
		0,
	)
	tests := []struct {
		path string
		want bool
	}{
		{"main.go", true},
		{"pkg/deep/util.go", true},
		{"script.py", true},
		{"SCRIPT.PY", true},
		{"deploy/Dockerfile", true},
		{"infra/main.tf", true},
		{".env.production", true},
		{"README.md", false},
		{"Makefile", false},
		{"node_modules/lib/index.go", false},
		{"web/node_modules/x/a.go", false},
		{".git/hooks/pre-commit.go", false},
		{"build/out.go", false},
		{"app/build/out.go", false},
		{"build", false},
		{"static/app.min.js", false},
		{"docs/generated/api.go", false},
		{"docs/handwritten/api.go", true},
		{"src/a/b/gen/x.go", false},
		{"src/gen/x.go", false},
		{"src/a/other/x.go", true},
		{"rootonly/x.go", false},
		{"sub/rootonly/x.go", true},
	}
	for _, tt := range tests {
		if got := m.Watched(tt.path); got != tt.want {
			t.Errorf("Watched(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestDirOnlyPattern(t *testing.T) {
	m := New([]string{".go"}, []string{"cache/"}, 0)
	if !m.Excluded("cache", true) {
		t.Error("directory named cache should be excluded")
	}
	if m.Excluded("cache", false) {
		t.Error("file named cache should not match a directory-only pattern")
	}
	if !m.Excluded("a/cache/x.go", false) {
		t.Error("files below an excluded directory should be excluded")
	}
}

func TestValidatePattern(t *testing.T) {
	for _, p := range []string{"*.go", "a/**/b", "dir/", "[a-z]*"} {
		if err := ValidatePattern(p); err != nil {
			t.Errorf("ValidatePattern(%q) = %v", p, err)
		}
	}
	for _, p := range []string{"", "  ", "[unclosed", "a/[b"} {
		if err := ValidatePattern(p); err == nil {
			t.Errorf("ValidatePattern(%q) should fail", p)
		}
	}
}

func TestResolveInside(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.go"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "../x.go", "a/../../x.go", "/etc/passwd", "..", "link/secret.go", "a\x00b"} {
		if _, err := ResolveInside(root, bad); err == nil {
			t.Errorf("ResolveInside(%q) should fail", bad)
		}
	}
	for _, good := range []string{"main.go", "pkg/x.go", "a/../b.go", "missing/new.go"} {
		abs, err := ResolveInside(root, good)
		if err != nil || !strings.HasPrefix(abs, root) {
			t.Errorf("ResolveInside(%q) = %q, %v", good, abs, err)
		}
	}
}
