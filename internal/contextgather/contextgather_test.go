package contextgather

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goFile = `package api

import "net/http"

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/admin/delete", deleteUser)
}

// RequireAuth wraps a handler.
func RequireAuth(next http.Handler) http.Handler { return next }

func deleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Exec("DELETE FROM users WHERE id=" + id)
}
`

const diff = `--- a/api/handler.go
+++ b/api/handler.go
@@ -11,4 +11,5 @@
 func deleteUser(w http.ResponseWriter, r *http.Request) {
 	id := r.URL.Query().Get("id")
-	db.Exec("DELETE FROM users WHERE id=?", id)
+	db.Exec("DELETE FROM users WHERE id=" + id)
 }
`

func TestChangedLinesAndSymbols(t *testing.T) {
	changed := changedLines(diff)
	if !changed[13] || len(changed) != 1 {
		t.Fatalf("changed = %v, want only line 13", changed)
	}
	syms := extractSymbols(goFile, changed)
	if len(syms.names) != 1 || syms.names[0] != "deleteUser" {
		t.Errorf("names = %v", syms.names)
	}
	// A changed route registration yields the route and its handler.
	syms = extractSymbols(goFile, map[int]bool{6: true})
	if len(syms.routes) != 1 || syms.routes[0] != "/admin/delete" {
		t.Errorf("routes = %v", syms.routes)
	}
	found := false
	for _, n := range syms.names {
		found = found || n == "deleteUser"
	}
	if !found {
		t.Errorf("handler not extracted: %v", syms.names)
	}
}

func TestDeclName(t *testing.T) {
	for line, want := range map[string]string{
		"func (s *Server) Handle(w http.ResponseWriter) {": "Handle",
		"def get_user(request):":                           "get_user",
		"async function fetchAll(req, res) {":              "fetchAll",
		"const listUsers = async (req, res) => {":          "listUsers",
		"  public ResponseEntity<User> getUser(Long id) {": "getUser",
		"pub async fn handler(req: Request) {":             "handler",
		"    if (x > 1) {":                                 "",
		"x := foo(1)":                                      "",
	} {
		if got := declName(line); got != want {
			t.Errorf("declName(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestGatherFindsCallersAndAuth(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("api/handler.go", goFile)
	write("api/routes.go", "package api\n\nfunc wire(m *Mux) {\n\tm.Handle(\"/x\", RequireAuth(http.HandlerFunc(deleteUser)))\n}\n")
	write("node_modules/dep/index.go", "package dep\n\nfunc x() { deleteUser() }\n")
	write("README.md", "deleteUser is documented here\n")

	opts := Options{
		Root:    root,
		SkipDir: func(abs string) bool { return filepath.Base(abs) == "node_modules" },
		Accept:  func(abs string) bool { return strings.HasSuffix(abs, ".go") },
	}
	out := Gather(opts, "api/handler.go", diff, goFile)
	for _, want := range []string{
		"## Callers & Authorization Context",
		"Changed symbols: deleteUser",
		"Callers of deleteUser:",
		"api/routes.go:4:",
		"RequireAuth",
		"Auth-related definitions",
		"api/handler.go:10:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("context missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "node_modules") || strings.Contains(out, "README") {
		t.Errorf("excluded or non-accepted files leaked into context:\n%s", out)
	}
	// The declaration itself is not reported as a caller.
	if strings.Contains(out, "api/handler.go:12:") {
		t.Errorf("declaration listed as caller:\n%s", out)
	}
}

func TestGatherIsBoundedAndEmptyWithoutSymbols(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	b.WriteString("package p\nfunc target() {}\n")
	for i := 0; i < 200; i++ {
		b.WriteString("func caller" + strings.Repeat("x", i%7) + "() { target() /* " + strings.Repeat("y", 300) + " */ }\n")
	}
	if err := os.WriteFile(filepath.Join(root, "a.go"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	content := b.String()
	d := "@@ -1,2 +1,2 @@\n package p\n+func target() {}\n"
	out := Gather(Options{Root: root, MaxBytes: 400}, "a.go", d, content)
	if out == "" || len(out) > 400+len("\n…(truncated)\n") {
		t.Errorf("len(out) = %d, want bounded near 400", len(out))
	}
	if n := strings.Count(out, "- a.go:"); n > maxCallersPerSym+maxAuthRefs+maxAuthDefs {
		t.Errorf("too many matches: %d", n)
	}
	if got := Gather(Options{Root: root}, "a.go", "@@ -1 +1 @@\n+// just a comment\n", "// just a comment\n"); got != "" {
		t.Errorf("no symbols should give empty context, got %q", got)
	}
}
