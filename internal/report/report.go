// Package report persists findings as Markdown and JSON lines and renders
// them for the terminal.
package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/t-el/stakeout/internal/review"
)

// File names written inside the report directory.
const (
	MarkdownFile = "findings.md"
	JSONLFile    = "findings.jsonl"
)

// Writer appends new findings to the report files and drops duplicates.
// It is safe for concurrent use.
type Writer struct {
	mu   sync.Mutex
	seen map[string]struct{}
	md   *os.File
	jl   *os.File
}

// Open prepares the report directory, loads previously reported findings from
// the JSONL file so restarts do not repeat them, and opens both files for
// appending.
func Open(dir string) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	w := &Writer{seen: map[string]struct{}{}}
	jsonlPath := filepath.Join(dir, JSONLFile)
	if err := w.load(jsonlPath); err != nil {
		return nil, err
	}
	var err error
	if w.jl, err = os.OpenFile(jsonlPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		return nil, err
	}
	mdPath := filepath.Join(dir, MarkdownFile)
	_, statErr := os.Stat(mdPath)
	if w.md, err = os.OpenFile(mdPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err != nil {
		w.jl.Close()
		return nil, err
	}
	if os.IsNotExist(statErr) {
		fmt.Fprint(w.md, "# Security findings\n\n")
	}
	return w, nil
}

func (w *Writer) load(path string) error {
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var fd review.Finding
		if json.Unmarshal(sc.Bytes(), &fd) == nil {
			w.seen[fd.ID] = struct{}{}
		}
	}
	return sc.Err()
}

// Add records f unless an identical finding was already reported. It returns
// whether f was new.
func (w *Writer) Add(f review.Finding) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f.Normalize()
	k := f.ID
	if _, dup := w.seen[k]; dup {
		return false, nil
	}
	line, err := json.Marshal(f)
	if err != nil {
		return false, err
	}
	if _, err := w.jl.Write(append(line, '\n')); err != nil {
		return false, err
	}
	if _, err := w.md.WriteString(Markdown(f)); err != nil {
		return false, err
	}
	w.seen[k] = struct{}{}
	return true, nil
}

// Close closes the report files.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	e1, e2 := w.md.Close(), w.jl.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// Markdown renders a finding as a Markdown section.
func Markdown(f review.Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## [%s] %s\n\n", strings.ToUpper(f.Severity.String()), oneLine(f.Title))
	fmt.Fprintf(&b, "- **ID:** `%s`\n", f.ID)
	fmt.Fprintf(&b, "- **Location:** `%s`\n", f.Location())
	if f.CWE != "" {
		fmt.Fprintf(&b, "- **CWE:** %s\n", f.CWE)
	}
	if f.CommitSHA != "" {
		fmt.Fprintf(&b, "- **Commit:** `%s`\n", f.CommitSHA)
	}
	fmt.Fprintf(&b, "- **Detected:** %s\n\n", f.CreatedAt.UTC().Format(time.RFC3339))
	if f.Description != "" {
		b.WriteString(f.Description + "\n\n")
	}
	if f.Evidence != "" {
		b.WriteString("```\n" + strings.ReplaceAll(f.Evidence, "```", "'''") + "\n```\n\n")
	}
	if f.Fix != "" {
		b.WriteString("**Fix:** " + f.Fix + "\n\n")
	}
	b.WriteString("---\n\n")
	return b.String()
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }
