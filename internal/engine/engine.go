// Package engine watches a source tree, sends changed files to a model for
// security review, and reports the findings.
package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pmezard/go-difflib/difflib"
	"golang.org/x/time/rate"

	"github.com/t-el/stakeout/internal/config"
	"github.com/t-el/stakeout/internal/contextgather"
	"github.com/t-el/stakeout/internal/filter"
	"github.com/t-el/stakeout/internal/provider"
	"github.com/t-el/stakeout/internal/report"
	"github.com/t-el/stakeout/internal/review"
)

// EventKind classifies an Event.
type EventKind int

// Event kinds.
const (
	EventInfo EventKind = iota
	EventReviewing
	EventReviewed
	EventFinding
	EventError
)

// Event is a progress notification delivered to the Sink.
type Event struct {
	Kind    EventKind
	File    string // path relative to the root, when applicable
	Message string
	Finding review.Finding // set for EventFinding
	Count   int            // new findings, for EventReviewed
}

// Sink receives events. It may be called from several goroutines.
type Sink func(Event)

const (
	maxAttempts  = 4
	parseRetries = 2
	baseBackoff  = 2 * time.Second
	maxBackoff   = time.Minute
	binarySniff  = 8000
	diffContext  = 5
)

// Engine reviews files with a model. Create one with New.
type Engine struct {
	// Version is stamped on findings as scanner_version.
	Version string

	root      string
	reportDir string
	cfg       config.Config
	match     *filter.Matcher
	prov      provider.Provider
	rep       *report.Writer
	sink      Sink
	limiter   *rate.Limiter

	mu    sync.Mutex
	cache map[string]string // absolute path -> last reviewed content
}

// New creates an Engine rooted at root. The config is copied.
func New(root string, cfg *config.Config, prov provider.Provider, rep *report.Writer, sink Sink) (*Engine, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if sink == nil {
		sink = func(Event) {}
	}
	return &Engine{
		root:      abs,
		reportDir: cfg.ReportPath(abs),
		cfg:       *cfg,
		match:     filter.New(cfg.Extensions, cfg.Exclude, int64(cfg.MaxFileSizeKB)*1024),
		prov:      prov,
		rep:       rep,
		sink:      sink,
		limiter:   rate.NewLimiter(rate.Every(time.Minute/time.Duration(cfg.RequestsPerMinute)), cfg.Concurrency),
		cache:     map[string]string{},
	}, nil
}

func (e *Engine) emit(ev Event) { e.sink(ev) }

// rel returns the slash-separated path of abs relative to the root, and
// whether the path should be reviewed.
func (e *Engine) rel(abs string) (string, bool) {
	r, err := filepath.Rel(e.root, abs)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	if e.insideReportDir(abs) {
		return "", false
	}
	r = filepath.ToSlash(r)
	if r == config.FileName {
		return "", false
	}
	return r, e.match.Watched(r)
}

func (e *Engine) insideReportDir(abs string) bool {
	return abs == e.reportDir || strings.HasPrefix(abs, e.reportDir+string(filepath.Separator))
}

func (e *Engine) skipDir(abs string) bool {
	if abs == e.root {
		return false
	}
	r, err := filepath.Rel(e.root, abs)
	if err != nil {
		return true
	}
	return e.insideReportDir(abs) || e.match.Excluded(filepath.ToSlash(r), true)
}

// Files lists the files a scan would review, sorted by path.
func (e *Engine) Files() ([]string, error) {
	var files []string
	err := filepath.WalkDir(e.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			e.emit(Event{Kind: EventError, Message: err.Error()})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if e.skipDir(p) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() {
			if _, ok := e.rel(p); ok {
				files = append(files, p)
			}
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

// readFile loads abs for review. ok is false when the file should be skipped
// (missing, excluded, not regular, too large, binary, or empty).
func (e *Engine) readFile(abs string) (rel, content string, ok bool, err error) {
	rel, ok = e.rel(abs)
	if !ok {
		return "", "", false, nil
	}
	info, err := os.Lstat(abs)
	if errors.Is(err, fs.ErrNotExist) {
		e.mu.Lock()
		delete(e.cache, abs)
		e.mu.Unlock()
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", "", false, nil
	}
	if max := e.match.MaxSize(); max > 0 && info.Size() > max {
		e.emit(Event{Kind: EventInfo, File: rel, Message: fmt.Sprintf("skipped: %d KB exceeds max_file_size_kb", info.Size()/1024)})
		return "", "", false, nil
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return "", "", false, err
	}
	if !utf8.Valid(data) || bytes.IndexByte(data[:min(len(data), binarySniff)], 0) >= 0 || len(bytes.TrimSpace(data)) == 0 {
		return "", "", false, nil
	}
	return rel, string(data), true, nil
}

// reviewFile reads abs, sends it (or its diff against the last reviewed
// version, plus caller and authorization context) to the model, and records
// the results. It returns every finding at or above the severity threshold;
// events are emitted only for findings not reported before.
func (e *Engine) reviewFile(ctx context.Context, abs string) ([]review.Finding, error) {
	rel, content, ok, err := e.readFile(abs)
	if err != nil || !ok {
		return nil, err
	}
	e.mu.Lock()
	old, seen := e.cache[abs]
	e.mu.Unlock()
	if seen && old == content {
		return nil, nil
	}
	userMsg := review.FullPrompt(rel, content)
	if seen {
		if d := unifiedDiff(rel, old, content); d != "" && len(d) < len(content) {
			userMsg = review.DiffPrompt(rel, d, e.callerContext(rel, d, content))
		}
	}

	e.emit(Event{Kind: EventReviewing, File: rel})
	kept, fresh, err := e.analyze(ctx, rel, userMsg)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.cache[abs] = content
	e.mu.Unlock()
	e.emit(Event{Kind: EventReviewed, File: rel, Count: fresh})
	return kept, nil
}

// AuditFile reviews one file in full, independent of the watch cache, and
// returns its findings at or above the severity threshold. rel is relative to
// the project root and must stay inside it. Findings are recorded in the
// report store (never in the source tree); ones already dismissed come back
// with their dismissal.
func (e *Engine) AuditFile(ctx context.Context, rel string) ([]review.Finding, error) {
	abs, err := filter.ResolveInside(e.root, rel)
	if err != nil {
		return nil, err
	}
	r, content, ok, err := e.readFile(abs)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%s is not reviewable (missing, excluded by config, too large, binary, or empty)", rel)
	}
	e.emit(Event{Kind: EventReviewing, File: r})
	kept, fresh, err := e.analyze(ctx, r, review.FullPrompt(r, content))
	if err != nil {
		return nil, err
	}
	e.emit(Event{Kind: EventReviewed, File: r, Count: fresh})
	if stored, err := report.Load(e.reportDir); err == nil {
		byID := make(map[string]review.Finding, len(stored))
		for _, f := range stored {
			byID[f.ID] = f
		}
		for i, f := range kept {
			if s, ok := byID[f.ID]; ok {
				kept[i] = s
			}
		}
	}
	return kept, nil
}

// analyze asks the model about userMsg, stamps provenance on the findings,
// drops those below the threshold, and records new ones. It returns the kept
// findings and how many were new.
func (e *Engine) analyze(ctx context.Context, rel, userMsg string) ([]review.Finding, int, error) {
	found, err := e.ask(ctx, rel, userMsg)
	if err != nil {
		return nil, 0, err
	}
	commit := gitHead(ctx, e.root)
	threshold := e.cfg.MinSeverityLevel()
	var kept []review.Finding
	fresh := 0
	for _, f := range found {
		if f.Severity < threshold {
			continue
		}
		f.CommitSHA, f.ScannerVersion = commit, e.Version
		f.Provider, f.Model = e.prov.Name(), e.prov.Model()
		kept = append(kept, f)
		isNew, err := e.rep.Add(f)
		if err != nil {
			e.emit(Event{Kind: EventError, File: rel, Message: "writing report: " + err.Error()})
		}
		if isNew {
			fresh++
			e.emit(Event{Kind: EventFinding, File: rel, Finding: f})
		}
	}
	return kept, fresh, nil
}

// callerContext gathers callers and authorization context for a diff review.
func (e *Engine) callerContext(rel, diff, content string) string {
	return contextgather.Gather(contextgather.Options{
		Root:    e.root,
		SkipDir: e.skipDir,
		Accept:  func(abs string) bool { _, ok := e.rel(abs); return ok },
	}, rel, diff, content)
}

// gitHead returns the current commit of the repository containing root, or ""
// when root is not in a git repository (or git is unavailable).
func gitHead(ctx context.Context, root string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ask queries the model and parses the reply, retrying malformed output.
func (e *Engine) ask(ctx context.Context, rel, userMsg string) ([]review.Finding, error) {
	var lastErr error
	for i := 0; i < parseRetries; i++ {
		out, err := e.complete(ctx, rel, userMsg)
		if err != nil {
			return nil, err
		}
		found, err := review.Parse(out, rel, time.Now())
		if err == nil {
			return found, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// complete performs one model call with rate limiting and exponential backoff
// on rate-limit, server, and network errors.
func (e *Engine) complete(ctx context.Context, rel, userMsg string) (string, error) {
	backoff := baseBackoff
	for attempt := 1; ; attempt++ {
		if err := e.limiter.Wait(ctx); err != nil {
			return "", err
		}
		out, err := e.prov.Complete(ctx, review.SystemPrompt, userMsg)
		if err == nil {
			return out, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		wait := backoff
		var apiErr *provider.APIError
		if errors.As(err, &apiErr) {
			if !apiErr.Retryable() {
				return "", err
			}
			wait = max(wait, apiErr.RetryAfter)
		}
		if attempt >= maxAttempts {
			return "", err
		}
		wait += time.Duration(rand.Int64N(int64(wait/4) + 1))
		e.emit(Event{Kind: EventInfo, File: rel, Message: fmt.Sprintf("%v; retrying in %s (attempt %d/%d)", err, wait.Round(time.Second), attempt+1, maxAttempts)})
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return "", ctx.Err()
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func unifiedDiff(rel, old, cur string) string {
	d, err := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
		A:        difflib.SplitLines(old),
		B:        difflib.SplitLines(cur),
		FromFile: "a/" + rel,
		ToFile:   "b/" + rel,
		Context:  diffContext,
	})
	if err != nil {
		return ""
	}
	return d
}

// ScanResult summarizes a one-shot scan.
type ScanResult struct {
	Findings []review.Finding // at or above the threshold, most severe first
	Files    int              // files reviewed successfully
	Failed   int              // files whose review failed
}

// Scan reviews every watched file in the tree once.
func (e *Engine) Scan(ctx context.Context) (ScanResult, error) {
	files, err := e.Files()
	if err != nil {
		return ScanResult{}, err
	}
	var (
		res  ScanResult
		mu   sync.Mutex
		wg   sync.WaitGroup
		jobs = make(chan string)
	)
	for i := 0; i < e.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				found, err := e.reviewFile(ctx, p)
				mu.Lock()
				if err != nil {
					res.Failed++
					rel, _ := e.rel(p)
					e.emit(Event{Kind: EventError, File: rel, Message: err.Error()})
				} else {
					res.Files++
					res.Findings = append(res.Findings, found...)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, p := range files {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
	return res, ctx.Err()
}
