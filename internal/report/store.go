package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/t-el/stakeout/internal/review"
)

// DismissalsFile is the append-only log of dismiss and reopen actions. The
// findings file itself is never rewritten; the latest action per finding ID
// wins when the store is read.
const DismissalsFile = "dismissals.jsonl"

var storeMu sync.Mutex // serializes dismissal appends within this process

type dismissal struct {
	ID     string    `json:"id"`
	Status string    `json:"status"`
	Reason string    `json:"reason,omitempty"`
	At     time.Time `json:"at"`
}

// ErrNotFound is returned when no finding matches an ID.
var ErrNotFound = errors.New("no finding matches that id")

// Load reads the findings in dir, oldest first, with duplicates (same ID)
// collapsed and dismissals applied. A missing report directory yields no
// findings.
func Load(dir string) ([]review.Finding, error) {
	var out []review.Finding
	seen := map[string]bool{}
	err := readLines(filepath.Join(dir, JSONLFile), func(line []byte) {
		var f review.Finding
		if json.Unmarshal(line, &f) != nil || seen[f.ID] {
			return
		}
		seen[f.ID] = true
		out = append(out, f)
	})
	if err != nil {
		return nil, err
	}
	latest := map[string]dismissal{}
	err = readLines(filepath.Join(dir, DismissalsFile), func(line []byte) {
		var d dismissal
		if json.Unmarshal(line, &d) == nil && d.ID != "" {
			latest[d.ID] = d
		}
	})
	if err != nil {
		return nil, err
	}
	for i := range out {
		f := &out[i]
		if d, ok := latest[f.ID]; ok && d.Status == review.StatusDismissed {
			at := d.At
			f.Status, f.DismissReason, f.DismissedAt = review.StatusDismissed, d.Reason, &at
		} else {
			f.Status, f.DismissReason, f.DismissedAt = review.StatusOpen, "", nil
		}
	}
	return out, nil
}

func readLines(path string, fn func([]byte)) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		if len(sc.Bytes()) > 0 {
			fn(sc.Bytes())
		}
	}
	return sc.Err()
}

// Resolve finds a finding by exact ID or unique ID prefix (at least 4 characters).
func Resolve(findings []review.Finding, query string) (review.Finding, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return review.Finding{}, errors.New("finding id is required")
	}
	var match []review.Finding
	for _, f := range findings {
		if f.ID == query {
			return f, nil
		}
		if len(query) >= 4 && strings.HasPrefix(f.ID, query) {
			match = append(match, f)
		}
	}
	switch len(match) {
	case 0:
		return review.Finding{}, fmt.Errorf("%w: %q", ErrNotFound, query)
	case 1:
		return match[0], nil
	}
	return review.Finding{}, fmt.Errorf("id prefix %q is ambiguous (%d findings)", query, len(match))
}

// Dismiss marks the finding identified by query as dismissed and returns the
// updated finding.
func Dismiss(dir, query, reason string) (review.Finding, error) {
	return setStatus(dir, query, review.StatusDismissed, strings.TrimSpace(reason))
}

// Reopen clears a dismissal and returns the updated finding.
func Reopen(dir, query string) (review.Finding, error) {
	return setStatus(dir, query, review.StatusOpen, "")
}

func setStatus(dir, query, status, reason string) (review.Finding, error) {
	findings, err := Load(dir)
	if err != nil {
		return review.Finding{}, err
	}
	f, err := Resolve(findings, query)
	if err != nil {
		return review.Finding{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	line, err := json.Marshal(dismissal{ID: f.ID, Status: status, Reason: reason, At: now})
	if err != nil {
		return review.Finding{}, err
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	file, err := os.OpenFile(filepath.Join(dir, DismissalsFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return review.Finding{}, err
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		file.Close()
		return review.Finding{}, err
	}
	if err := file.Close(); err != nil {
		return review.Finding{}, err
	}
	if status == review.StatusDismissed {
		f.Status, f.DismissReason, f.DismissedAt = status, reason, &now
	} else {
		f.Status, f.DismissReason, f.DismissedAt = review.StatusOpen, "", nil
	}
	return f, nil
}

// SeverityCount tallies findings of one severity.
type SeverityCount struct {
	Total     int `json:"total"`
	Open      int `json:"open"`
	Dismissed int `json:"dismissed"`
}

// Stats summarizes findings and how noisy they are.
type Stats struct {
	Total         int                      `json:"total"`
	Open          int                      `json:"open"`
	Dismissed     int                      `json:"dismissed"`
	DismissalRate float64                  `json:"dismissal_rate_percent"`
	BySeverity    map[string]SeverityCount `json:"by_severity"`
}

// SeverityOrder lists severity names from most to least severe.
var SeverityOrder = []string{"critical", "high", "medium", "low", "info"}

// ComputeStats counts findings by status and severity. The dismissal rate is
// the percentage of all findings that were dismissed.
func ComputeStats(findings []review.Finding) Stats {
	st := Stats{BySeverity: map[string]SeverityCount{}}
	for _, f := range findings {
		sc := st.BySeverity[f.Severity.String()]
		sc.Total++
		st.Total++
		if f.Status == review.StatusDismissed {
			sc.Dismissed++
			st.Dismissed++
		} else {
			sc.Open++
			st.Open++
		}
		st.BySeverity[f.Severity.String()] = sc
	}
	if st.Total > 0 {
		st.DismissalRate = float64(int(float64(st.Dismissed)/float64(st.Total)*1000+0.5)) / 10
	}
	return st
}
