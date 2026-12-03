// Package review defines security findings, the review prompt, and the
// parser for model responses.
package review

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity ranks a finding. Higher values are more severe.
type Severity int

// Severity levels, ordered from least to most severe.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

// String returns the lowercase severity name.
func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity parses a severity name, accepting a few common aliases.
func ParseSeverity(v string) (Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "info", "informational", "note", "none":
		return Info, true
	case "low", "minor":
		return Low, true
	case "medium", "moderate", "med", "warning":
		return Medium, true
	case "high", "major", "important":
		return High, true
	case "critical", "crit", "severe", "blocker":
		return Critical, true
	}
	return Info, false
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	v, ok := ParseSeverity(string(b))
	if !ok {
		return fmt.Errorf("unknown severity %q", b)
	}
	*s = v
	return nil
}

// Finding statuses.
const (
	StatusOpen      = "open"
	StatusDismissed = "dismissed"
)

// Finding is a single security weakness reported by the model.
type Finding struct {
	ID             string     `json:"id"`
	CommitSHA      string     `json:"commit_sha"`
	File           string     `json:"file"`
	Line           int        `json:"line"`
	EndLine        int        `json:"end_line"`
	Severity       Severity   `json:"severity"`
	CWE            string     `json:"cwe,omitempty"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	Evidence       string     `json:"evidence,omitempty"`
	Fix            string     `json:"fix,omitempty"`
	ScannerVersion string     `json:"scanner_version,omitempty"`
	Provider       string     `json:"provider,omitempty"`
	Model          string     `json:"model,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	Status         string     `json:"status"`
	DismissReason  string     `json:"dismiss_reason,omitempty"`
	DismissedAt    *time.Time `json:"dismissed_at,omitempty"`
}

// ComputeID returns the stable identifier of a finding: a short hash of its
// file, line, CWE, and normalized title.
func (f Finding) ComputeID() string {
	title := strings.ToLower(strings.Join(strings.Fields(f.Title), " "))
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%d\x00%s\x00%s", f.File, f.Line, strings.ToUpper(f.CWE), title)))
	return hex.EncodeToString(sum[:])[:12]
}

// Normalize fills derived fields: the ID, a single-line range, and the open
// status.
func (f *Finding) Normalize() {
	if f.EndLine < f.Line {
		f.EndLine = f.Line
	}
	if f.Status != StatusDismissed {
		f.Status = StatusOpen
	}
	if f.ID == "" {
		f.ID = f.ComputeID()
	}
}

// UnmarshalJSON decodes a finding, accepting records written by earlier
// versions (which used "time" instead of "created_at" and lacked the ID,
// range, and status fields).
func (f *Finding) UnmarshalJSON(b []byte) error {
	type plain Finding
	aux := struct {
		*plain
		Time time.Time `json:"time"`
	}{plain: (*plain)(f)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = aux.Time
	}
	f.Normalize()
	return nil
}

// Location renders "file:line" or "file:line-end_line" (or just the file when
// the line is unknown).
func (f Finding) Location() string {
	switch {
	case f.Line <= 0:
		return f.File
	case f.EndLine > f.Line:
		return fmt.Sprintf("%s:%d-%d", f.File, f.Line, f.EndLine)
	}
	return fmt.Sprintf("%s:%d", f.File, f.Line)
}
