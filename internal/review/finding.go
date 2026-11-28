// Package review defines security findings, the review prompt, and the
// parser for model responses.
package review

import (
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

// Finding is a single security weakness reported by the model.
type Finding struct {
	Time        time.Time `json:"time"`
	File        string    `json:"file"`
	Line        int       `json:"line"`
	Severity    Severity  `json:"severity"`
	CWE         string    `json:"cwe,omitempty"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Fix         string    `json:"fix,omitempty"`
}

// Key identifies a finding for de-duplication.
func (f Finding) Key() string {
	return fmt.Sprintf("%s|%s|%s|%d", f.File, strings.ToUpper(f.CWE), strings.ToLower(strings.Join(strings.Fields(f.Title), " ")), f.Line)
}

// Location renders "file:line" (or just the file when the line is unknown).
func (f Finding) Location() string {
	if f.Line > 0 {
		return fmt.Sprintf("%s:%d", f.File, f.Line)
	}
	return f.File
}
