package review

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ErrNoJSON is returned when a model response contains no parsable JSON.
var ErrNoJSON = errors.New("model response contained no valid JSON findings")

const (
	maxParseAttempts = 50
	maxEvidence      = 1500
)

type rawFinding struct {
	Line        any    `json:"line"`
	EndLine     any    `json:"end_line"`
	Evidence    string `json:"evidence"`
	Severity    string `json:"severity"`
	CWE         string `json:"cwe"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Fix         string `json:"fix"`
}

var (
	cweRe  = regexp.MustCompile(`(?i)(?:cwe)?[-_ :]*(\d{1,5})`)
	lineRe = regexp.MustCompile(`\d+`)
)

// Parse extracts findings from a model response. It tolerates markdown fences,
// surrounding prose, a bare array, and loosely typed fields. Every returned
// finding is attributed to file regardless of what the model claimed, gets a
// stable ID, and has end_line defaulted to line. Entries without a title are
// discarded.
func Parse(response, file string, now time.Time) ([]Finding, error) {
	s := strings.TrimPrefix(response, "\ufeff")
	attempts := 0
	for i := 0; i < len(s) && attempts < maxParseAttempts; i++ {
		if s[i] != '{' && s[i] != '[' {
			continue
		}
		attempts++
		var raw json.RawMessage
		if err := json.NewDecoder(strings.NewReader(s[i:])).Decode(&raw); err != nil {
			continue
		}
		items, ok := extractItems(raw)
		if !ok {
			continue
		}
		return normalize(items, file, now), nil
	}
	return nil, ErrNoJSON
}

func extractItems(raw json.RawMessage) ([]rawFinding, bool) {
	var obj struct {
		Findings *[]rawFinding `json:"findings"`
	}
	if json.Unmarshal(raw, &obj) == nil && obj.Findings != nil {
		return *obj.Findings, true
	}
	var arr []rawFinding
	if json.Unmarshal(raw, &arr) == nil {
		return arr, true
	}
	// {"findings": null} is a valid "nothing found" answer.
	var probe map[string]json.RawMessage
	if json.Unmarshal(raw, &probe) == nil {
		if v, ok := probe["findings"]; ok && string(v) == "null" {
			return nil, true
		}
	}
	return nil, false
}

func normalize(items []rawFinding, file string, now time.Time) []Finding {
	out := make([]Finding, 0, len(items))
	for _, it := range items {
		title := strings.TrimSpace(it.Title)
		if title == "" {
			continue
		}
		sev, ok := ParseSeverity(it.Severity)
		if !ok {
			sev = Medium
		}
		f := Finding{
			CreatedAt:   now.UTC().Truncate(time.Second),
			File:        file,
			Line:        parseLine(it.Line),
			EndLine:     parseLine(it.EndLine),
			Severity:    sev,
			CWE:         normalizeCWE(it.CWE),
			Title:       title,
			Description: strings.TrimSpace(it.Description),
			Evidence:    truncateRunes(strings.TrimSpace(it.Evidence), maxEvidence),
			Fix:         strings.TrimSpace(it.Fix),
		}
		f.Normalize()
		out = append(out, f)
	}
	return out
}

func parseLine(v any) int {
	switch n := v.(type) {
	case float64:
		if n > 0 && n < 1<<31 {
			return int(n)
		}
	case string:
		if m := lineRe.FindString(n); m != "" {
			if l, err := strconv.Atoi(m); err == nil {
				return l
			}
		}
	}
	return 0
}

func normalizeCWE(v string) string {
	m := cweRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return ""
	}
	return "CWE-" + m[1]
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
