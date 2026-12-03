// Package filter decides which paths stakeout watches and reviews.
package filter

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// Matcher applies include (extension / file-name) and exclude rules to
// slash-separated paths relative to the project root.
type Matcher struct {
	exts     map[string]struct{}
	names    []string
	excludes []pattern
	maxSize  int64
}

type pattern struct {
	segs     []string
	anchored bool // contained a slash: match from the root
	dirOnly  bool // had a trailing slash
}

// ValidatePattern reports whether p is a well-formed glob.
func ValidatePattern(p string) error {
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("invalid pattern %q: %w", p, err)
		}
	}
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("pattern must not be empty")
	}
	return nil
}

// New builds a Matcher. include entries that start with "." and contain no
// glob characters are file extensions; all others are base-name globs.
// maxSize is the largest file size in bytes that Watched accepts (0 = no limit).
func New(include, exclude []string, maxSize int64) *Matcher {
	m := &Matcher{exts: map[string]struct{}{}, maxSize: maxSize}
	for _, e := range include {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case strings.HasPrefix(e, ".") && !strings.ContainsAny(e, "*?[\\"):
			m.exts[strings.ToLower(e)] = struct{}{}
		default:
			m.names = append(m.names, e)
		}
	}
	for _, e := range exclude {
		if p, ok := compile(e); ok {
			m.excludes = append(m.excludes, p)
		}
	}
	return m
}

func compile(raw string) (pattern, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return pattern{}, false
	}
	var p pattern
	if strings.HasSuffix(raw, "/") {
		p.dirOnly = true
	}
	leading := strings.HasPrefix(raw, "/")
	raw = strings.Trim(raw, "/")
	if raw == "" {
		return pattern{}, false
	}
	p.anchored = leading || strings.Contains(raw, "/")
	p.segs = strings.Split(raw, "/")
	return p, true
}

// MaxSize returns the file size limit in bytes (0 = unlimited).
func (m *Matcher) MaxSize() int64 { return m.maxSize }

// Excluded reports whether rel (a slash-separated path relative to the root)
// matches an exclude rule. A rule matching any parent directory excludes
// everything below it.
func (m *Matcher) Excluded(rel string, isDir bool) bool {
	segs := strings.Split(strings.Trim(path.Clean(rel), "/"), "/")
	if len(segs) == 1 && (segs[0] == "." || segs[0] == "") {
		return false
	}
	for _, p := range m.excludes {
		if p.matches(segs, isDir) {
			return true
		}
	}
	return false
}

func (p pattern) matches(segs []string, isDir bool) bool {
	last := len(segs) - 1
	if !p.anchored {
		for i, s := range segs {
			if p.dirOnly && i == last && !isDir {
				continue
			}
			if ok, _ := path.Match(p.segs[0], s); ok {
				return true
			}
		}
		return false
	}
	for n := 1; n <= len(segs); n++ {
		if p.dirOnly && n == len(segs) && !isDir {
			continue
		}
		if matchSegs(p.segs, segs[:n]) {
			return true
		}
	}
	return false
}

// matchSegs matches glob segments against path segments; "**" spans zero or
// more segments.
func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegs(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, _ := path.Match(pat[0], segs[0]); !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// Included reports whether the file name matches the include list.
func (m *Matcher) Included(rel string) bool {
	base := path.Base(rel)
	if _, ok := m.exts[strings.ToLower(path.Ext(base))]; ok {
		return true
	}
	for _, g := range m.names {
		if ok, _ := path.Match(g, base); ok {
			return true
		}
	}
	return false
}

// Watched reports whether the file at rel should be reviewed: it must match
// the include list and no exclude rule.
func (m *Matcher) Watched(rel string) bool {
	return m.Included(rel) && !m.Excluded(rel, false)
}

// ResolveInside joins a repo-relative path to root and returns the absolute
// path, rejecting absolute paths, ".." escapes, and symlinks that point
// outside root. The file need not exist.
func ResolveInside(root, rel string) (string, error) {
	if strings.TrimSpace(rel) == "" || strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("invalid path %q", rel)
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return "", fmt.Errorf("path %q must be relative to the project root", rel)
	}
	root = filepath.Clean(root)
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if !within(root, abs) {
		return "", fmt.Errorf("path %q escapes the project root", rel)
	}
	if realRoot, err := filepath.EvalSymlinks(root); err == nil {
		if realAbs, err := filepath.EvalSymlinks(abs); err == nil && !within(realRoot, realAbs) {
			return "", fmt.Errorf("path %q resolves outside the project root", rel)
		}
	}
	return abs, nil
}

func within(root, p string) bool {
	r, err := filepath.Rel(root, p)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}
