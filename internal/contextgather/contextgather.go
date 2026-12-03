// Package contextgather finds, for a changed file, the callers of the symbols
// that changed and the authentication, authorization, and middleware code
// around them. The result is a small, bounded text section for the review
// prompt; the search is a fast lexical heuristic, not a call graph.
package contextgather

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits that keep both the search and the resulting prompt section small.
const (
	maxSymbols        = 8
	maxCallersPerSym  = 3
	maxAuthRefs       = 6
	maxAuthDefs       = 5
	maxFiles          = 2000
	maxScanBytes      = 8 << 20
	maxLineChars      = 160
	defaultMaxBytes   = 3000
	authProximityRows = 3
)

// Options configures a Gather call.
type Options struct {
	Root     string
	SkipDir  func(abs string) bool // directories to prune (excludes, report dir)
	Accept   func(abs string) bool // files that may be searched
	MaxBytes int                   // size cap of the returned section (default 3000)
}

var declRes = []*regexp.Regexp{
	regexp.MustCompile(`^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[\[(]`),                                                                                   // Go
	regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`),                                                                                           // Python
	regexp.MustCompile(`^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(`),                                               // JS/TS/PHP
	regexp.MustCompile(`^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>`),                      // arrow fn
	regexp.MustCompile(`^\s*(?:(?:public|private|protected|static|final|abstract|async|override|virtual|internal)\s+)+[\w<>\[\],.?\s]*?\b([A-Za-z_]\w*)\s*\(`), // Java/C#/Kotlin-ish
	regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)`),                                                                        // Rust
	regexp.MustCompile(`^\s*fun\s+([A-Za-z_]\w*)\s*\(`),                                                                                                        // Kotlin
	regexp.MustCompile(`^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)`),                                                                                             // Ruby
	regexp.MustCompile(`^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^{]+)?\{\s*$`),                                                               // JS/TS class method
}

// routeRe finds HTTP routes and the handler registered with them.
var routeRe = regexp.MustCompile(`(?i)(?:\.\s*(?:handle(?:func)?|get|post|put|patch|delete|any|route|use)\s*\(|@\s*(?:\w+\.)?(?:route|get|post|put|patch|delete|(?:get|post|put|patch|delete|request)mapping)\s*\()\s*(?:http\.Method\w+\s*,\s*)?["'` + "`" + `]([^"'` + "`" + `]+)["'` + "`" + `](?:\s*,\s*([A-Za-z_][\w.]*))?`)

var controlKeywords = map[string]bool{"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true, "func": true, "function": true, "else": true, "select": true, "defer": true, "go": true, "new": true, "typeof": true, "super": true, "constructor": true, "init": true, "main": true, "test": true}

var authRe = regexp.MustCompile(`(?i)\b(auth\w*|authoriz\w*|authenticat\w*|permission\w*|middleware|requireauth\w*|login_?required|is_?admin|is_?authenticated|rbac|roles?|jwt|bearer|session|csrf|policy|guard|acl|can_?access|has_?(?:role|permission)|@PreAuthorize|@RolesAllowed|@Secured)\b`)

var authDeclNameRe = regexp.MustCompile(`(?i)(auth|permission|middleware|guard|rbac|acl|policy|login|session|csrf|jwt|role)`)

// symbols are the changed function/method/handler names and routes.
type symbols struct {
	names  []string
	routes []string
}

// Gather returns the "Callers & Authorization Context" section for a diff of
// relPath (slash-separated, relative to the root) whose new content is
// content. It returns "" when no changed symbol could be identified.
func Gather(opts Options, relPath, diff, content string) string {
	changed := changedLines(diff)
	syms := extractSymbols(content, changed)
	if len(syms.names) == 0 && len(syms.routes) == 0 {
		return ""
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = defaultMaxBytes
	}
	return render(opts, relPath, content, syms)
}

// changedLines returns the new-file line numbers of added lines in a unified diff.
func changedLines(diff string) map[int]bool {
	out := map[int]bool{}
	line := 0
	for _, l := range strings.Split(diff, "\n") {
		switch {
		case strings.HasPrefix(l, "@@"):
			if m := hunkRe.FindStringSubmatch(l); m != nil {
				line, _ = strconv.Atoi(m[1])
			}
		case strings.HasPrefix(l, "+++"), strings.HasPrefix(l, "---"):
		case strings.HasPrefix(l, "+"):
			out[line] = true
			line++
		case strings.HasPrefix(l, "-"):
		case line > 0:
			line++
		}
	}
	return out
}

var hunkRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)`)

// declName returns the symbol declared on a line, or "".
func declName(line string) string {
	for _, re := range declRes {
		if m := re.FindStringSubmatch(line); m != nil && !controlKeywords[strings.ToLower(m[1])] {
			return m[1]
		}
	}
	return ""
}

// extractSymbols maps each changed line to its enclosing declaration (the
// nearest declaration above it) and collects routes registered on changed lines.
func extractSymbols(content string, changed map[int]bool) symbols {
	var s symbols
	seenName, seenRoute := map[string]bool{}, map[string]bool{}
	add := func(n string) {
		if n != "" && !seenName[n] && len(s.names) < maxSymbols {
			seenName[n] = true
			s.names = append(s.names, n)
		}
	}
	current := ""
	for i, l := range strings.Split(content, "\n") {
		n := i + 1
		if d := declName(l); d != "" {
			current = d
		}
		if !changed[n] {
			continue
		}
		add(current)
		if m := routeRe.FindStringSubmatch(l); m != nil {
			if !seenRoute[m[1]] && len(s.routes) < maxSymbols {
				seenRoute[m[1]] = true
				s.routes = append(s.routes, m[1])
			}
			if h := m[2]; h != "" {
				add(h[strings.LastIndex(h, ".")+1:])
			}
		}
	}
	return s
}

type hit struct {
	path string
	line int
	text string
}

func (h hit) String() string { return fmt.Sprintf("- %s:%d: %s", h.path, h.line, h.text) }

func render(opts Options, relPath, content string, syms symbols) string {
	patterns := map[string]*regexp.Regexp{}
	for _, n := range syms.names {
		patterns[n] = regexp.MustCompile(`\b` + regexp.QuoteMeta(n) + `\b`)
	}
	callers := map[string][]hit{}
	var authRefs, authDefs []hit
	seenAuth := map[string]bool{}

	// Authorization declared above or around the changed symbols in the file itself.
	lines := strings.Split(content, "\n")
	for _, n := range syms.names {
		for i, l := range lines {
			if declName(l) != n {
				continue
			}
			for j := max(i-authProximityRows, 0); j < min(i+authProximityRows+1, len(lines)); j++ {
				if authRe.MatchString(lines[j]) {
					addAuth(&authRefs, seenAuth, relPath, j+1, lines[j])
				}
			}
			break
		}
	}

	files, scanned := 0, 0
	_ = filepath.WalkDir(opts.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != opts.Root && opts.SkipDir != nil && opts.SkipDir(p) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || (opts.Accept != nil && !opts.Accept(p)) {
			return nil
		}
		if files >= maxFiles || scanned >= maxScanBytes {
			return filepath.SkipAll
		}
		rel, _ := filepath.Rel(opts.Root, p)
		rel = filepath.ToSlash(rel)
		fl, size := readLines(p)
		if fl == nil {
			return nil
		}
		files++
		scanned += size
		scanFile(rel, fl, patterns, callers, &authRefs, &authDefs, seenAuth)
		return nil
	})

	return format(opts.MaxBytes, syms, callers, authRefs, authDefs)
}

func addAuth(dst *[]hit, seen map[string]bool, path string, line int, text string) {
	key := path + ":" + strconv.Itoa(line)
	if seen[key] || len(*dst) >= maxAuthRefs {
		return
	}
	seen[key] = true
	*dst = append(*dst, hit{path, line, clip(text)})
}

func scanFile(rel string, lines []string, patterns map[string]*regexp.Regexp, callers map[string][]hit, authRefs, authDefs *[]hit, seenAuth map[string]bool) {
	for i, l := range lines {
		if len(*authDefs) < maxAuthDefs {
			if n := declName(l); n != "" && authDeclNameRe.MatchString(n) {
				*authDefs = append(*authDefs, hit{rel, i + 1, clip(l)})
			}
		}
		isDecl := declName(l)
		for name, re := range patterns {
			if len(callers[name]) >= maxCallersPerSym || isDecl == name || !re.MatchString(l) {
				continue
			}
			callers[name] = append(callers[name], hit{rel, i + 1, clip(l)})
			for j := max(i-authProximityRows, 0); j < min(i+authProximityRows+1, len(lines)); j++ {
				if authRe.MatchString(lines[j]) {
					addAuth(authRefs, seenAuth, rel, j+1, lines[j])
				}
			}
		}
	}
}

func readLines(path string) ([]string, int) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0
	}
	defer f.Close()
	var out []string
	size := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		t := sc.Text()
		if !utf8.ValidString(t) || strings.ContainsRune(t, 0) {
			return nil, 0
		}
		size += len(t) + 1
		out = append(out, t)
	}
	if sc.Err() != nil {
		return nil, 0
	}
	return out, size
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxLineChars {
		return string(r[:maxLineChars]) + "…"
	}
	return s
}

func format(maxBytes int, syms symbols, callers map[string][]hit, authRefs, authDefs []hit) string {
	var b strings.Builder
	b.WriteString("## Callers & Authorization Context\n")
	b.WriteString("(Heuristic text search; may be incomplete or include unrelated matches.)\n")
	if len(syms.names) > 0 {
		b.WriteString("Changed symbols: " + strings.Join(syms.names, ", ") + "\n")
	}
	if len(syms.routes) > 0 {
		b.WriteString("Routes touched: " + strings.Join(syms.routes, ", ") + "\n")
	}
	names := append([]string(nil), syms.names...)
	sort.Strings(names)
	for _, n := range names {
		if hs := callers[n]; len(hs) > 0 {
			b.WriteString("Callers of " + n + ":\n")
			for _, h := range hs {
				b.WriteString(h.String() + "\n")
			}
		} else {
			b.WriteString("No callers of " + n + " found in the searched files.\n")
		}
	}
	section := func(title string, hs []hit) {
		if len(hs) == 0 {
			return
		}
		b.WriteString(title + "\n")
		for _, h := range hs {
			b.WriteString(h.String() + "\n")
		}
	}
	section("Authorization / middleware near the changed code and its callers:", authRefs)
	section("Auth-related definitions in the repository:", authDefs)
	out := b.String()
	if len(out) > maxBytes {
		out = strings.ToValidUTF8(out[:maxBytes], "") + "\n…(truncated)\n"
	}
	return out
}
