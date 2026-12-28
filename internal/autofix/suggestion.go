// Package autofix describes proposed changes to code the user already supplied.
// It consumes existing findings, never scans for new ones, opens files, calls
// external services or applies edits. All proposals require human review.
package autofix

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DefaultLimit = 200
	MaxLimit     = 500
	maxLineBytes = 768
)

type Issue struct {
	Rule, Fingerprint, File, Snippet, Advice string
	Line                                     int
}

type Edit struct {
	Line   int    `json:"line"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type Suggestion struct {
	Rule         string   `json:"rule"`
	Fingerprint  string   `json:"fingerprint"`
	FindingIndex int      `json:"finding_index"`
	File         string   `json:"file"`
	Line         int      `json:"line"`
	Lang         string   `json:"lang"`
	Summary      string   `json:"summary"`
	Reason       string   `json:"reason"`
	Check        string   `json:"check"`
	Steps        []string `json:"steps,omitempty"`
	Confidence   string   `json:"confidence"`
	Verified     bool     `json:"verified"`
	Diff         string   `json:"diff,omitempty"`
	Edits        []Edit   `json:"edits,omitempty"`
	context      map[int]contextLine
}

// Summary is attached only when the caller explicitly requests suggestions.
type Summary struct {
	Patches      int      `json:"patches"`
	Manual       int      `json:"manual"`
	Omitted      int      `json:"omitted"`
	Limit        int      `json:"limit"`
	Patch        string   `json:"patch,omitempty"`
	Fingerprints []string `json:"fingerprints"`
}

type Source struct {
	file           string
	lines          []string
	ended          bool
	valid          bool
	goInfo         *goFile
	pyYAML         bool
	javaRandom     bool
	tsBrowser      bool
	jsBindingsSafe bool
	lastSimpleLine int
}

func NewSource(file string, data []byte) *Source {
	s := &Source{file: file}
	if !safePath(file) || len(data) == 0 || !utf8.Valid(data) || len(data) > 8<<20 {
		return s
	}
	text := string(data)
	if strings.IndexByte(text, 0) >= 0 {
		return s
	}
	s.ended = strings.HasSuffix(text, "\n")
	s.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	s.valid = true
	ext := strings.ToLower(path.Ext(file))
	switch ext {
	case ".py":
		s.pyYAML = pyImport.MatchString(text) && !pyShadow.MatchString(text)
	case ".java":
		s.javaRandom = javaImport.MatchString(text) && !javaShadow.MatchString(text)
	case ".ts", ".tsx", ".js", ".jsx":
		s.jsBindingsSafe = !jsShadow.MatchString(text)
		s.tsBrowser = browserUse.MatchString(text) && s.jsBindingsSafe
	}
	if s.pyYAML || s.javaRandom || s.jsBindingsSafe {
		s.lastSimpleLine = s.simpleLines(ext == ".py")
	}
	return s
}

func safePath(p string) bool {
	if p == "" || p == "." || path.IsAbs(p) || path.Clean(p) != p || strings.HasPrefix(p, "../") ||
		p == ".." || strings.TrimSpace(p) != p || len(p) > 1024 || !utf8.ValidString(p) || strings.ContainsAny(p, "\\:\"") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if strings.EqualFold(part, ".git") || strings.TrimRight(part, " .") != part {
			return false
		}
	}
	for _, r := range p {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// Do not copy a nearby credential, long data literal or unrelated URL into
// a patch just to fill a context window.
var privateText = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|token|credential|authorization|bearer |private[ _-]?key|session[_-]?id|cookie|://|[a-zA-Z0-9+/_=-]{36,})`)

func safeLine(line string) bool {
	if len(line) > maxLineBytes || privateText.MatchString(line) {
		return false
	}
	for _, c := range line {
		if c != '\t' && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || unicode.In(c, unicode.Zl, unicode.Zp)) {
			return false
		}
	}
	return true
}

func (s *Source) at(n int) string {
	if n < 1 || n > len(s.lines) {
		return ""
	}
	v := s.lines[n-1]
	if n < len(s.lines) || s.ended {
		v = strings.TrimSuffix(v, "\r")
	}
	return v
}

func manual(i Issue) Suggestion {
	summary, check := guidance(i)
	return Suggestion{Rule: i.Rule, Fingerprint: i.Fingerprint, File: i.File, Line: i.Line,
		Lang: strings.TrimPrefix(strings.ToLower(path.Ext(i.File)), "."), Summary: summary, Check: check, Steps: manualSteps(i),
		Reason: "需要结合项目上下文判断，未生成补丁。", Confidence: "medium"}
}

func (s *Source) Suggest(i Issue) Suggestion {
	a := manual(i)
	if !s.valid || i.File != s.file || i.Line < 1 || i.Line > len(s.lines) {
		a.Reason = "没有可核对的源码位置，请打开原文件复核。"
		return a
	}
	old := s.at(i.Line)
	if strings.TrimSpace(old) != i.Snippet || i.Snippet == "" {
		a.Reason = "记录和当前原文不完全一致，可能有截断或改动。请重新核对。"
		return a
	}
	if !safeLine(old) {
		a.Reason = "该行可能含有敏感信息或超长内容，不在补丁中复制。"
		return a
	}
	var edits []Edit
	switch i.Rule {
	case "GO-TLS", "GO-WEAKRAND", "GO-HASH":
		if strings.EqualFold(path.Ext(i.File), ".go") {
			edits = s.goEdits(i)
		}
	default:
		edits = s.localEdits(i)
	}
	if len(edits) == 0 {
		return a
	}
	seen := make(map[int]bool)
	for _, e := range edits {
		if seen[e.Line] || e.Before != s.at(e.Line) || e.Before == e.After || !safeLine(e.Before) || !safeLine(e.After) {
			return a
		}
		seen[e.Line] = true
	}
	if !seen[i.Line] {
		return a
	}
	sort.Slice(edits, func(i, j int) bool { return edits[i].Line < edits[j].Line })
	ctx, ok := s.window(edits)
	if !ok {
		a.Reason = "紧邻内容无法安全写入补丁，请在原文件中手动修改。"
		return a
	}
	a.context = ctx
	a.Edits = make([]Edit, len(edits))
	for n, edit := range edits {
		a.Edits[n] = Edit{Line: edit.Line, Before: strings.Clone(edit.Before), After: strings.Clone(edit.After)}
	}
	a.Confidence = "high"
	a.Reason = "已核对当前源码和替换位置。建议且未验证，应用前请审阅差异。"
	a.Diff = combined([]Suggestion{a})
	return a
}

// Select retains the report's final order and original fingerprint after
// baseline filtering. Reserve limited slots for actual changes first.
func Select(candidates []Suggestion, limit int) ([]Suggestion, *Summary) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	limit = min(limit, MaxLimit)
	selected := make([]Suggestion, 0, min(len(candidates), limit))
	stats := &Summary{Limit: limit}
	seen := make(map[string]bool)
	used := make(map[string]map[int]string)
	for _, a := range candidates {
		if a.Diff == "" || seen[a.Fingerprint] || len(selected) >= limit {
			continue
		}
		lines := used[a.File]
		if lines == nil {
			lines = map[int]string{}
			used[a.File] = lines
		}
		conflict := false
		for _, e := range a.Edits {
			if prev, ok := lines[e.Line]; ok && prev != e.After {
				conflict = true
			}
		}
		if conflict {
			continue
		}
		for _, e := range a.Edits {
			lines[e.Line] = e.After
		}
		selected = append(selected, a)
		seen[a.Fingerprint] = true
		stats.Patches++
	}
	for _, a := range candidates {
		if len(selected) >= limit {
			break
		}
		if seen[a.Fingerprint] {
			continue
		}
		if a.Diff != "" {
			a.Diff = ""
			a.Edits = nil
			a.context = nil
			a.Confidence = "medium"
			a.Reason = "与另一条建议修改同一行。请先处理已有补丁，再检查此项。"
		}
		selected = append(selected, a)
		seen[a.Fingerprint] = true
		stats.Manual++
	}
	sort.SliceStable(selected, func(i, j int) bool { return selected[i].FindingIndex < selected[j].FindingIndex })
	stats.Omitted = len(candidates) - len(selected)
	stats.Patch = combined(selected)
	return selected, stats
}

type contextLine struct{ text, ending string }

func (s *Source) window(edits []Edit) (map[int]contextLine, bool) {
	ctx := map[int]contextLine{}
	for _, e := range edits {
		for _, d := range []int{-1, 1} {
			for offset := 0; offset <= 3; offset++ {
				n := e.Line + d*offset
				if n < 1 || n > len(s.lines) {
					break
				}
				line := s.at(n)
				if !safeLine(line) {
					if offset < 2 {
						return nil, false
					}
					break
				}
				ending := "\n"
				if n == len(s.lines) && !s.ended {
					ending = ""
				} else if strings.HasSuffix(s.lines[n-1], "\r") {
					ending = "\r\n"
				}
				ctx[n] = contextLine{strings.Clone(line), ending}
			}
		}
	}
	return ctx, true
}

// Merge overlapping context windows so adjacent changes in the same file can
// be reviewed and applied as one ordinary unified diff.
func combined(all []Suggestion) string {
	type patch struct {
		lines   map[int]contextLine
		changes map[int]string
	}
	files := map[string]*patch{}
	var names []string
	for _, s := range all {
		if len(s.context) == 0 || len(s.Edits) == 0 || s.Verified || s.Confidence != "high" {
			continue
		}
		p := files[s.File]
		if p == nil {
			p = &patch{map[int]contextLine{}, map[int]string{}}
			files[s.File] = p
			names = append(names, s.File)
		}
		for k, l := range s.context {
			p.lines[k] = l
		}
		for _, edit := range s.Edits {
			p.changes[edit.Line] = edit.After
		}
	}
	sort.Strings(names)
	var b strings.Builder
	writeLine := func(sign, txt, end string) {
		b.WriteString(sign)
		b.WriteString(txt)
		if end == "" {
			b.WriteString("\n\\ No newline at end of file\n")
		} else {
			b.WriteString(end)
		}
	}
	for _, file := range names {
		p := files[file]
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", file, file)
		var keys []int
		for n := range p.lines {
			keys = append(keys, n)
		}
		sort.Ints(keys)
		for i := 0; i < len(keys); {
			j := i + 1
			for j < len(keys) && keys[j] == keys[j-1]+1 {
				j++
			}
			fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", keys[i], j-i, keys[i], j-i)
			for _, n := range keys[i:j] {
				l := p.lines[n]
				if after, ok := p.changes[n]; ok {
					writeLine("-", l.text, l.ending)
					writeLine("+", after, l.ending)
				} else {
					writeLine(" ", l.text, l.ending)
				}
			}
			i = j
		}
	}
	return b.String()
}
