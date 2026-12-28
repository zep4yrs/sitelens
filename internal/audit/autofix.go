package audit

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf16"

	"cnb.cool/feng-qiao/sitelens/internal/autofix"
	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// AddSuggestions enriches an existing report after baseline filtering. A Web
// upload reuses the already loaded in-memory text. CLI access is confined to
// the audited directory, one file at a time, without retaining it in JSON.
func AddSuggestions(rep *Report, root string, cfg config.AutoFixConfig) {
	if rep == nil || !cfg.Enabled {
		return
	}
	byFile := map[string][]int{}
	for index, f := range rep.Findings {
		byFile[f.File] = append(byFile[f.File], index)
	}
	var dir *os.Root
	single := ""
	if rep.Contents == nil && root != "" {
		if stat, err := os.Stat(root); err == nil && !stat.IsDir() {
			single = filepath.Base(root)
			root = filepath.Dir(root)
		}
		dir, _ = os.OpenRoot(root)
		if dir != nil {
			defer dir.Close()
		}
	}
	candidates := make([]autofix.Suggestion, len(rep.Findings))
	for file, indexes := range byFile {
		var data []byte
		if rep.Contents != nil {
			data = []byte(rep.Contents[file])
		} else if dir != nil && (single == "" || single == file) {
			data = readFixSource(dir, file)
		}
		source := autofix.NewSource(file, data)
		for _, k := range indexes {
			f := rep.Findings[k]
			candidate := source.Suggest(autofix.Issue{Rule: f.Rule, Fingerprint: Fingerprint(f), File: f.File, Line: f.Line, Snippet: f.Snippet, Advice: f.Advice})
			candidate.FindingIndex = k
			candidates[k] = candidate
		}
	}
	rep.Suggestions, rep.AutoFix = autofix.Select(candidates, cfg.MaxSuggestions)
	rep.AutoFix.Fingerprints = make([]string, len(candidates))
	for n, c := range candidates {
		rep.AutoFix.Fingerprints[n] = c.Fingerprint
	}
	rep.sarifFixes = cfg.SARIFFixes
}

func readFixSource(dir *os.Root, file string) []byte {
	if !filepath.IsLocal(file) || strings.ContainsAny(file, "\\:") {
		return nil
	}
	rel := filepath.FromSlash(file)
	st, err := dir.Lstat(rel)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return nil
	}
	fp, err := dir.Open(rel)
	if err != nil {
		return nil
	}
	defer fp.Close()
	data, err := io.ReadAll(io.LimitReader(fp, (8<<20)+1))
	if err != nil || len(data) > 8<<20 {
		return nil
	}
	return data
}

// SARIF 2.1.0 uses one-based UTF-16 columns with an exclusive end. Replacing
// only the content of each line preserves its terminator, including EOF.
type sarifFix struct {
	Description     sarifText     `json:"description"`
	ArtifactChanges []sarifChange `json:"artifactChanges"`
}
type sarifChange struct {
	Location     sarifArtifactLocation `json:"artifactLocation"`
	Replacements []sarifReplacement    `json:"replacements"`
}
type sarifReplacement struct {
	Deleted  sarifEditRegion `json:"deletedRegion"`
	Inserted sarifText       `json:"insertedContent"`
}
type sarifEditRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

func (r *Report) allowedFixes() map[int]sarifFix {
	if !r.sarifFixes {
		return nil
	}
	out := map[int]sarifFix{}
	for _, s := range r.Suggestions {
		if s.Confidence != "high" || s.Verified || len(s.Edits) == 0 || s.Diff == "" || s.FindingIndex < 0 || s.FindingIndex >= len(r.Findings) {
			continue
		}
		f := r.Findings[s.FindingIndex]
		if s.File != f.File || s.Line != f.Line || s.Rule != f.Rule || s.Fingerprint != Fingerprint(f) {
			continue
		}
		c := sarifChange{Location: sarifArtifactLocation{URI: normalizeSARIFURI(s.File)}}
		valid := true
		for _, e := range s.Edits {
			if e.Line <= 0 || strings.ContainsAny(e.Before+e.After, "\r\n") || e.Before == "" {
				valid = false
				break
			}
			c.Replacements = append(c.Replacements, sarifReplacement{sarifEditRegion{e.Line, 1, e.Line, 1 + len(utf16.Encode([]rune(e.Before)))}, sarifText{Text: e.After}})
		}
		if !valid {
			continue
		}
		sort.Slice(c.Replacements, func(i, j int) bool { return c.Replacements[i].Deleted.StartLine < c.Replacements[j].Deleted.StartLine })
		out[s.FindingIndex] = sarifFix{Description: sarifText{Text: "建议且未验证 · " + s.Summary}, ArtifactChanges: []sarifChange{c}}
	}
	return out
}
