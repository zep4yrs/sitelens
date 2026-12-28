package audit

import (
	"crypto/sha256"
	"fmt"
	"path"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/autofix"
	"cnb.cool/feng-qiao/sitelens/internal/offlinereport"
)

// ReviewHTML deliberately constructs a separate presentation model. It does
// not serialize the code viewer, snippets, matches, diffs or patch text.
func ReviewHTML(rep *Report, version string) string {
	meta := &offlinereport.AuditSummary{Files: rep.Files, Lines: rep.Lines}
	d := offlinereport.Document{Site: "源码复核记录", Title: "修改前核对建议，修改后记录回归结果。", Version: version, HasDetails: true, Audit: meta}
	if rep.AutoFix != nil {
		meta.Suggested, meta.Manual, meta.Omitted = rep.AutoFix.Patches, rep.AutoFix.Manual, rep.AutoFix.Omitted
	}
	if rep.Diff != nil {
		meta.Comparison = fmt.Sprintf("与前次记录相比，新增 %d 项，本次未再出现 %d 项。文件或行号变化也会影响匹配。", rep.Diff.New, rep.Diff.Fixed)
	}
	byIndex := map[int]autofix.Suggestion{}
	for _, s := range rep.Suggestions {
		byIndex[s.FindingIndex] = s
	}
	sections := [3]offlinereport.Section{{Name: "已生成补丁建议"}, {Name: "需手工判断"}, {Name: "其余审计线索"}}
	identity := sha256.New()
	for index, f := range rep.Findings {
		fp := Fingerprint(f)
		fmt.Fprintln(identity, fp)
		loc := path.Clean(strings.ReplaceAll(f.File, "\\", "/"))
		if path.IsAbs(loc) || strings.HasPrefix(loc, "../") || strings.Contains(loc, ":") {
			loc = path.Base(loc)
		}
		guidance := &offlinereport.ReviewGuidance{Location: fmt.Sprintf("%s · 第 %d 行", loc, f.Line), Kind: "待复核", Check: "核对原始代码及预期行为，再填写人工复核记录。"}
		item := offlinereport.Item{Title: f.Title, Severity: f.Severity, Source: f.Rule, Advice: f.Advice, Review: guidance}
		group := 2
		if s, ok := byIndex[index]; ok && s.Fingerprint == fp {
			item.Advice = s.Summary
			guidance.Check = s.Check
			guidance.Steps = s.Steps
			group = 1
			guidance.Kind = "人工判断"
			if s.Diff != "" && s.Confidence == "high" {
				group = 0
				guidance.Kind = "补丁建议 · 未验证"
			}
		}
		sections[group].Items = append(sections[group].Items, item)
	}
	for _, section := range sections {
		if len(section.Items) > 0 {
			d.Sections = append(d.Sections, section)
		}
	}
	meta.Identity = fmt.Sprintf("%x", identity.Sum(nil))
	return offlinereport.Render(d)
}
