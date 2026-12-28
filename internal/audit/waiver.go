// 审计豁免（AU-04）：把「已确认的误报/已接受风险」从结果里摘掉，且留痕。
//
// 两个来源，同一套匹配语义（按规则 ID 精确或前缀通配）：
//   - 配置级：.sitelens.yml 的 audit.waivers（规则 + 文件 glob + 理由）；
//   - 源码内联：注释里写 `sitelens:ignore` / `sitelens:ignore GO-TLS`
//     （同一行生效），`sitelens:ignore-next-line` 作用于下一行。
//
// 被豁免的发现不进 findings / by_severity，但计数与清单写进报告
// （Report.Waived，additive 字段：无豁免时省略）——豁免必须可审计，
// 不能静默吞掉告警。
package audit

import (
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// WaiverHit 一条被豁免的发现（留痕用）。
type WaiverHit struct {
	Rule   string `json:"rule"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Source string `json:"source"` // config | inline
	Reason string `json:"reason,omitempty"`
}

// WaiverReport 豁免汇总（Report.Waived）。
type WaiverReport struct {
	Count int         `json:"count"`
	Items []WaiverHit `json:"items,omitempty"`
}

// inlineWaiverRe 行内豁免指令：`sitelens:ignore[-next-line] [RULE[,RULE...]]`。
// 只吃规则 ID 字符集，避免把注释后面的正文吞进规则名。
var inlineWaiverRe = regexp.MustCompile(`sitelens:ignore(-next-line)?(?:[\s:]+([A-Za-z0-9_*-]+(?:[\s,]+[A-Za-z0-9_*-]+)*))?`)

// collectInlineWaivers 从源码行里抽出内联豁免指令。
// 返回 行号（1 起）→ 规则模式列表；`*` 表示不限规则。
func collectInlineWaivers(lines []string) map[int][]string {
	out := map[int][]string{}
	for i, line := range lines {
		m := inlineWaiverRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		target := i + 1 // 同行
		if m[1] != "" {
			target = i + 2 // 下一行
		}
		keys := []string{"*"}
		if rest := strings.TrimSpace(m[2]); rest != "" {
			parsed := parseWaiverRules(rest)
			if len(parsed) > 0 {
				keys = parsed
			}
		}
		out[target] = append(out[target], keys...)
	}
	return out
}

// parseWaiverRules 把「GO-TLS,GO-HASH」拆成大写规则模式列表。
func parseWaiverRules(s string) []string {
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	}) {
		tok = strings.ToUpper(strings.TrimSpace(tok))
		if tok == "" {
			continue
		}
		if tok != "*" && !validWaiverRuleToken(tok) {
			continue
		}
		out = append(out, tok)
	}
	return out
}

// validWaiverRuleToken 规则模式只允许字母数字、下划线、连字符与结尾通配符。
func validWaiverRuleToken(tok string) bool {
	body := tok
	if strings.HasSuffix(body, "*") {
		body = strings.TrimSuffix(body, "*")
	}
	if body == "" {
		return false
	}
	for _, r := range body {
		if !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

// waiverRuleMatch 规则 ID 与模式是否匹配（精确、前缀通配 `GO-*`、`*`）。
func waiverRuleMatch(pattern, ruleID string) bool {
	p := strings.ToUpper(strings.TrimSpace(pattern))
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	if p == "" {
		return false // 空规则不匹配任何东西（写漏 rule 不能变成「豁免全站」）
	}
	if p == "*" {
		return true
	}
	if strings.HasSuffix(p, "*") {
		return strings.HasPrefix(id, strings.TrimSuffix(p, "*"))
	}
	return p == id
}

// waiverFileMatch 文件路径与 glob 是否匹配（斜杠相对路径；空 = 任意文件）。
func waiverFileMatch(glob, rel string) bool {
	g := strings.TrimSpace(glob)
	if g == "" || g == "*" {
		return true
	}
	if ok, _ := path.Match(g, rel); ok {
		return true
	}
	// 也允许按「任意目录下的同名文件」写：`*/config.php`、`config.php`
	if ok, _ := path.Match(g, path.Base(rel)); ok {
		return true
	}
	return path.Base(g) == path.Base(rel) && !strings.Contains(g, "/")
}

// waiveFindings 按内联指令与配置豁免过滤发现，返回保留的发现与豁免汇总。
func waiveFindings(findings []Finding, wcfg []config.WaiverConfig,
	inline map[string]map[int][]string) ([]Finding, *WaiverReport) {
	if len(wcfg) == 0 && len(inline) == 0 {
		return findings, nil
	}
	rep := &WaiverReport{}
	used := make([]int, len(wcfg)) // 配置项已豁免条数（Count 上限用）
	kept := make([]Finding, 0, len(findings))
	for _, f := range findings {
		hit, idx, ok := matchWaiver(f, wcfg, inline, used)
		if !ok {
			kept = append(kept, f)
			continue
		}
		if idx >= 0 {
			used[idx]++
		}
		rep.Count++
		rep.Items = append(rep.Items, hit)
	}
	if rep.Count == 0 {
		return findings, nil
	}
	// 留痕顺序固定（文件 → 行 → 规则），保证同一输入两次输出逐字节一致。
	sort.SliceStable(rep.Items, func(i, j int) bool {
		a, b := rep.Items[i], rep.Items[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Rule < b.Rule
	})
	return kept, rep
}

// matchWaiver 单条发现的豁免判定（先内联后配置）。idx = 命中的配置项下标
// （-1 表示内联豁免）；Count 上限已用尽的配置项不再生效。
func matchWaiver(f Finding, wcfg []config.WaiverConfig,
	inline map[string]map[int][]string, used []int) (WaiverHit, int, bool) {
	if fileDirs, ok := inline[f.File]; ok {
		for _, pat := range fileDirs[f.Line] {
			if waiverRuleMatch(pat, f.Rule) {
				return WaiverHit{Rule: f.Rule, File: f.File, Line: f.Line, Source: "inline"}, -1, true
			}
		}
	}
	for i, w := range wcfg {
		if !waiverRuleMatch(w.Rule, f.Rule) || !waiverFileMatch(w.File, f.File) {
			continue
		}
		if w.Count > 0 && i < len(used) && used[i] >= w.Count {
			continue // 豁免额度用尽：剩下照报，避免整类规则被一条配置清空
		}
		return WaiverHit{Rule: f.Rule, File: f.File, Line: f.Line,
			Source: "config", Reason: strings.TrimSpace(w.Reason)}, i, true
	}
	return WaiverHit{}, -1, false
}
