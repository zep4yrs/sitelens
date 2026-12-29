package server

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/offlinereport"
	"cnb.cool/feng-qiao/sitelens/internal/store"
)

// sevClass 严重度白名单映射：仅允许固定枚举进入 class 属性位，
// 其余一律降级为 info（防御插件/模板/历史回灌注入自由串——SEC-4 加固）。
// 展示位（SeverityZh 中文原文）不经此函数，直接 esc 输出。
func sevClass(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}

// nucleiSchedSummary 从 extras.nuclei 提取模板调度摘要（单一来源，HTML/MD 共用）。
// 这是「指纹受影响 CVE 反查模板并提权」通道的唯一在线读数：
// cve_total 为 0 说明指纹没对上情报，cve_hits 为 0 说明模板池里没有声明
// 这些 CVE 的模板——两者分开列，才看得出预算是被 CVE 通道、tag 命中
// 还是 LRU 轮转吃掉的。字段缺失（旧记录 / 模块未跑）返回空串。
func nucleiSchedSummary(extras map[string]any) string {
	if extras == nil {
		return ""
	}
	m, ok := extras["nuclei"].(map[string]any)
	if !ok {
		return ""
	}
	num := func(k string) int {
		switch v := m[k].(type) {
		case int:
			return v
		case int64:
			return int(v)
		case float64:
			return int(v)
		}
		return 0
	}
	var srcs []string
	if sm, ok := m["sources"].(map[string]int); ok {
		keys := make([]string, 0, len(sm))
		for k := range sm {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			srcs = append(srcs, fmt.Sprintf("%s %d", k, sm[k]))
		}
	}
	parts := []string{
		fmt.Sprintf("候选池 %d", num("index_total")),
		fmt.Sprintf("tag 命中 %d", num("tag_hits")),
		fmt.Sprintf("受影响 CVE %d", num("cve_total")),
		fmt.Sprintf("CVE 命中模板 %d", num("cve_hits")),
		fmt.Sprintf("本轮选入 %d/%d", num("selected"), num("budget")),
	}
	if len(srcs) > 0 {
		parts = append(parts, "来源 "+strings.Join(srcs, " · "))
	}
	return strings.Join(parts, " · ")
}

// htmlReport is the only HTML export. Its reader gets display fields, never
// the original record, request data, credentials or replay commands.
func htmlReport(rec *store.ScanRecord) string {
	d := offlinereport.Document{Version: Version}
	if rec == nil {
		return offlinereport.Render(d)
	}
	// Keep the report identifiable without sharing URL userinfo or parameters.
	if u, err := url.Parse(rec.URL); err == nil && u.Hostname() != "" {
		d.Site = u.Host
	} else if u, err := url.Parse("//" + strings.TrimSpace(rec.Host)); err == nil {
		d.Site = u.Host
	}
	d.Title = rec.Title
	d.ScannedAt = rec.ScannedAt
	d.Status = rec.Status
	d.Grade = rec.SecurityGrade
	if rec.Duration > 0 {
		d.Duration = strconv.FormatFloat(rec.Duration, 'f', 2, 64) + " s"
	}
	r := rec.Result
	if r == nil {
		return offlinereport.Render(d)
	}
	d.HasDetails = true
	d.Partial = r.Error != ""
	if d.ScannedAt == "" {
		d.ScannedAt = r.ScannedAt
	}
	if d.Title == "" {
		d.Title = r.Title
	}
	if r.Security != nil {
		d.Grade, d.Score = r.Security.Grade, &r.Security.Score
	}
	for _, t := range r.Technologies {
		cats := make([]string, 0, len(t.Categories))
		for _, c := range t.Categories {
			cats = append(cats, categoryName(c))
		}
		d.Technologies = append(d.Technologies, offlinereport.Technology{
			Name: t.Name, Version: t.Version, Category: strings.Join(cats, " / "), Confidence: t.Confidence,
		})
	}
	d.RawCount = len(r.Verified)
	order, bySource := splitBySrc(mergeVerified(r.Verified))
	for _, source := range order {
		section := offlinereport.Section{Name: srcLabel(source)}
		for _, g := range bySource[source] {
			section.Items = append(section.Items, offlinereport.Item{
				Title: g.Title, Severity: g.Severity, Source: g.srcSummary(), Advice: g.Advice,
				Locations: len(g.URLs), Evidence: len(g.Evidence),
			})
		}
		d.Sections = append(d.Sections, section)
	}
	d.Schedule = nucleiSchedSummary(r.Extras)
	for _, v := range r.Vulnerabilities {
		d.References = append(d.References, offlinereport.Reference{
			Title: v.Name, Technology: v.Tech, Identifier: v.CVE, Severity: v.Severity,
			Label: v.SeverityZh, Verdict: v.Verdict, KEV: v.KEV,
		})
	}
	return offlinereport.Render(d)
}

// mdCell Markdown 表格单元格转义：竖线断列、换行断行、尖括号防 HTML/脚本注入。
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

func maskURLs(urls []string) []string {
	out := make([]string, len(urls))
	for i, u := range urls {
		out[i] = maskUserinfo(u)
	}
	return out
}

// markdownReport Markdown 报告（/api/export/{id}?fmt=md）：结构与 htmlReport
// 对齐，便于直接贴进 wiki / 工单 / 交付文档。
func markdownReport(rec *store.ScanRecord) string {
	var b strings.Builder
	b.WriteString("# SiteLens 扫描报告\n\n")
	b.WriteString("- 目标：" + mdCell(maskUserinfo(rec.URL)) + "（" + mdCell(rec.Host) + "）\n")
	b.WriteString("- 扫描时间：" + rec.ScannedAt + "｜耗时 " + strconv.FormatFloat(rec.Duration, 'f', 2, 64) + "s\n")
	b.WriteString("- 标题：" + mdCell(rec.Title) + "｜HTTP " + strconv.Itoa(rec.Status) + "\n")
	sec := rec.SecurityGrade
	if rec.Result != nil && rec.Result.Security != nil {
		sec = fmt.Sprintf("%s（%d 分）", rec.Result.Security.Grade, rec.Result.Security.Score)
	}
	b.WriteString("- 安全评分：" + sec + "\n\n")
	if rec.Result == nil {
		b.WriteString("> 无详细结果数据。\n")
		return b.String()
	}

	// 技术清单
	techs := rec.Result.Technologies
	b.WriteString("## 识别技术（" + strconv.Itoa(len(techs)) + "）\n\n")
	if len(techs) == 0 {
		b.WriteString("无\n\n")
	} else {
		b.WriteString("| 技术 | 版本 | 置信度 | 类别 |\n|---|---|---|---|\n")
		for _, t := range techs {
			cats := make([]string, 0, len(t.Categories))
			for _, c := range t.Categories {
				cats = append(cats, categoryName(c))
			}
			b.WriteString("| " + mdCell(t.Name) + " | " + mdCell(t.Version) + " | " + strconv.Itoa(t.Confidence) + "% | " + mdCell(strings.Join(cats, " / ")) + " |\n")
		}
		b.WriteString("\n")
	}

	// 已验证发现（按 (check, host, path) 归并 + 按来源分列）
	groups := mergeVerified(rec.Result.Verified)
	b.WriteString("## 已验证发现（" + strconv.Itoa(len(groups)) + " 项 / 原始 " + strconv.Itoa(len(rec.Result.Verified)) + " 条）\n\n")
	if len(groups) == 0 {
		b.WriteString("无\n\n")
	} else {
		order, bySrc := splitBySrc(groups)
		for _, src := range order {
			rows := bySrc[src]
			b.WriteString("### " + srcLabel(src) + "（" + strconv.Itoa(len(rows)) + "）\n\n")
			b.WriteString("| 严重度 | 来源 | 标题 | URL | 证据 | 建议 |\n|---|---|---|---|---|---|\n")
			for _, g := range rows {
				b.WriteString("| " + sevClass(g.Severity) + " | " + mdCell(g.srcSummary()) + " | " + mdCell(g.Title) +
					" | " + mdCell(strings.Join(maskURLs(g.URLs), " ")) + " | " + mdCell(strings.Join(g.Evidence, "；")) +
					" | " + mdCell(g.Advice) + " |\n")
			}
			b.WriteString("\n")
		}
	}

	// 配置卫生（extras.hygiene）：配置事实，与漏洞验证分列
	if hyg, ok := rec.Result.Extras["hygiene"].([]map[string]any); ok && len(hyg) > 0 {
		b.WriteString("## 配置卫生（" + strconv.Itoa(len(hyg)) + "，非漏洞验证）\n\n")
		b.WriteString("| 严重度 | 检测项 | URL | 证据 | 建议 |\n|---|---|---|---|---|\n")
		for _, v := range hyg {
			sev, _ := v["severity"].(string)
			tit, _ := v["title"].(string)
			u, _ := v["url"].(string)
			ev, _ := v["evidence"].(string)
			ad, _ := v["advice"].(string)
			b.WriteString("| " + sevClass(sev) + " | " + mdCell(tit) + " | " + mdCell(maskUserinfo(u)) + " | " + mdCell(ev) + " | " + mdCell(ad) + " |\n")
		}
		b.WriteString("\n")
	}

	// 模板调度可见性（extras.nuclei）
	if sched := nucleiSchedSummary(rec.Result.Extras); sched != "" {
		b.WriteString("## 模板调度\n\n" + sched + "\n\n")
	}

	// 漏洞情报
	vulns := rec.Result.Vulnerabilities
	b.WriteString("## 漏洞情报关联（" + strconv.Itoa(len(vulns)) + "）\n\n")
	if len(vulns) == 0 {
		b.WriteString("无\n\n")
	} else {
		b.WriteString("| 严重度 | 技术 | CVE | 名称 | 判定 | KEV |\n|---|---|---|---|---|---|\n")
		for _, v := range vulns {
			kev := ""
			if v.KEV {
				kev = "KEV!"
			}
			b.WriteString("| " + mdCell(v.SeverityZh) + " | " + mdCell(v.Tech) + " | " + mdCell(v.CVE) + " | " + mdCell(v.Name) + " | " + mdCell(v.Verdict) + " | " + kev + " |\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("> 由 SiteLens " + Version + " 生成；发现为辅助人工复查线索，非最终判决。\n")
	return b.String()
}
