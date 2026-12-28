package offlinereport

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func sampleDocument() Document {
	score := 86
	return Document{
		Site: "library.example", Title: "山海图书馆 · 读者服务中心", Version: "演示数据",
		ScannedAt: "2026-12-28T11:52:14+08:00", Duration: "24.36 s", Status: 200,
		Grade: "B", Score: &score, HasDetails: true, RawCount: 12,
		Sections: []Section{
			{Name: "配置复核", Items: []Item{
				{Title: "共享文档的访问权限需要复核", Severity: "high", Source: "配置复核", Locations: 2, Evidence: 2, Advice: "确认每份共享文档的受众，移除已经失效的授权，并记录复核人和复核日期。"},
				{Title: "部分页面未采用统一的隐私声明", Severity: "medium", Source: "配置复核", Locations: 3, Evidence: 3, Advice: "对齐服务条款的版本和生效日期，确保读者在不同页面看到相同的声明。"},
				{Title: "静态资源的缓存期限未统一", Severity: "low", Source: "配置复核", Locations: 4, Evidence: 2, Advice: "按资源类别核对缓存期限，确认更新后展示的是当前版本。"},
				{Title: "公共服务联系方式缺少值班说明", Severity: "info", Source: "配置复核", Locations: 1, Evidence: 1, Advice: "在服务说明中补充值班安排。"},
			}},
			{Name: "交付检查", Items: []Item{
				{Title: "过期共享链接的撤销记录不完整", Severity: "high", Source: "交付检查", Locations: 1, Evidence: 1, Advice: "核对有效期和撤销记录，记录复核结果。"},
				{Title: "备份恢复演练记录待补齐", Severity: "medium", Source: "交付检查", Locations: 1, Evidence: 1},
				{Title: "归档文档缺少保留期限", Severity: "medium", Source: "交付检查", Locations: 1, Evidence: 1},
				{Title: "变更记录的版本号格式不一致", Severity: "low", Source: "交付检查", Locations: 1, Evidence: 1},
			}},
		},
		Technologies: []Technology{
			{Name: "Web Components", Category: "前端组件", Confidence: 94},
			{Name: "SVG", Category: "图形", Version: "2", Confidence: 100},
			{Name: "OpenType", Category: "排版", Confidence: 85},
			{Name: "HTML", Version: "5", Category: "标记语言", Confidence: 100},
		},
		References: []Reference{
			{Title: "共享资料保留期限复核", Severity: "medium", Identifier: "DEMO-001", Technology: "文档服务", Verdict: "待核对"},
			{Title: "文档存档策略更新说明", Severity: "info", Identifier: "DEMO-002", Technology: "归档服务", Verdict: "信息提示"},
		},
	}
}

func TestDocumentIsSelfContained(t *testing.T) {
	data := sampleDocument()
	h := Render(data)
	for _, text := range []string{"<!doctype html>", data.Site, "8 项 / 原始 12 条", "配置复核", "交付检查", "2026.12.28", "复核批注", "安全响应头", "技术清单", "关联情报", "connect-src 'none'", "base-uri 'none'", "HTML 报告"} {
		if !strings.Contains(h, text) {
			t.Errorf("missing %q in %d-byte report", text, len(h))
		}
	}
	if strings.Contains(h, "ZgotmplZ") {
		t.Fatal("unsafe template substitution")
	}
	if regexp.MustCompile("(?i)<(?:link|iframe|img|script)[^>]+(?:href|src)=").MatchString(h) {
		t.Fatal("unexpected external resource")
	}
	if strings.Contains(controller, "fetch(") || strings.Contains(controller, "XMLHttpRequest") || strings.Contains(controller, ".innerHTML") {
		t.Fatal("reader must stay local and not evaluate dynamic markup")
	}
	scriptPart := regexp.MustCompile("(?s)<script>(.*?)</script>").FindStringSubmatch(h)
	if len(scriptPart) != 2 {
		t.Fatal("missing reader")
	}
	sum := sha256.Sum256([]byte(strings.ReplaceAll(scriptPart[1], "\r\n", "\n")))
	// Go's HTML template may encode a plus in the content attribute.
	if !strings.Contains(strings.ReplaceAll(h, "&#43;", "+"), "sha256-"+base64.StdEncoding.EncodeToString(sum[:])) {
		t.Fatal("CSP hash mismatch")
	}
}

func TestPlainTextAndSeverity(t *testing.T) {
	d := sampleDocument()
	const suspicious = "</script><img src=x onerror=alert(1)>"
	d.Site = suspicious
	d.Title = suspicious
	d.Sections[0].Items[0].Title = suspicious
	d.Sections[0].Items[0].Advice = suspicious
	d.Sections[0].Items[0].Severity = suspicious
	d.References[0].Identifier = suspicious
	d.Technologies[0].Category = suspicious
	h := Render(d)
	if strings.Contains(h, suspicious) || strings.Count(h, "<script") != 2 || !strings.Contains(h, "&lt;/script&gt;") {
		t.Fatal("unsafe output")
	}
	if !strings.Contains(h, "data-severity=\"info\"") {
		t.Fatal("unrecognized severity did not fall back")
	}
}

func TestAggregateCountsAndIdentity(t *testing.T) {
	d := sampleDocument()
	v := prepare(d)
	if v.Total != 8 || v.Priority != 2 || len(v.Levels) != 5 || v.Levels[2].Count != 3 {
		t.Fatal("unexpected report counts")
	}
	if v.ID != prepare(d).ID || len(v.ID) != 24 {
		t.Fatal("unstable report id")
	}
	d.Site = "archive.example"
	if v.ID == prepare(d).ID {
		t.Fatal("unrelated report id was reused")
	}
	d.HasDetails = false
	h := Render(d)
	if strings.Contains(h, "id=\"chart\"") || !strings.Contains(h, "无详细结果数据") {
		t.Fatal("missing detail misrepresented")
	}
	score := 0
	h = Render(Document{HasDetails: true, Score: &score})
	if !strings.Contains(h, "0 分") || !strings.Contains(h, "当前记录没有已验证发现") || strings.Contains(h, "NaN") {
		t.Fatal("empty or zero report not rendered correctly")
	}
}

// Optional visual fixtures use fictional records only. Normal tests write
// nothing to the checkout. Set SITELENS_REPORT_SAMPLES to an output directory
// when exercising the saved file in a browser.
func TestReaderFixtures(t *testing.T) {
	dir := os.Getenv("SITELENS_REPORT_SAMPLES")
	if dir == "" {
		dir = t.TempDir()
	}
	sample := sampleDocument()
	long := sampleDocument()
	long.Site = "reader.very-long-department-name.library.example"
	long.Title = "页面尺寸和分页检查 · 示例记录"
	for i := 0; i < 130; i++ {
		long.Sections[1].Items = append(long.Sections[1].Items, Item{Title: fmt.Sprintf("复核事项 %03d", i+1), Severity: "low", Advice: "补充复核材料。"})
		long.Technologies = append(long.Technologies, Technology{Name: fmt.Sprintf("示例技术 %03d", i+1), Category: "图形"})
		long.References = append(long.References, Reference{Title: fmt.Sprintf("公开参考项 %03d", i+1), Identifier: fmt.Sprintf("ITEM-%03d", i+1)})
	}
	long.RawCount += 130
	unsafeText := sampleDocument()
	unsafeText.Title = "含有特殊字符 </script> & <b>原样文字</b>"
	unsafeText.Sections[0].Items[0].Advice = "示例 [.*] (只读) <img src=x onerror=alert(1)>"
	for name, d := range map[string]Document{
		"reader": sample, "long": long, "special": unsafeText,
		"empty":   {Site: "empty.example", HasDetails: true, Partial: true, Version: "演示数据"},
		"summary": {Site: "archive.example", Grade: "B", Version: "演示数据"},
	} {
		out := Render(d)
		if !strings.Contains(out, "id=\"review-data\"") {
			t.Fatalf("invalid output %s", name)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(out), 0600); err != nil {
			t.Fatal(err)
		}
	}
}
