// PHP 纵深探测面回归：php://filter 包装器文件包含判定（base64 解码后比对）
// + 探针类已接入深度面预算口径。
package dast

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

// phpB64 把文本编成 base64（构造响应体用）。
func phpB64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// TestPHPFilterJudgeHit base64 解码含 `<?php` 且基线没有 → 命中。
func TestPHPFilterJudgeHit(t *testing.T) {
	body := "warning: include(): failed\n" + phpB64("<?php echo 'secret source'; ?>\n")
	resp := &Resp{Status: 200, Body: body}
	hit := judgeDeep("php-lfi", resp, "warning: include(): failed\n", Target{URL: "https://a.com/p?f=1", Param: "f"}, phpFilterProbes[0])
	if hit == nil {
		t.Fatal("base64 解码含 <?php 应命中")
	}
	if hit.Check != "php-filter-lfi" || hit.Severity != "high" {
		t.Fatalf("命中结构异常: %+v", hit)
	}
	if !strings.Contains(hit.Evidence, "<?php") {
		t.Fatalf("证据应写明解码命中特征: %s", hit.Evidence)
	}
}

// TestPHPFilterJudgeBaselineExcluded 基线里本来就有该特征 → 不算命中。
func TestPHPFilterJudgeBaselineExcluded(t *testing.T) {
	resp := &Resp{Status: 200, Body: phpB64("<?php echo 1; ?>")}
	if hit := judgeDeep("php-lfi", resp, "<?php", Target{}, phpFilterProbes[0]); hit != nil {
		t.Fatalf("基线已含该特征不应命中: %+v", hit)
	}
}

// TestPHPFilterJudgeSystemFile 解码命中 /etc/passwd 形态同样算。
func TestPHPFilterJudgeSystemFile(t *testing.T) {
	resp := &Resp{Status: 200, Body: phpB64("root:x:0:0:root:/root:/bin/bash\n")}
	hit := phpFilterFinding(resp, "", phpFilterProbes[2])
	if hit == nil {
		t.Fatal("解码含 passwd 特征应命中")
	}
}

// TestPHPFilterJudgeNoFalsePositive 正常页面（含 base64 资源/长哈希）不误报。
func TestPHPFilterJudgeNoFalsePositive(t *testing.T) {
	// 典型页面：内联 base64 图片 + 长 hex 串 + 普通文案。
	body := `<img src="data:image/png;base64,` + phpB64("\x89PNG\r\n\x1a\npngdata") + `">` +
		`<script>var s="` + strings.Repeat("abcd", 20) + `";</script>`
	resp := &Resp{Status: 200, Body: body}
	if hit := judgeDeep("php-lfi", resp, "", Target{}, phpFilterProbes[0]); hit != nil {
		t.Fatalf("普通页面不应误报: %+v", hit)
	}
	// 非 base64 长度的候选（%4 != 0）与空正文也不应崩。
	if hit := phpFilterFinding(&Resp{Status: 200, Body: "abcdefghijklmnopq"}, "", ""); hit != nil {
		t.Fatalf("长度非 4 倍数不应命中: %+v", hit)
	}
	if hit := phpFilterFinding(&Resp{Status: 200, Body: ""}, "", ""); hit != nil {
		t.Fatalf("空正文不应命中: %+v", hit)
	}
	if hit := phpFilterFinding(nil, "", ""); hit != nil {
		t.Fatalf("nil 响应不应命中: %+v", hit)
	}
}

// TestPHPFilterProbesInDeepBudget 探针类进深度面（序列类表与预算口径同源）。
func TestPHPFilterProbesInDeepBudget(t *testing.T) {
	found := false
	for _, dc := range deepProbeClasses() {
		if dc.Kind == "php-lfi" {
			found = true
			if len(dc.Values) != len(phpFilterProbes) {
				t.Fatalf("探针数与类表不一致: %d vs %d", len(dc.Values), len(phpFilterProbes))
			}
		}
	}
	if !found {
		t.Fatal("php-lfi 探针类未接入深度面")
	}
	// 预算口径必须把 php-lfi 算进去（否则进度条/测试上界漂移）。
	withPHP := maxURLRequestsPerParam(DefaultOptions())
	off := false
	o2 := DefaultOptions()
	o2.DeepProbes = &off
	if maxURLRequestsPerParam(o2) >= withPHP {
		t.Fatalf("关闭深度面后预算应更小: %d vs %d", maxURLRequestsPerParam(o2), withPHP)
	}
}

// urlRecFetcher 记录请求 URL 的桩（探针形态断言用）。
type urlRecFetcher struct {
	urls []string
}

func (f *urlRecFetcher) GetSmall(u string) *Resp {
	f.urls = append(f.urls, u)
	return &Resp{Status: 200, Body: "ok"}
}
func (f *urlRecFetcher) PostFormSmall(string, map[string]string) *Resp {
	return &Resp{Status: 200, Body: "ok"}
}
func (f *urlRecFetcher) PostRawSmall(string, string, string) *Resp { return nil }
func (f *urlRecFetcher) PostMultipartSmall(string, string, string, string, map[string]string) *Resp {
	return nil
}

// TestPHPFilterProbeEndToEnd 探针实际发到参数上（URL 形态正确、只读单发）。
func TestPHPFilterProbeEndToEnd(t *testing.T) {
	f := &urlRecFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	opts.CRLF = false
	opts.MaxProbesPerClass = len(phpFilterProbes)
	r := New(f, opts)
	r.probeSequences(Target{URL: "https://a.com/view?f=1", Param: "f"}, "", new(int), 0)

	// 探针经 setParam 做 url.Values 编码发出，所以按「编码后形态」比对。
	want := url.QueryEscape(phpFilterProbes[0])
	found := false
	for _, u := range f.urls {
		if strings.Contains(u, want) || strings.Contains(u, "php%3A%2F%2Ffilter") {
			found = true
		}
	}
	if !found {
		t.Fatalf("应发出 php://filter 探针请求，实得 %d 个 URL", len(f.urls))
	}
	if len(f.urls) > maxURLRequestsPerParam(opts) {
		t.Fatalf("请求数 %d 超出预算 %d", len(f.urls), maxURLRequestsPerParam(opts))
	}
}
