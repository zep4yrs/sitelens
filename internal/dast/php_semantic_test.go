// PHP 语义类黑盒回归：模板注入 / 反序列化入口判定与预算接入。
package dast

import (
	"strings"
	"testing"
)

// TestPHPSSTIJudgeHit 响应回显求值乘积且基线没有 → 命中。
func TestPHPSSTIJudgeHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<h1>Hello " + phpSSTIResult + "</h1>"}
	hit := judgeDeep("php-ssti", resp, "<h1>Hello</h1>",
		Target{URL: "https://a.com/p?name=1", Param: "name"}, phpSSTIProbes[0])
	if hit == nil {
		t.Fatal("回显求值乘积应命中 php-ssti")
	}
	if hit.Check != "php-ssti" || hit.Severity != "high" {
		t.Fatalf("命中结构异常: %+v", hit)
	}
}

// TestPHPSSTIJudgeReflectedNoHit 探针原样回显（未求值）不算命中。
func TestPHPSSTIJudgeReflectedNoHit(t *testing.T) {
	body := "<h1>Hello " + phpSSTIProbes[0] + "</h1>"
	resp := &Resp{Status: 200, Body: body}
	if hit := judgeDeep("php-ssti", resp, "<h1>Hello</h1>",
		Target{URL: "https://a.com/p?name=1", Param: "name"}, phpSSTIProbes[0]); hit != nil {
		t.Fatalf("原样回显不算命中: %+v", hit)
	}
}

// TestPHPSSTIJudgeBaselineExcluded 基线本来就有乘积 → 不算命中。
func TestPHPSSTIJudgeBaselineExcluded(t *testing.T) {
	resp := &Resp{Status: 200, Body: "result " + phpSSTIResult}
	if hit := judgeDeep("php-ssti", resp, "result "+phpSSTIResult, Target{}); hit != nil {
		t.Fatalf("基线已含该乘积不应命中: %+v", hit)
	}
}

// TestPHPDeserJudgeHit 响应出现 unserialize 处理链特征 → 命中。
func TestPHPDeserJudgeHit(t *testing.T) {
	resp := &Resp{Status: 200,
		Body: `Warning: unserialize(): Error at offset 0 of 42 bytes in /var/www/index.php`}
	hit := judgeDeep("php-deser", resp, "hello",
		Target{URL: "https://a.com/p?id=1", Param: "id"}, phpDeserProbes[1])
	if hit == nil {
		t.Fatal("unserialize 报错特征应命中 php-deser")
	}
	if hit.Check != "php-deser" {
		t.Fatalf("命中结构异常: %+v", hit)
	}
}

// TestPHPDeserJudgeProbeEchoNoHit 探针字面量 phar:// 被原样回显不算命中。
func TestPHPDeserJudgeProbeEchoNoHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<p>you sent phar://./sitelens_nonexistent.phar</p>"}
	if hit := judgeDeep("php-deser", resp, "<p>you sent</p>",
		Target{}, phpDeserProbes[2]); hit != nil {
		t.Fatalf("探针原样回显不应命中: %+v", hit)
	}
}

// TestPHPSemanticClassesInDeepBudget 语义类必须接进深度面（序列类表与预算同源）。
func TestPHPSemanticClassesInDeepBudget(t *testing.T) {
	kinds := map[string]int{}
	for _, dc := range deepProbeClasses() {
		kinds[dc.Kind] = len(dc.Values)
	}
	if kinds["php-ssti"] != len(phpSSTIProbes) {
		t.Errorf("php-ssti 探针数与类表不一致: %d vs %d", kinds["php-ssti"], len(phpSSTIProbes))
	}
	if kinds["php-deser"] != len(phpDeserProbes) {
		t.Errorf("php-deser 探针数与类表不一致: %d vs %d", kinds["php-deser"], len(phpDeserProbes))
	}
	withPHP := maxURLRequestsPerParam(DefaultOptions())
	off := false
	o2 := DefaultOptions()
	o2.DeepProbes = &off
	if maxURLRequestsPerParam(o2) >= withPHP {
		t.Fatalf("关闭深度面后预算应更小: %d vs %d", maxURLRequestsPerParam(o2), withPHP)
	}
}

// TestPHPSSTIProbesAreHarmless 探针只含算术表达式，不含命令/读写语义。
func TestPHPSSTIProbesAreHarmless(t *testing.T) {
	bad := []string{"system", "exec", "eval(", "unlink", "file_put_contents", "curl", "base64_decode"}
	for _, pl := range phpSSTIProbes {
		if pl == "" || !strings.Contains(pl, phpSSTIExpr) {
			t.Errorf("探针应以算术表达式为载荷: %q", pl)
		}
		low := strings.ToLower(pl)
		for _, b := range bad {
			if strings.Contains(low, b) {
				t.Errorf("探针含危险语义 %q: %q", b, pl)
			}
		}
	}
}

// TestPHPAllowURLJudgeHit 回显 data:// 标记 → allow_url_include 确认。
func TestPHPAllowURLJudgeHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<p>hello " + phpAllowURLMark + "</p>"}
	hit := judgeDeep("php-allowurl", resp, "<p>hello</p>", Target{URL: "https://a.com/p?f=1", Param: "f"}, phpAllowURLProbes[0])
	if hit == nil || hit.Check != "php-allowurl" {
		t.Fatalf("应命中 php-allowurl: %+v", hit)
	}
}

// TestPHPAllowURLJudgeBaselineReflected 基线已有标记 / 探针原样回显 → 不算命中。
func TestPHPAllowURLJudgeReflectedNoHit(t *testing.T) {
	// 探针原样回显（base64 串被吐出）：响应含标记本身是先 base64，这里构造
	// 响应含探针串的情形，判定不得采信。
	resp := &Resp{Status: 200, Body: "<p>you sent " + phpAllowURLProbes[0] + "</p>"}
	if hit := judgeDeep("php-allowurl", resp, "", Target{}, phpAllowURLProbes[0]); hit != nil {
		t.Fatalf("探针原样回显不应命中: %+v", hit)
	}
	// 基线本来就含标记
	resp2 := &Resp{Status: 200, Body: "text " + phpAllowURLMark}
	if hit := judgeDeep("php-allowurl", resp2, "text "+phpAllowURLMark, Target{}); hit != nil {
		t.Fatalf("基线已含标记不应命中: %+v", hit)
	}
}

// TestPHPPearcmdJudgeHit pearcmd 处理链特征（基线没有）→ 命中。
func TestPHPPearcmdJudgeHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<pre>Commands:\n  build  Build\npear -[options]</pre>"}
	hit := judgeDeep("php-pearcmd", resp, "<html>hello</html>",
		Target{URL: "https://a.com/p?f=1", Param: "f"}, phpPearcmdProbes[0])
	if hit == nil || hit.Check != "php-pearcmd" {
		t.Fatalf("应命中 php-pearcmd: %+v", hit)
	}
}

// TestPHPPearcmdJudgeReflectedNoHit 探针字面量回显不算命中。
func TestPHPPearcmdJudgeReflectedNoHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<p>you asked for " + phpPearcmdProbes[0] + "</p>"}
	if hit := judgeDeep("php-pearcmd", resp, "<p>you asked for</p>", Target{},
		phpPearcmdProbes[0]); hit != nil {
		t.Fatalf("探针原样回显不应命中: %+v", hit)
	}
}

// TestPHPTplJudgeHit 模板族探针求值回显（乘积）→ 命中 php-tpl。
func TestPHPTplJudgeHit(t *testing.T) {
	resp := &Resp{Status: 200, Body: "<h1>" + phpSSTIResult + "</h1>"}
	hit := judgeDeep("php-tpl", resp, "<h1>Hello</h1>",
		Target{URL: "https://a.com/p?n=1", Param: "n"}, phpTplProbes[0])
	if hit == nil || hit.Check != "php-tpl" {
		t.Fatalf("应命中 php-tpl: %+v", hit)
	}
}

// TestPHPDeepClassesInBudget 三个新语义类必须进深度面类表（预算同源）。
func TestPHPDeepClassesInBudget(t *testing.T) {
	kinds := map[string]int{}
	for _, dc := range deepProbeClasses() {
		kinds[dc.Kind] = len(dc.Values)
	}
	for kind, want := range map[string]int{
		"php-allowurl": len(phpAllowURLProbes),
		"php-pearcmd":  len(phpPearcmdProbes),
		"php-tpl":      len(phpTplProbes),
	} {
		if kinds[kind] != want {
			t.Errorf("%s 探针数与类表不一致：%d vs %d", kind, kinds[kind], want)
		}
	}
	o := DefaultOptions()
	n := maxURLRequestsPerParam(o)
	// 关掉其中一类，预算应变小（确保口径真的覆盖到新类）
	o2 := DefaultOptions()
	o2.MaxProbesPerClass = 1
	if maxURLRequestsPerParam(o2) >= n {
		t.Fatalf("单类上限收紧后预算应变小：%d vs %d", maxURLRequestsPerParam(o2), n)
	}
}

// TestPHPNewProbesAreHarmless 新探针不含命令/写文件/外带语义。
func TestPHPNewProbesAreHarmless(t *testing.T) {
	bad := []string{"system(", "shell_exec", "passthru", "file_put_contents", "unlink(", "curl ", "wget "}
	all := append(append([]string{}, phpAllowURLProbes...), phpPearcmdProbes...)
	all = append(all, phpTplProbes...)
	for _, pl := range all {
		low := strings.ToLower(pl)
		for _, b := range bad {
			if strings.Contains(low, b) {
				t.Errorf("探针含危险语义 %q: %q", b, pl)
			}
		}
	}
}
