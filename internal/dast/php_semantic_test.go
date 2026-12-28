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
