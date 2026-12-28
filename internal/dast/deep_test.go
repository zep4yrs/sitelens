package dast

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// deepFetcher 模拟一个按路径分发的多漏洞靶场桩：
//
//	/ssti  回显模板求值结果   /cmd  sleep 延迟   /crlf 注入响应头
//	/nosql 数据层报错         /xpath XPath 报错  /ldap  LDAP 报错
//	/spel  表达式回显         /log4j JNDI 特征   /safe 无漏洞
type deepFetcher struct {
	delay time.Duration
	req   int
	// xxeResp 供 XXE 通道返回的响应（nil 表示不支持）
	xxeResp *Resp
}

func (f *deepFetcher) param(u string) (path, val string) {
	p, err := url.Parse(u)
	if err != nil {
		return "", ""
	}
	q := p.Query()
	for k := range q {
		return p.Path, q.Get(k)
	}
	return p.Path, ""
}

func (f *deepFetcher) GetSmall(u string) *Resp {
	f.req++
	path, v := f.param(u)
	switch path {
	case "/ssti":
		if strings.Contains(v, "7393*8453") {
			return &Resp{Status: 200, Body: "<html>Hello " + strings.ReplaceAll(v, "7393*8453", sstiResult) + "</html>"}
		}
		return &Resp{Status: 200, Body: "<html>Hello " + v + "</html>"}
	case "/spel":
		if strings.Contains(v, "7393*8453") {
			return &Resp{Status: 200, Body: "<html>" + sstiResult + "</html>"}
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/cmd":
		if strings.Contains(strings.ToLower(v), "sleep") {
			time.Sleep(f.delay)
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/crlf":
		h := map[string]string{"Content-Type": "text/html"}
		if strings.Contains(v, crlfHeaderName) {
			h[crlfHeaderName] = "sl9z7"
		}
		return &Resp{Status: 200, Headers: h, Body: "<html>ok</html>"}
	case "/nosql":
		if strings.Contains(v, "$") {
			return &Resp{Status: 200, Body: "<html>MongoError: unknown operator</html>"}
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/xpath":
		if strings.Contains(v, "'") {
			return &Resp{Status: 200, Body: "<html>XPathException: invalid expression</html>"}
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/ldap":
		if strings.Contains(v, "*") {
			return &Resp{Status: 200, Body: "<html>LDAPException: bad search filter</html>"}
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/log4j":
		if strings.Contains(v, "jndi") {
			return &Resp{Status: 200, Body: "<html>javax.naming.CommunicationException</html>"}
		}
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	case "/cmdecho":
		// 真命令执行：把算式替换为求值结果，payload 字面量不再出现。
		if strings.Contains(v, cmdEchoExpr) {
			return &Resp{Status: 200, Body: "<html>PING ok\n" + cmdEchoResult + "</html>"}
		}
		return &Resp{Status: 200, Body: "<html>PING " + v + " ok</html>"}
	case "/cmdechoraw":
		// 原样回显型：响应把 payload 整个吐出，含算式子串——不应命中。
		return &Resp{Status: 200, Body: "<html>PING " + v + " ok</html>"}
	}
	return &Resp{Status: 200, Body: "<html>safe</html>"}
}

func (f *deepFetcher) PostFormSmall(u string, data map[string]string) *Resp {
	return &Resp{Status: 200, Body: "<html>ok</html>"}
}

func (f *deepFetcher) PostRawSmall(u, ct, body string) *Resp { return f.xxeResp }

// PostMultipartSmall deepFetcher 桩：默认不支持，upload 测试单独定义。
func (f *deepFetcher) PostMultipartSmall(u, ff, fn, c string, ex map[string]string) *Resp { return nil }

// TestDeepSSTI SSTI：模板表达式回显求值结果即命中。
func TestDeepSSTI(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/ssti?name=hi"})
	if !hasCheck(hits, "ssti") {
		t.Fatalf("SSTI 应命中: %+v", hits)
	}
}

// TestDeepExpressionSpEL 表达式注入：回显求值结果即命中。
func TestDeepExpressionSpEL(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/spel?q=x"})
	if !hasCheck(hits, "expression-inject") {
		t.Fatalf("表达式注入应命中: %+v", hits)
	}
}

// TestDeepCRLF CRLF：注入后响应头新增即命中。
func TestDeepCRLF(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/crlf?h=x"})
	if !hasCheck(hits, "crlf-inject") {
		t.Fatalf("CRLF 应命中: %+v", hits)
	}
}

// TestDeepNoSQL NoSQL：操作符注入触发数据层报错即命中。
func TestDeepNoSQL(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/nosql?n=1"})
	if !hasCheck(hits, "nosql-inject") {
		t.Fatalf("NoSQL 应命中: %+v", hits)
	}
}

// TestDeepXPath XPath：引号触发解析报错即命中。
func TestDeepXPath(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/xpath?x=1"})
	if !hasCheck(hits, "xpath-inject") {
		t.Fatalf("XPath 应命中: %+v", hits)
	}
}

// TestDeepLDAP LDAP：通配符触发解析报错即命中。
func TestDeepLDAP(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/ldap?l=1"})
	if !hasCheck(hits, "ldap-inject") {
		t.Fatalf("LDAP 应命中: %+v", hits)
	}
}

// TestDeepLog4j JNDI：注入 ${jndi:} 触发解析特征即命中。
func TestDeepLog4j(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/log4j?m=1"})
	if !hasCheck(hits, "log4j-inject") {
		t.Fatalf("Log4j 应命中: %+v", hits)
	}
}

// TestDeepCmdInject 命令注入：sleep 延迟 + 双确认即命中。
func TestDeepCmdInject(t *testing.T) {
	f := &deepFetcher{delay: 60 * time.Millisecond}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.BlindThresholdMS = 30
	hits := New(f, opts).Run([]string{"https://a.com/cmd?c=ls"})
	if !hasCheck(hits, "cmd-inject") {
		t.Fatalf("命令注入应命中: %+v", hits)
	}
}

// TestDeepNoFalsePositive 安全页面不应产生任何深度面误报。
func TestDeepNoFalsePositive(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	hits := New(f, opts).Run([]string{"https://a.com/safe?q=1"})
	for _, h := range hits {
		switch h.Check {
		case "ssti", "expression-inject", "crlf-inject", "nosql-inject",
			"xpath-inject", "ldap-inject", "log4j-inject", "cmd-inject":
			t.Fatalf("安全页面误报 %s: %+v", h.Check, h)
		}
	}
}

// TestDeepDisabled 总闸关闭时不产生深度面发现、且不额外发请求。
func TestDeepDisabled(t *testing.T) {
	f := &deepFetcher{}
	off := false
	opts := DefaultOptions()
	opts.DeepProbes = &off
	opts.TimeBlind = false
	opts.BoolBlind = false
	hits := New(f, opts).Run([]string{"https://a.com/ssti?name=hi"})
	if hasCheck(hits, "ssti") {
		t.Fatalf("总闸关闭时不应命中 SSTI: %+v", hits)
	}
}

// TestXXE XXE：XML 外部实体回显文件特征即命中。
func TestXXE(t *testing.T) {
	f := &deepFetcher{xxeResp: &Resp{Status: 200, Body: "<root>root:x:0:0:root:/root</root>"}}
	hits := newRunner(f).RunForms([]FormTarget{{Action: "https://a.com/xml", Fields: []string{"data"}}})
	if !hasCheck(hits, "xxe") {
		t.Fatalf("XXE 应命中: %+v", hits)
	}
}

func hasCheck(hits []Finding, id string) bool {
	for _, h := range hits {
		if h.Check == id {
			return true
		}
	}
	return false
}

// uploadFetcher 上传面桩：按路径决定受理/拒绝/无信号。
type uploadFetcher struct {
	deepFetcher
	mode string // accept | reject | none | echo
}

func (f *uploadFetcher) PostMultipartSmall(u, ff, fn, c string, ex map[string]string) *Resp {
	switch f.mode {
	case "accept":
		return &Resp{Status: 200, Body: "<html>upload success: /uploads/" + fn + "</html>"}
	case "reject":
		return &Resp{Status: 200, Body: "<html>error: file type not allowed</html>"}
	case "echo":
		return &Resp{Status: 200, Body: "<html>content=" + c + "</html>"}
	default:
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	}
}

func (f *uploadFetcher) PostRawSmall(u, ct, b string) *Resp { return nil }

// TestUploadSurfaceAccepted 上传受理信号出现即命中。
func TestUploadSurfaceAccepted(t *testing.T) {
	f := &uploadFetcher{mode: "accept"}
	hits := newRunner(f).RunForms([]FormTarget{
		{Action: "https://a.com/upload", Fields: []string{"desc"}, FileFields: []string{"file"}},
	})
	if !hasCheck(hits, "upload-surface") {
		t.Fatalf("上传受理面应命中: %+v", hits)
	}
}

// TestUploadSurfaceRejected 拒绝信号出现时不命中（不误报）。
func TestUploadSurfaceRejected(t *testing.T) {
	f := &uploadFetcher{mode: "reject"}
	hits := newRunner(f).RunForms([]FormTarget{
		{Action: "https://a.com/upload", FileFields: []string{"file"}},
	})
	if hasCheck(hits, "upload-surface") {
		t.Fatalf("被拒绝的上传不应命中: %+v", hits)
	}
}

// TestUploadSurfaceEcho 回显文件内容标记即命中（保守通道）。
func TestUploadSurfaceEcho(t *testing.T) {
	f := &uploadFetcher{mode: "echo"}
	hits := newRunner(f).RunForms([]FormTarget{
		{Action: "https://a.com/upload", FileFields: []string{"file"}},
	})
	if !hasCheck(hits, "upload-surface") {
		t.Fatalf("回显文件内容应命中上传面: %+v", hits)
	}
}

// TestUploadSurfaceNoSignal 无受理信号不命中。
func TestUploadSurfaceNoSignal(t *testing.T) {
	f := &uploadFetcher{mode: "none"}
	hits := newRunner(f).RunForms([]FormTarget{
		{Action: "https://a.com/upload", FileFields: []string{"file"}},
	})
	if hasCheck(hits, "upload-surface") {
		t.Fatalf("无受理信号不应命中: %+v", hits)
	}
}

// headerFetcher 头注入桩：Cookie/UA 带单引号时返回 SQL 报错,
// 头值含 XSS 标记时原样回显。
type headerFetcher struct {
	deepFetcher
}

func (f *headerFetcher) GetWithHeaders(u string, headers map[string]string) *Resp {
	// 只有 /page 是脆弱的；/safe 对头注入无反应（负样本）。
	if !strings.Contains(u, "/page") {
		return &Resp{Status: 200, Body: "<html>ok</html>"}
	}
	for k, v := range headers {
		low := strings.ToLower(v)
		if strings.Contains(v, "'") && (strings.EqualFold(k, "Cookie") || strings.EqualFold(k, "User-Agent")) {
			return &Resp{Status: 200, Body: "<html>Error: you have an error in your SQL syntax</html>"}
		}
		if strings.Contains(low, "svg/onload") {
			return &Resp{Status: 200, Body: "<html>echo: " + v + "</html>"}
		}
	}
	return &Resp{Status: 200, Body: "<html>ok</html>"}
}

// TestCookieInjection Cookie 通道报错 SQLi 命中。
func TestCookieInjection(t *testing.T) {
	f := &headerFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/page?v=1"})
	if !hasCheck(hits, "sqli-error-cookie") {
		t.Fatalf("Cookie 注入应命中: %+v", hits)
	}
}

// TestHeaderInjection User-Agent 通道报错 SQLi 命中。
func TestHeaderInjection(t *testing.T) {
	f := &headerFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	hits := New(f, opts).Run([]string{"https://a.com/page?v=1"})
	if !hasCheck(hits, "sqli-error-header") {
		t.Fatalf("头注入应命中: %+v", hits)
	}
}

// TestCookieHeaderNoFP 无注入特征时不应命中。
func TestCookieHeaderNoFP(t *testing.T) {
	f := &headerFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	// 用不含单引号回显逻辑的普通 deepFetcher 语义：headerFetcher 对 "1" 返回 ok
	hits := New(f, opts).Run([]string{"https://a.com/safe?x=1"})
	// safe 路径 deal：headerFetcher.GetSmall 走 deepFetcher（/safe → ok）
	for _, h := range hits {
		if h.Check == "sqli-error-cookie" || h.Check == "sqli-error-header" {
			t.Fatalf("无特征不应误报: %+v", h)
		}
	}
}

// --- PR #29 增量层：判定单测、预算口径、遍历多形态 ------------------------

// countingFetcher 计数桩（恒定干净响应，不命中）。
type countingFetcher struct{ n int }

func (f *countingFetcher) GetSmall(string) *Resp { f.n++; return &Resp{Status: 200, Body: "ok"} }
func (f *countingFetcher) PostFormSmall(string, map[string]string) *Resp {
	f.n++
	return &Resp{Status: 200, Body: "ok"}
}
func (f *countingFetcher) PostRawSmall(string, string, string) *Resp { return nil }
func (f *countingFetcher) PostMultipartSmall(string, string, string, string, map[string]string) *Resp {
	return nil
}

// TestSSTIJudge 直接打 judgeDeep：乘积回显即命中。
func TestSSTIJudge(t *testing.T) {
	hit := judgeDeep("ssti", &Resp{Status: 200, Body: "calc=" + sstiResult}, "",
		Target{URL: "https://a.com/p?t=1", Param: "t"})
	if hit == nil || hit.Check != "ssti" {
		t.Fatalf("SSTI 乘积回显应命中: %+v", hit)
	}
}

// TestSSTIProbesMultiEngine 四族模板语法均注册。
func TestSSTIProbesMultiEngine(t *testing.T) {
	if len(sstiProbes) < 4 {
		t.Fatalf("SSTI 探针应覆盖 ≥4 语法族，实际 %d", len(sstiProbes))
	}
}

// TestCRLFJudge 响应头新增即命中。
func TestCRLFJudge(t *testing.T) {
	resp := &Resp{Status: 200, Headers: map[string]string{crlfHeaderName: "sl9z7"}}
	hit := judgeDeep("crlf", resp, "", Target{URL: "https://a.com/p?u=1", Param: "u"})
	if hit == nil || hit.Check != "crlf-inject" {
		t.Fatalf("CRLF 响应头注入应命中: %+v", hit)
	}
}

// TestNoSQLJudge 数据层报错命中；只回显操作符不命中。
func TestNoSQLJudge(t *testing.T) {
	resp := &Resp{Status: 500, Body: "MongoError: unexpected token $ne"}
	if hit := judgeDeep("nosql", resp, "", Target{URL: "https://a.com/p?q=1", Param: "q"}); hit == nil {
		t.Fatal("NoSQL 操作符注入应命中")
	}
	resp2 := &Resp{Status: 200, Body: "search: $ne"}
	if hit := judgeDeep("nosql", resp2, "", Target{URL: "https://a.com/p?q=1", Param: "q"}); hit != nil {
		t.Fatalf("无数据层特征不应命中: %+v", hit)
	}
}

// TestXPathJudge 解析报错命中。
func TestXPathJudge(t *testing.T) {
	resp := &Resp{Status: 500, Body: "XPathException: invalid expression"}
	hit := judgeDeep("xpath", resp, "", Target{URL: "https://a.com/p?n=1", Param: "n"})
	if hit == nil || hit.Check != "xpath-inject" {
		t.Fatalf("XPath 注入应命中: %+v", hit)
	}
}

// TestCmdTimeDiffHit 时间差分命中 critical。
func TestCmdTimeDiffHit(t *testing.T) {
	f := &fakeFetch{rules: []func(u string) *Resp{
		func(u string) *Resp {
			if strings.Contains(u, "sleep") {
				time.Sleep(25 * time.Millisecond)
			}
			return &Resp{Status: 200, Body: "ok"}
		},
	}}
	opts := DefaultOptions()
	opts.BlindThresholdMS = 10
	hit := New(f, opts).cmdInject(Target{URL: "https://a.com/p?ip=1.1.1.1", Param: "ip"}, "ip", new(int), 0)
	if hit == nil || hit.Check != "cmd-inject" || hit.Severity != "critical" {
		t.Fatalf("命令注入时间差分应命 critical: %+v", hit)
	}
}

// TestCmdTimeNoDiffNoHit 无延迟差不命中。
func TestCmdTimeNoDiffNoHit(t *testing.T) {
	opts := DefaultOptions()
	opts.BlindThresholdMS = 100
	if hit := New(&fakeFetch{}, opts).cmdInject(
		Target{URL: "https://a.com/p?ip=1", Param: "ip"}, "ip", new(int), 0); hit != nil {
		t.Fatalf("无延迟差不应命中: %+v", hit)
	}
}

// TestTraversalCoversMultiFileMultiEncoding 遍历探针 = 文件数 × 编码数。
func TestTraversalCoversMultiFileMultiEncoding(t *testing.T) {
	if len(traversalProbes) != len(traversalFiles)*len(traversalEncodings) {
		t.Fatalf("遍历探针应 %d 条，实际 %d", len(traversalFiles)*len(traversalEncodings), len(traversalProbes))
	}
	if len(traversalEncodings) < 6 {
		t.Fatalf("编码形态应 ≥6，实际 %d", len(traversalEncodings))
	}
	joined := strings.Join(traversalProbes, "\n")
	for _, want := range []string{"/etc/passwd", "win.ini", "%2e%2e%2f", "....//", "%252e%252e"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("遍历探针缺形态 %q", want)
		}
	}
}

// TestTraversalJudgeWinINI Windows win.ini 内容命中遍历。
func TestTraversalJudgeWinINI(t *testing.T) {
	resp := &Resp{Status: 200, Body: "[fonts]\r\n[extensions]\r\n"}
	if hit := judge("traversal", resp, "", Target{URL: "https://a.com/f?p=1", Param: "p"}); hit == nil {
		t.Fatal("win.ini 内容应命中")
	}
}

// TestMaxProbesPerClassCap 单类上限生效（无命中时不超过上界）。
func TestMaxProbesPerClassCap(t *testing.T) {
	f := &countingFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = false
	opts.CRLF = false
	r := New(f, opts)
	r.probeSequences(Target{URL: "https://a.com/p?q=1", Param: "q"}, "", new(int), 0)
	maxReq := maxURLRequestsPerParam(opts)
	if f.n > maxReq {
		t.Fatalf("请求数应不超过预算口径上界 %d，实际 %d", maxReq, f.n)
	}
}

// TestDeepProbesOffGate 关闭深度面：仅核心四类请求。
func TestDeepProbesOffGate(t *testing.T) {
	f := &countingFetcher{}
	off := false
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.DeepProbes = &off
	r := New(f, opts)
	r.probeSequences(Target{URL: "https://a.com/p?q=1", Param: "q"}, "", new(int), 0)
	if f.n > 1+len(xssProbes)+len(sqliErrorAll())+len(redirProbes)+len(traversalProbes) {
		t.Fatalf("关闭深度面后请求应只剩核心四类，实际 %d", f.n)
	}
}

var _ = url.Parse

// TestCmdEcho 命令注入回显通道：命令真执行、回显求值结果即命中。
func TestCmdEcho(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = true
	opts.BlindThresholdMS = 100000 // 关掉时间通道，只验回显通道
	hits := New(f, opts).Run([]string{"https://a.com/cmdecho?ip=1.1.1.1"})
	if !hasCheck(hits, "cmd-inject") {
		t.Fatalf("回显型命令注入应命中: %+v", hits)
	}
	for _, h := range hits {
		if h.Check == "cmd-inject" && !strings.Contains(h.Evidence, cmdEchoResult) {
			t.Fatalf("命中应来自回显通道（证据含求值结果）: %+v", h)
		}
	}
}

// TestCmdEchoRawNoFalsePositive 原样回显型目标不应误报：
// 响应把含算式的 payload 原样吐出，但从不出现求值结果。
func TestCmdEchoRawNoFalsePositive(t *testing.T) {
	f := &deepFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = true
	opts.BlindThresholdMS = 100000
	hits := New(f, opts).Run([]string{"https://a.com/cmdechoraw?ip=1.1.1.1"})
	if hasCheck(hits, "cmd-inject") {
		t.Fatalf("原样回显不应判为命令注入: %+v", hits)
	}
}

// TestCmdEchoConfirmed 判定单元：求值回显 vs 字面量回显 vs 基线自带。
func TestCmdEchoConfirmed(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		baseline string
		want     bool
	}{
		{"真求值", "<html>PING ok\n" + cmdEchoResult + "</html>", "<html>PING ok</html>", true},
		{"URL编码求值", "<html>PING%20ok%0A" + cmdEchoResult + "</html>", "<html>PING ok</html>", true},
		// 回显型站点：payload 原样吐出（算式在正文），结果独立成行 => 真求值
		{"回显型真求值", "<pre>PING 1.1.1.1;echo " + cmdEchoExpr + " ok</pre>\n" + cmdEchoResult, "<pre>PING ok</pre>", true},
		// 算式与结果紧贴 => 视为 payload 字面量的一部分，不判命中
		{"算式紧贴结果", "<html>" + cmdEchoExpr + cmdEchoResult + "</html>", "<html>ok</html>", false},
		{"基线自带", "<html>" + cmdEchoResult + "</html>", "<html>" + cmdEchoResult + "</html>", false},
		{"无结果", "<html>PING ok</html>", "<html>PING ok</html>", false},
	}
	for _, c := range cases {
		if got := cmdEchoConfirmed(c.body, c.baseline); got != c.want {
			t.Fatalf("%s: cmdEchoConfirmed=%v want=%v", c.name, got, c.want)
		}
	}
}

// TestCmdEchoForm 表单字段命令回显通道：POST 表单 + 求值回显即命中。
func TestCmdEchoForm(t *testing.T) {
	f := &formEchoFetcher{}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = true
	hits := New(f, opts).RunForms([]FormTarget{
		{Action: "https://a.com/exec", Fields: []string{"ip", "Submit"}},
	})
	if !hasCheck(hits, "cmd-inject") {
		t.Fatalf("表单命令回显应命中: %+v", hits)
	}
}

// TestCmdEchoFormRawNoFP 表单原样回显（不出求值结果）不应误报。
func TestCmdEchoFormRawNoFP(t *testing.T) {
	f := &formEchoFetcher{raw: true}
	opts := DefaultOptions()
	opts.TimeBlind = false
	opts.BoolBlind = false
	opts.CmdInject = true
	hits := New(f, opts).RunForms([]FormTarget{
		{Action: "https://a.com/exec", Fields: []string{"ip", "Submit"}},
	})
	if hasCheck(hits, "cmd-inject") {
		t.Fatalf("原样回显不应判命令注入: %+v", hits)
	}
}

// formEchoFetcher 表单命令回显桩：raw=true 时只原样吐出 payload。
type formEchoFetcher struct {
	deepFetcher
	raw bool
}

func (f *formEchoFetcher) PostFormSmall(u string, data map[string]string) *Resp {
	v := data["ip"]
	if f.raw {
		return &Resp{Status: 200, Body: "<pre>PING " + v + " ok</pre>"}
	}
	if strings.Contains(v, cmdEchoExpr) {
		return &Resp{Status: 200, Body: "<pre>PING " + v + " ok</pre>\n" + cmdEchoResult}
	}
	return &Resp{Status: 200, Body: "<pre>PING " + v + " ok</pre>"}
}

// ---- B 组修复的回归测试（B-08 / B-11 / B-15） -----------------------------

// TestXSSJudgeBaselineExcluded B-08：基线本来就含标记时不得命中。
func TestXSSJudgeBaselineExcluded(t *testing.T) {
	tgt := Target{URL: "https://a.com/s?q=1", Param: "q"}
	resp := &Resp{Status: 200, Body: "<html>cached " + xssRaw + "</html>"}
	if hit := judge("xss", resp, strings.ToLower(resp.Body), tgt); hit != nil {
		t.Fatalf("基线已含标记（缓存残留）不应判 XSS: %+v", hit)
	}
	if hit := judge("xss", resp, "<html>clean</html>", tgt); hit == nil {
		t.Fatal("基线不含标记时应命中")
	}
}

// TestXSSJudgeNonExecContextDowngraded B-08：落点在 textarea/title/script/
// HTML 注释内不可执行，应降级 low 并改标题。
func TestXSSJudgeNonExecContextDowngraded(t *testing.T) {
	tgt := Target{URL: "https://a.com/s?q=1", Param: "q"}
	cases := []struct{ name, body string }{
		{"textarea", "<html><textarea>" + xssRaw + "</textarea></html>"},
		{"title", "<html><title>" + xssRaw + "</title></html>"},
		{"script", "<html><script>var a='" + xssRaw + "';</script></html>"},
		{"comment", "<html><!-- " + xssRaw + " --></html>"},
	}
	for _, tc := range cases {
		hit := judge("xss", &Resp{Status: 200, Body: tc.body}, "", tgt)
		if hit == nil {
			t.Fatalf("%s: 应命中（回显了未转义标记）", tc.name)
		}
		if hit.Severity != "low" {
			t.Fatalf("%s: severity = %q, 期望 low（不可执行上下文）", tc.name, hit.Severity)
		}
		if !strings.Contains(hit.Title, "未确认可执行上下文") {
			t.Fatalf("%s: title = %q, 期望含「未确认可执行上下文」", tc.name, hit.Title)
		}
	}
	// 反例：普通文本节点内仍然报 high。
	hit := judge("xss", &Resp{Status: 200, Body: "<html><body><p>" + xssRaw + "</p></body></html>"}, "", tgt)
	if hit == nil || hit.Severity != "high" {
		t.Fatalf("可执行上下文应保持 high: %+v", hit)
	}
}

// TestMarkerPayloadEchoExcluded B-11：marker 是探针自身字面量时，
// 回显不得判成"解析报错"（该防线此前因 payload 恒为空而是死代码）。
func TestMarkerPayloadEchoExcluded(t *testing.T) {
	tgt := Target{URL: "https://a.com/s?q=1", Param: "q"}
	// 构造一个"payload 里含 marker 字面量"的场景：把 mongoerror 塞进探针。
	payload := `{"$ne":"mongoerror"}`
	echo := &Resp{Status: 200, Body: "<html>echo: " + payload + "</html>"}
	if hit := judgeDeep("nosql", echo, "", tgt, payload); hit != nil {
		t.Fatalf("marker 来自 payload 回显时不得命中: %+v", hit)
	}
	// 反例：真实数据层报错（正文含 marker 但不是 payload 回显）仍要命中。
	realErr := &Resp{Status: 200, Body: "<html>MongoError: unknown operator $ne</html>"}
	if hit := judgeDeep("nosql", realErr, "", tgt, payload); hit == nil {
		t.Fatal("真实数据层报错应命中")
	}
}

// TestSleepFamiliesCoverage B-15：时间盲注覆盖 4 种 DBMS 方言。
func TestSleepFamiliesCoverage(t *testing.T) {
	fams := sleepFamilies(4)
	if len(fams) != 4 {
		t.Fatalf("方言族数 = %d, 期望 4", len(fams))
	}
	want := map[string]string{
		"MySQL":      "SLEEP(4)",
		"PostgreSQL": "pg_sleep(4)",
		"MSSQL":      "WAITFOR DELAY '0:0:4'",
		"Oracle":     "dbms_pipe.receive_message('a',4)",
	}
	for _, f := range fams {
		w, ok := want[f.DBMS]
		if !ok {
			t.Fatalf("未知方言 %q", f.DBMS)
		}
		if !strings.Contains(f.Payload, w) {
			t.Fatalf("%s 载荷 %q 不含 %q", f.DBMS, f.Payload, w)
		}
	}
	// 兼容入口仍返回默认族（MySQL）。
	if got := sleepPayload(4); !strings.Contains(got, "SLEEP(4)") {
		t.Fatalf("sleepPayload 兼容入口应返回 MySQL 形态，实际 %q", got)
	}
}

// TestExtractHiddenValueEscapesKey 隐藏字段提取：key 拼进正则前必须转义。
//
// 旧实现直接拼接：①key 里的正则元字符会改判据语义（`.*` 可匹配任意
// name 属性）；②形态 3 的 name=`key` 正则带一个裸退格控制符（\x08），
// 该形态实际永不命中。两处均已修正。
func TestExtractHiddenValueEscapesKey(t *testing.T) {
	body := `<input type="hidden" name="csrf_token" value="abc-123">`
	if got := extractHiddenValue(body, "csrf_token"); got != "abc-123" {
		t.Fatalf("正常字段应被提取，实得 %q", got)
	}
	// 无引号形态（name=key value=...）：此前带退格控制符的表达式命中不了。
	if got := extractHiddenValue(`<input name=token value="v1">`, "token"); got != "v1" {
		t.Fatalf("无引号 name 形态应被提取，实得 %q", got)
	}
	// key 含正则元字符：转义后不应匹配别的字段。
	if got := extractHiddenValue(body, ".*"); got != "" {
		t.Fatalf("通配 key 不应匹配任意字段，实得 %q", got)
	}
	if got := extractHiddenValue(body, "("); got != "" {
		t.Fatalf("非法正则 key 不应命中，实得 %q", got)
	}
	// 前后缀形态同样必须转义。
	if got := extractHiddenValue(`<input value="v2" name="sid">`, "sid"); got != "v2" {
		t.Fatalf("value 在前形态应被提取，实得 %q", got)
	}
	if got := extractHiddenValue(`{"csrf":"deadbeef"}`, "csrf"); got != "deadbeef" {
		t.Fatalf("JS 属性形态应被提取，实得 %q", got)
	}
	if got := extractHiddenValue(`{"csrf":"deadbeef"}`, "c.*"); got != "" {
		t.Fatalf("JS 属性形态也应转义 key，实得 %q", got)
	}
}
