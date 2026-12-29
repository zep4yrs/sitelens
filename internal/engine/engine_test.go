package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/sitelens"
)

const homeHTML = `<html><head><title>测试站</title>
<meta name="generator" content="WordPress 6.4.2">
</head><body>
<a href="/about">关于</a>
<a href="https://外部.example.com/x">外链</a>
</body></html>`

func newEngineSite(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Add("Set-Cookie", "wp_test=1; Path=/")
		w.Header().Add("Set-Cookie", "session=abc; Path=/; HttpOnly")
		strings.NewReader(homeHTML).WriteTo(w)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404) // 404 页不再爬
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func loadMatcher(t *testing.T) *sitelens.Matcher {
	t.Helper()
	m, err := sitelens.LoadMatcher("../../data/go/technologies.json")
	if err != nil {
		t.Skipf("指纹库不可用，跳过: %v", err)
	}
	return m
}

func TestScanPipeline(t *testing.T) {
	srv := newEngineSite(t)
	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false // SSRF 防护保留开启，仅测试放行本机回环
	cfg.Scan.RateIntervalMS = 0
	e := New(cfg, loadMatcher(t), nil)

	var msgs []string
	res := e.Scan(srv.URL, Options{Deep: true, Passive: true, Checks: "none"},
		func(p int, msg string) { msgs = append(msgs, msg) }, nil)

	if res.Error != "" {
		t.Fatalf("扫描不应报错: %s", res.Error)
	}
	if res.Title != "测试站" {
		t.Fatalf("标题未提取: %q", res.Title)
	}
	if res.Status != 200 || res.IP == "" || res.Duration < 0 {
		t.Fatalf("页面信息不完整: status=%d ip=%q dur=%v", res.Status, res.IP, res.Duration)
	}
	if len(msgs) < 3 {
		t.Fatalf("进度回调过少: %v", msgs)
	}

	// 指纹：generator meta 应命中 WordPress
	foundWP := false
	for _, tech := range res.Technologies {
		if strings.EqualFold(tech.Name, "WordPress") {
			foundWP = true
			if !strings.Contains(tech.Version, "6.4") {
				t.Fatalf("版本抽取失败: %q", tech.Version)
			}
		}
	}
	if !foundWP {
		t.Fatalf("WordPress 指纹未命中: %+v", res.Technologies)
	}

	// 安全评分：只配了 x-content-type-options 一个头 → 10 分 F 级
	if res.Security == nil || res.Security.Score != 10 || res.Security.Grade != "F" {
		t.Fatalf("安全评分不符: %+v", res.Security)
	}

	// 页面：外链不爬；/about 是 404 会被 GetFollow 返回后仍记录（首页已采，爬虫不跟进 404）
	if len(res.Pages) != 1 {
		t.Fatalf("404 子页不应入结果页: %+v", res.Pages)
	}

	// JSON 键位契约：与 Python to_dict() 对齐的关键键必须存在
	raw := mustJSON(t, res)
	for _, key := range []string{
		`"url"`, `"host"`, `"title"`, `"status"`, `"ip"`, `"response_time_ms"`,
		`"scanned_at"`, `"duration"`, `"error"`, `"security"`, `"technologies"`,
		`"vulnerabilities"`, `"verified"`, `"extras"`, `"pages"`,
	} {
		if !strings.Contains(raw, key) {
			t.Fatalf("结果 JSON 缺键 %s: %s", key, raw[:min(300, len(raw))])
		}
	}
}

func TestScanBadTarget(t *testing.T) {
	e := New(nil, nil, nil)
	res := e.Scan("ftp://x", Options{}, nil, nil)
	if res.Error == "" {
		t.Fatal("非法协议应报错")
	}
	res = e.Scan("", Options{}, nil, nil)
	if res.Error == "" {
		t.Fatal("空目标应报错")
	}
}

func TestScanUnreachable(t *testing.T) {
	e := New(nil, nil, nil)
	// 本机保留端口的未监听地址：连接失败进 Error 不 panic
	res := e.Scan("http://127.0.0.1:1/", Options{Deep: false}, nil, nil)
	if res.Error == "" {
		t.Fatal("不可达目标应报错")
	}
}

func TestTechAccMerge(t *testing.T) {
	acc := newTechAcc()
	acc.add("WordPress", "https://wordpress.org", "6.4", "meta generator", 60, []string{"cms"})
	acc.add("WordPress", "", "", "header x-powered", 60, nil) // 二次命中：+5
	acc.add("Nginx", "", "1.24", "header server", 80, nil)
	list := acc.list()
	if len(list) != 2 {
		t.Fatalf("同名技术未合并: %+v", list)
	}
	wp := list[0]
	if wp.Name != "WordPress" || wp.Confidence != 65 || len(wp.Evidence) != 2 {
		t.Fatalf("证据/置信合并失败: %+v", wp)
	}
	if wp.Version != "6.4" {
		t.Fatalf("版本应取首识别: %q", wp.Version)
	}
}

func TestNucleiWiring(t *testing.T) {
	srv := newEngineSite(t)
	// 临时模板库：一条必然命中的 nuclei 模板（目标首页含 "engineSite" 标记词）
	dir := t.TempDir()
	tpl := `id: engine-site-marker
info:
  name: Engine Site Marker
  severity: low
  tags: enginesite
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "engineSiteMarkerXYZ"
`
	if err := os.WriteFile(filepath.Join(dir, "marker.yaml"), []byte(tpl), 0o644); err != nil {
		t.Fatal(err)
	}
	// 目标页面写入标记词：newEngineSite 的页面不含它，这里单起一个
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		strings.NewReader("<html>engineSiteMarkerXYZ present</html>").WriteTo(w)
	})
	site2 := httptest.NewServer(mux)
	defer site2.Close()

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Store.DataDir = t.TempDir()
	cfg.Checks.NucleiDir = dir
	cfg.Checks.NucleiCap = 5
	e := New(cfg, nil, nil)

	res := e.Scan(site2.URL, Options{Checks: "all"}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描报错: %s", res.Error)
	}
	found := false
	for _, v := range res.Verified {
		if v["src"] == "nuclei" {
			found = true
			if v["check"] != "nuclei-engine-site-marker" {
				t.Fatalf("nuclei check id 异常: %v", v["check"])
			}
		}
	}
	if !found {
		t.Fatalf("nuclei 模板未命中: %+v", res.Verified)
	}
	_ = srv
}

// ---- helpers ----

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("JSON 序列化失败: %v", err)
	}
	return string(b)
}

// TestHomepageFormFeedsDAST 首页表单必须喂给 DAST（任何档位）。
// 回归：表单采集此前困在 deep 分支内，quick/standard 档位下 DVWA 这类
// 「首页就是登录/注入表单入口」的站点攻击面完全不可见。
func TestHomepageFormFeedsDAST(t *testing.T) {
	// 首页含 GET 注入表单（仿 DVWA 的 id 参数表单）
	page := `<html><body>
<form action="/vuln/sqli/" method="get">
<input name="id"><input type="submit" value="Submit">
</form></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vuln/sqli/" && r.URL.Query().Get("id") != "" {
			// 字符串型注入：引号闭合的真/假分支尺寸差 7%
			v := r.URL.Query().Get("id")
			if strings.Contains(v, "'2") || strings.Contains(v, "'1'='2") {
				w.Write([]byte(strings.Repeat("x", 670)))
			} else {
				w.Write([]byte(strings.Repeat("x", 721)))
			}
			return
		}
		w.Write([]byte(page))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	eng := New(cfg, nil, nil)
	opts := Options{Deep: false, DAST: true, Exploit: false}
	res := eng.Scan(srv.URL, opts, nil, nil)

	found := false
	for _, v := range res.Verified {
		if v["check"] == "bool-blind-sqli" && v["param"] == "id" {
			found = true
		}
	}
	if !found {
		t.Fatalf("首页 GET 表单应喂给 DAST 并命中盲注；verified=%d 条", len(res.Verified))
	}
}

// TestHygieneSeparatedFromVerified 纯配置卫生项（缺 Cookie 属性）不得混进
// verified；而 CSRF token 缺失、弱会话 ID 是 CWE-352 / CWE-330 真漏洞，
// 必须落在 verified 里参与覆盖率口径。
func TestHygieneSeparatedFromVerified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 无 HttpOnly/Secure/SameSite 的会话 cookie：典型配置卫生项
		w.Header().Add("Set-Cookie", "PHPSESSID=1; Path=/")
		w.Write([]byte(`<html><body><form action="/login" method="post">
<input name="user"><input type="password" name="pass"></form></body></html>`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL, Options{Deep: true, Passive: true}, nil, nil)

	// 配置卫生项只应出现在 extras.hygiene
	for _, v := range res.Verified {
		if v["check"] == "cookie-attrs" {
			t.Fatalf("纯配置卫生项不得出现在 verified: %+v", v)
		}
	}
	hyg, _ := res.Extras["hygiene"].([]map[string]any)
	if len(hyg) == 0 {
		t.Fatal("配置卫生应落到 extras.hygiene")
	}
	// 同一 cookie 在首页与爬取页重复出现：去重后只应剩 1 条 cookie-attrs
	n := 0
	for _, h := range hyg {
		if h["check"] == "cookie-attrs" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("cookie-attrs 跨页应去重为 1 条，实际 %d", n)
	}
	// CSRF / 弱会话 ID 必须进 verified
	seen := map[string]bool{}
	for _, v := range res.Verified {
		if c, ok := v["check"].(string); ok {
			seen[c] = true
		}
	}
	if !seen["csrf-form"] {
		t.Fatalf("无 token 的 POST 登录表单应报 csrf-form 到 verified；verified=%d 条", len(res.Verified))
	}
	if !seen["weak-session-id"] {
		t.Fatalf("PHPSESSID=1 应报 weak-session-id 到 verified；verified=%d 条", len(res.Verified))
	}
}

// TestSeedPathQueryPreserved 种子 URL 的路径与查询串不得被丢弃：
// 单入口深扫（/item?id=1）时，该页面与其参数必须进入探测面——
// 否则 DAST 拿不到 id，参数级注入在"带参入口"场景整块测不到。
func TestSeedPathQueryPreserved(t *testing.T) {
	var hitSeed, hitDAST bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vuln.php":
			hitSeed = true
			if r.URL.Query().Get("id") == "" {
				w.Write([]byte(`<html><body>no param</body></html>`))
				return
			}
			hitDAST = true
			// 布尔盲注：真/假分支尺寸差
			v := r.URL.Query().Get("id")
			if strings.Contains(v, "1=2") || strings.Contains(v, "1=12") || strings.Contains(v, "2") {
				w.Write([]byte(strings.Repeat("x", 300)))
			} else {
				w.Write([]byte(strings.Repeat("x", 900)))
			}
		default:
			w.Write([]byte(`<html><body>root</body></html>`))
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	eng := New(cfg, nil, nil)
	// 带路径 + 查询串的种子入口
	res := eng.Scan(srv.URL+"/vuln.php?id=1", Options{Deep: false, DAST: true}, nil, nil)

	if !hitSeed {
		t.Fatalf("种子路径 /vuln.php 未被采集（引擎丢弃了路径）：pages=%v", res.Pages)
	}
	if !hitDAST {
		t.Fatal("种子查询参数 id 未进入 DAST 探测队列")
	}
	found := false
	for _, v := range res.Verified {
		if v["check"] == "bool-blind-sqli" && v["param"] == "id" {
			found = true
		}
	}
	if !found {
		t.Fatalf("带参种子入口应命中参数级注入；verified=%d 条", len(res.Verified))
	}
}

// TestHomeFormParamNotLostByCrawl 首页 GET 表单合成的带参 URL 必须在
// 爬取阶段之后仍留在 DAST 队列里。
//
// 回归背景（真实漏报）：爬取分支里曾写着 `dastLinks = cr.ParamLinks`，
// 直接覆盖了首页合成链接。cr.ParamLinks 只收被反解析为 <a href> 的链接，
// 而「参数藏在 GET 表单里」的入口（Acunetix testasp 的 Search.asp?tfSearch=）
// 不在其中——首页采集完就在这一步被丢掉，参数级注入整块测不到。
func TestHomeFormParamNotLostByCrawl(t *testing.T) {
	var daoPT bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Search.asp":
			// 首页只有一个 GET 空 action 表单，参数 tfSearch；
			// 正常词 200 健康页，注入引号翻 500（报错状态差分通道）
			if r.URL.Query().Get("tfSearch") == "" {
				w.Write([]byte(`<html><body><form name="f" method="get" action=""><input name="tfSearch" type="text"></form></body></html>`))
				return
			}
			daoPT = true
			if strings.Contains(r.URL.Query().Get("tfSearch"), "'") {
				w.WriteHeader(500)
				w.Write([]byte("<title>500 - Internal server error.</title>"))
				return
			}
			w.Write([]byte("<html>search results ok</html>"))
		default:
			// 有个无关的 <a href> 页面，让爬取非空——正是它当年触发了覆盖
			w.Write([]byte(`<html><body><a href="/about.asp">about</a></body></html>`))
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL+"/Search.asp", Options{Deep: true, DAST: true}, nil, nil)

	if !daoPT {
		t.Fatalf("首页 GET 表单参数 tfSearch 未进入 DAST 探测队列（被爬取结果覆盖）")
	}
	found := false
	for _, v := range res.Verified {
		if v["param"] == "tfSearch" {
			found = true
		}
	}
	if !found {
		t.Fatalf("首页表单参数注入应被报出；verified=%d 条", len(res.Verified))
	}
}

// CSP Bypass 型目标：CSP 头在但策略可绕过（script-src 'self' unsafe-inline），
// 必须作为 verified 发现出现（DVWA CSP Bypass 模块即此类）。
func TestCSPWeakPolicyReportedAsVerified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self' 'unsafe-inline'")
		w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL, Options{Deep: true, Passive: true}, nil, nil)

	found := false
	for _, v := range res.Verified {
		if v["check"] == "csp-weak-directive" {
			found = true
		}
	}
	if !found {
		t.Fatalf("CSP 可绕过策略应报 csp-weak-directive 到 verified；verified=%d 条", len(res.Verified))
	}
}
