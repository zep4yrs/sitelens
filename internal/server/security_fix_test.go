package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/authz"
	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/engine"
	"cnb.cool/feng-qiao/sitelens/internal/store"
	"cnb.cool/feng-qiao/sitelens/internal/target"
)

// allowLocalServer 仅在需要扫描本机回环夹具的用例中放开 allow_private，
// 并在测试结束后自动恢复原全局状态，避免污染后续用例。
func allowLocalServer(t *testing.T, s *Server) {
	t.Helper()
	old := target.AllowPrivate()
	target.SetAllowPrivate(true)
	t.Cleanup(func() { target.SetAllowPrivate(old) })
	setTestConfig(s, func(c *config.Config) { c.Target.AllowPrivate = true })
}

// TestLoginBruteEnforcesAllowHostsAndJSONEndpoint S-03 回归：
// hLoginBrute 对主目标 URL 与 json_endpoint 均校验 target.Validate + allow_hosts，
// 越权目标必须返回 400 且零请求打到目标。
func TestLoginBruteEnforcesAllowHostsAndJSONEndpoint(t *testing.T) {
	s, api := newServer(t)
	allowLocalServer(t, s)
	setTestConfig(s, func(c *config.Config) {
		c.Scan.AllowHosts = []string{"allowed.example"}
	})

	var hit atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer site.Close()

	// 1) 主目标不在 allow_hosts → 400
	code, resp := postJSON(t, api.URL+"/api/loginbrute",
		`{"url":"`+site.URL+`/login","authorized":true}`)
	if code != 400 || !strings.Contains(mustStr(resp["error"]), "allow_hosts") {
		t.Fatalf("越权主目标应 400 并提示 allow_hosts，实得 code=%d body=%v", code, resp)
	}

	// 2) 主目标在 allow_hosts，但 json_endpoint 指向白名单外 → 400
	code, resp = postJSON(t, api.URL+"/api/loginbrute",
		`{"url":"https://allowed.example/login","authorized":true,"login_mode":"json","json_endpoint":"`+site.URL+`/api/auth"}`)
	if code != 400 || !strings.Contains(mustStr(resp["error"]), "allow_hosts") {
		t.Fatalf("越权 json_endpoint 应 400 并提示 allow_hosts，实得 code=%d body=%v", code, resp)
	}

	// 3) json_endpoint 指向云元数据端点 → 400
	code, resp = postJSON(t, api.URL+"/api/loginbrute",
		`{"url":"https://allowed.example/login","authorized":true,"login_mode":"json","json_endpoint":"http://169.254.169.254/latest/meta-data/"}`)
	if code != 400 {
		t.Fatalf("云元数据 json_endpoint 应 400，实得 code=%d body=%v", code, resp)
	}

	if n := hit.Load(); n != 0 {
		t.Fatalf("被拦截的爆破目标不应收到任何请求，实际 %d 次", n)
	}
}

// TestBatchScheduleTenantIsolationAndLimits S-05 回归：
//   - POST /api/batch/schedules 清零入参 id，无法借指定已有 ID 覆写其他租户定时任务；
//   - UpsertSchedule 直接拦截跨租户同 ID 覆写；
//   - POST / PATCH 均校验 len(entries) <= batch.max_urls。
func TestBatchScheduleTenantIsolationAndLimits(t *testing.T) {
	const secret = "sched-sec-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	setTestConfig(s, func(c *config.Config) { c.Batch.MaxURLs = 2 })
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	// 1) tenant-a 新建一条定时任务
	code, created := authDoBody(t, http.MethodPost, api.URL+"/api/batch/schedules", tokA, "",
		`{"tag":"A-job","every_minutes":60,"entries":[{"url":"https://a.example"}]}`)
	if code != 200 {
		t.Fatalf("tenant-a 新建定时任务失败: %d %v", code, created)
	}
	scA, _ := created["schedule"].(map[string]any)
	idA, _ := scA["id"].(string)
	if len(idA) < 32 {
		t.Fatalf("定时任务 ID 应 >=128-bit（>=32 hex），实得 %q", idA)
	}

	// 2) tenant-b 在 POST 时故意传入 tenant-a 的 id 与伪造 tenant 字段 → 必须清零生成新 ID，绝不能覆写 A 的记录
	code, createdB := authDoBody(t, http.MethodPost, api.URL+"/api/batch/schedules", tokB, "",
		`{"id":"`+idA+`","tenant":"tenant-a","tag":"hijacked","every_minutes":60,"entries":[{"url":"https://b.example"}]}`)
	if code != 200 {
		t.Fatalf("tenant-b 新建定时任务失败: %d %v", code, createdB)
	}
	scB, _ := createdB["schedule"].(map[string]any)
	idB, _ := scB["id"].(string)
	if idB == idA {
		t.Fatalf("POST 必须清零入参 id，不应复写他人 id=%q", idA)
	}
	list, err := s.LoadSchedules()
	if err != nil {
		t.Fatal(err)
	}
	var foundA *Schedule
	for i := range list {
		if list[i].ID == idA {
			foundA = &list[i]
		}
	}
	if foundA == nil || foundA.Tenant != "tenant-a" || foundA.Tag != "A-job" {
		t.Fatalf("tenant-a 的定时任务被异常篡改: %+v", foundA)
	}

	// 3) UpsertSchedule 存储层纵深校验：不同租户同 ID 必须报错拒绝
	if _, uerr := s.UpsertSchedule(Schedule{
		ID:           idA,
		Tenant:       "tenant-b",
		Tag:          "overwrite",
		EveryMinutes: 60,
		Entries:      []batchItem{{URL: "https://evil.example"}},
	}); uerr == nil {
		t.Fatal("UpsertSchedule 应拒绝跨租户覆写")
	}

	// 4) entries 超过 batch.max_urls（2）在 POST 与 PATCH 均应 400
	overBody := `{"tag":"too-many","every_minutes":60,"entries":[{"url":"https://1.example"},{"url":"https://2.example"},{"url":"https://3.example"}]}`
	if code, _ := authDoBody(t, http.MethodPost, api.URL+"/api/batch/schedules", tokA, "", overBody); code != 400 {
		t.Fatalf("POST 超限 entries 应 400，实际 %d", code)
	}
	if code, _ := authDoBody(t, http.MethodPatch, api.URL+"/api/batch/schedules/"+idA, tokA, "",
		`{"entries":[{"url":"https://1.example"},{"url":"https://2.example"},{"url":"https://3.example"}]}`); code != 400 {
		t.Fatalf("PATCH 超限 entries 应 400，实际 %d", code)
	}
}

// TestPreflightCookieNoCacheAndTenantURLIsolation S-06 回归：
//   - 带 auth_cookie 的预检绝不写入共享缓存（返回空 preflight_id，后续匿名/跨租户不命中）；
//   - 缓存键按 (tenant, norm, browserUA) 隔离；
//   - hScan 按租户与归一化 URL 校验 preflight_id，拒绝跨租户/跨 URL 注入。
func TestPreflightCookieNoCacheAndTenantURLIsolation(t *testing.T) {
	const secret = "pf-sec-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	allowLocalServer(t, s)
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	var hits atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if strings.Contains(r.Header.Get("Cookie"), "secret=1") {
			_, _ = w.Write([]byte("<html><head><title>PRIVATE-ADMIN</title></head><body>secret</body></html>"))
			return
		}
		_, _ = w.Write([]byte("<html><head><title>PUBLIC-" + r.UserAgent() + "</title></head><body>ok</body></html>"))
	}))
	defer site.Close()

	// 1) 带 auth_cookie 预检：不写缓存（preflight_id 为空），后续无 cookie 预检不得拿到私密标题
	code, pfAuth := authDoBody(t, http.MethodPost, api.URL+"/api/preflight", tokA, "",
		`{"url":"`+site.URL+`/","auth_cookie":"secret=1"}`)
	if code != 200 {
		t.Fatalf("带 cookie 预检失败: %d %v", code, pfAuth)
	}
	if id, _ := pfAuth["preflight_id"].(string); id != "" {
		t.Fatalf("带 auth_cookie 预检不应生成缓存 preflight_id，实得 %q", id)
	}
	if tit, _ := pfAuth["title"].(string); tit != "PRIVATE-ADMIN" {
		t.Fatalf("带 cookie 预检本身应正常工作，实得 title=%q", tit)
	}

	code, pfAnonB := authDoBody(t, http.MethodPost, api.URL+"/api/preflight", tokB, "",
		`{"url":"`+site.URL+`/"}`)
	if code != 200 {
		t.Fatalf("tenant-b 匿名预检失败: %d %v", code, pfAnonB)
	}
	if tit, _ := pfAnonB["title"].(string); strings.Contains(tit, "PRIVATE-ADMIN") {
		t.Fatalf("跨租户预检泄露了带 cookie 的预检结果: %v", pfAnonB)
	}
	idB, _ := pfAnonB["preflight_id"].(string)
	if idB == "" {
		t.Fatalf("匿名预检应返回 preflight_id: %v", pfAnonB)
	}

	// 2) 同租户不同 browser_ua 不得复用缓存（应发新请求）
	beforeUA := hits.Load()
	code, pfUA := authDoBody(t, http.MethodPost, api.URL+"/api/preflight", tokB, "",
		`{"url":"`+site.URL+`/","browser_ua":true}`)
	if code != 200 {
		t.Fatalf("browser_ua=true 预检失败: %d %v", code, pfUA)
	}
	if hits.Load() == beforeUA {
		t.Fatal("不同 browser_ua 不应复用预检缓存")
	}
	if idUA, _ := pfUA["preflight_id"].(string); idUA == idB {
		t.Fatalf("不同 browser_ua 应生成独立 preflight_id，实际复用 %q", idB)
	}

	// 3) 缓存读取按 (tenant, norm) 隔离：跨租户、跨 URL 均返回 nil；同租户同 URL 返回条目
	normSite := engine.NormalizePreflightURL(site.URL + "/")
	if got := s.preflights.get(idB, "tenant-a", normSite); got != nil {
		t.Fatal("跨租户调用 preflights.get 必须返回 nil")
	}
	if got := s.preflights.get(idB, "tenant-b", engine.NormalizePreflightURL(site.URL+"/other")); got != nil {
		t.Fatal("跨 URL 调用 preflights.get 必须返回 nil")
	}
	if got := s.preflights.get(idB, "tenant-b", normSite); got == nil {
		t.Fatal("同租户同 URL 调用 preflights.get 应命中缓存")
	}

	// 4) hScan 端到端校验：tenant-a 携带 tenant-b 的 preflight_id 提交扫描时，
	// 作业 opts.Preflight 必须为 nil（不得复用他人预检）。
	code, scanResp := authDoBody(t, http.MethodPost, api.URL+"/api/scan", tokA, "",
		`{"url":"`+site.URL+`/","preflight_id":"`+idB+`","checks":"none"}`)
	if code != 200 {
		t.Fatalf("tenant-a 提交扫描失败: %d %v", code, scanResp)
	}
	jobID, _ := scanResp["job_id"].(string)
	if j := s.jobs.Get(jobID); j != nil {
		if opts, ok := j.Payload["options"].(engine.Options); ok && opts.Preflight != nil {
			t.Fatal("hScan 不应将 tenant-b 的 preflight 注入到 tenant-a 的扫描作业中")
		}
	}
	deadline := time.Now().Add(scanFlowTimeout())
	for {
		j := s.jobs.Get(jobID)
		if j == nil || j.Status == "done" || j.Status == "error" || j.Status == "cancelled" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待扫描作业收尾超时: %+v", j)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestReportMDCellEscapingAndMaskUserinfo S-07 回归：
//   - mdCell 转义 <, >, \r, \n, |；
//   - markdownReport 与合规报告（MD/HTML）均对 URL 去敏 user:pass@。
func TestReportMDCellEscapingAndMaskUserinfo(t *testing.T) {
	got := mdCell("a|b\nc\r\nd<script>alert(1)</script>")
	if strings.ContainsAny(got, "\r\n<>") || strings.Contains(got, "a|b") {
		t.Fatalf("mdCell 未正确转义危险字符: %q", got)
	}
	if !strings.Contains(got, `a\|b`) || !strings.Contains(got, "&lt;script&gt;") {
		t.Fatalf("mdCell 转义格式不符: %q", got)
	}

	rec := &store.ScanRecord{
		ScanSummary: store.ScanSummary{
			URL:       "https://alice:TopSecret123@app.example/home",
			Host:      "app.example",
			Title:     "Bad<img src=x>|Title\nInjected",
			Status:    200,
			ScannedAt: "2026-01-01 00:00:00",
		},
		Result: &engine.Result{
			URL:       "https://alice:TopSecret123@app.example/home",
			Host:      "app.example",
			Title:     "Bad<img src=x>|Title\nInjected",
			Status:    200,
			ScannedAt: "2026-01-01 00:00:00",
			Verified: []map[string]any{
				{
					"check":    "xss-reflected",
					"title":    "反射 XSS <svg/onload=1>",
					"severity": "high",
					"url":      "https://bob:PassWord456@app.example/search?q=1",
					"evidence": "line1\nline2|col",
					"advice":   "转义 <output>",
					"src":      "dast",
				},
			},
			Extras: map[string]any{
				"hygiene": []map[string]any{
					{
						"check":    "hsts-missing",
						"title":    "缺 HSTS",
						"severity": "low",
						"url":      "https://carol:HygSecret789@app.example/",
						"evidence": "no hsts",
						"advice":   "add hsts",
					},
				},
			},
		},
	}

	md := markdownReport(rec)
	for _, secret := range []string{"TopSecret123", "PassWord456", "HygSecret789", "alice:", "bob:", "carol:"} {
		if strings.Contains(md, secret) {
			t.Fatalf("Markdown 报告泄露 URL userinfo %q:\n%s", secret, md)
		}
	}
	if strings.Contains(md, "<img") || strings.Contains(md, "<svg") {
		t.Fatalf("Markdown 报告未转义尖括号:\n%s", md)
	}

	for _, format := range []ComplianceFormat{FormatMarkdown, FormatHTML} {
		out, err := RenderCompliance(rec, FrameworkMLPS, format)
		if err != nil {
			t.Fatalf("RenderCompliance(%s): %v", format, err)
		}
		for _, secret := range []string{"TopSecret123", "PassWord456", "HygSecret789"} {
			if strings.Contains(out, secret) {
				t.Fatalf("合规报告(%s)泄露 URL userinfo %q", format, secret)
			}
		}
	}
}

// TestWelcomeRejectsProxyHeadersNonLoopbackHostAndEscapesToken S-12a 回归：
//   - 存在任何代理转发头（即使 RemoteAddr 为 127.0.0.1）严禁注入明文 Token；
//   - Host 非回环地址时严禁注入明文 Token；
//   - 含特殊字符的 Token 嵌入 HTML 属性前经 URL+HTML 转义，且响应带 Cache-Control: no-store。
func TestWelcomeRejectsProxyHeadersNonLoopbackHostAndEscapesToken(t *testing.T) {
	t.Chdir("../..")
	cfg := config.Default()
	cfg.Store.DataDir = t.TempDir()
	cfg.Scan.Resolve = false
	const rawSecret = `tok"><script>alert(1)</script>`
	cfg.Web.APIToken = rawSecret
	s, err := New(cfg, filepath.Join(t.TempDir(), "cfg.yml"))
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(remote, host string, hdrs map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:5000/welcome", nil)
		req.RemoteAddr = remote
		req.Host = host
		for k, v := range hdrs {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w
	}

	// 1) 同机反代常见转发头（RemoteAddr 仍是 127.0.0.1）→ 禁止注入
	for _, h := range []string{
		"X-Forwarded-For", "X-Real-IP", "Forwarded",
		"X-Forwarded-Host", "X-Forwarded-Proto",
		"CF-Connecting-IP", "True-Client-IP", "Via",
	} {
		w := doReq("127.0.0.1:54321", "127.0.0.1:5000", map[string]string{h: "1.2.3.4"})
		if w.Code != 200 {
			t.Fatalf("header %s status=%d", h, w.Code)
		}
		if strings.Contains(w.Body.String(), "tok") && strings.Contains(w.Body.String(), "alert") {
			t.Fatalf("携带代理头 %s 时不应注入 token", h)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("Cache-Control 应为 no-store，实际 %q", cc)
		}
	}

	// 2) 非回环 Host 头 → 禁止注入
	wHost := doReq("127.0.0.1:54321", "sitelens.example.com", nil)
	if strings.Contains(wHost.Body.String(), "alert") {
		t.Fatal("非回环 Host 头时不应注入 token")
	}

	// 3) 纯本机回环访问：注入内容必须已转义（绝不能出现未转义的 `"><script>`）
	wOK := doReq("127.0.0.1:54321", "127.0.0.1:5000", nil)
	body := wOK.Body.String()
	if strings.Contains(body, rawSecret) || strings.Contains(body, `"><script>alert(1)</script>`) {
		t.Fatal("/welcome 注入的 token 存在未转义属性逃逸/XSS")
	}
	if !strings.Contains(body, "tok%22%3E%3Cscript%3E") {
		t.Fatal("纯本机回环访问应注入经 URL+HTML 转义的 token")
	}
	if cc := wOK.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control 应为 no-store，实际 %q", cc)
	}
}
