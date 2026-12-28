package loginbrute

import (
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/htmlx"
)

// spaPoster 模拟「无 <form> 的 SPA 登录页 + JSON/表单登录接口」。
type spaPoster struct {
	page        string
	jsonBodies  []string
	formPosts   []string
	loginPath   string
	hitUser     string
	hitPass     string
	rejectProbe bool // 是否把探测请求也当成成功（反例：不该命中）
}

func (s *spaPoster) GetSmall(rawURL string) (int, string, error) {
	if strings.HasSuffix(rawURL, ".js") {
		return 200, `function login(u,p){return axios.post("/api/login",{username:u,password:p})}`, nil
	}
	return 200, s.page, nil
}

func (s *spaPoster) PostForm(rawURL string, fields map[string]string) (int, string, error) {
	s.formPosts = append(s.formPosts, rawURL)
	if rawURL != s.loginPath {
		return 404, "not found", nil
	}
	if fields["username"] == s.hitUser && fields["password"] == s.hitPass {
		return 302, "", nil
	}
	return 401, `{"error":"invalid credentials"}`, nil
}

func (s *spaPoster) PostJSON(rawURL, body string) (int, string, error) {
	s.jsonBodies = append(s.jsonBodies, rawURL+"|"+body)
	if rawURL != s.loginPath {
		return 404, "not found", nil
	}
	if strings.Contains(body, `"`+s.hitUser+`"`) && strings.Contains(body, `"`+s.hitPass+`"`) {
		return 200, `{"ok":true,"token":"t"}`, nil
	}
	return 401, `{"error":"invalid credentials"}`, nil
}

// TestLooseInputsParsed <form> 之外的密码框必须被解析出来（否则 SPA 登录页
// 在登录爆破/弱口令审计里完全不可见）。
func TestLooseInputsParsed(t *testing.T) {
	html := `<html><body><div class="card">
<input type="text" name="username" placeholder="用户名">
<input type="password" name="password" placeholder="密码">
<button onclick="doLogin()">登录</button>
</div></body></html>`
	doc := htmlx.Parse(html)
	if len(doc.Forms) != 0 {
		t.Fatalf("该页面没有 <form>：%+v", doc.Forms)
	}
	if len(doc.LooseInputs) != 2 {
		t.Fatalf("游离输入框应有 2 个: %+v", doc.LooseInputs)
	}
	if !doc.HasPassword {
		t.Fatal("游离密码框也应置 Doc.HasPassword")
	}
	form, _ := AnalyzeWithDiag(doc, "https://a.com/login")
	if form == nil {
		t.Fatal("游离密码框应能解析成登录表单")
	}
	if form.UserField != "username" || form.PassField != "password" {
		t.Fatalf("字段推断失败: %+v", form)
	}
}

// TestFormInputsNotDuplicatedAsLoose <form> 内的输入框不得被游离列表重复收集。
func TestFormInputsNotDuplicatedAsLoose(t *testing.T) {
	doc := htmlx.Parse(`<form action="/login" method="post">
<input name="u"><input type="password" name="p"></form>
<input type="password" name="outside">`)
	if len(doc.LooseInputs) != 1 || doc.LooseInputs[0].Name != "outside" {
		t.Fatalf("游离输入框应只含 form 外的那个: %+v", doc.LooseInputs)
	}
}

// TestDiscoverJSLoginEndpoint 脚本里的登录接口字面量 + 两侧字段 → JSON 候选。
func TestDiscoverJSLoginEndpoint(t *testing.T) {
	page := `<html><body><div id="app"></div></body></html>`
	js := `function login(u,p){return axios.post("/api/login",{username:u,password:p},
		{headers:{"content-type":"application/json"}})}` + "`" + `<script src="/app.js"></script>`
	cands := DiscoverLoginCandidates("https://a.com/#/login", page, []string{js})
	var found *LoginCandidate
	for i := range cands {
		if cands[i].URL == "https://a.com/api/login" {
			found = &cands[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("应识别出 /api/login 候选: %+v", cands)
	}
	if found.Encoding != "json" {
		t.Fatalf("窗口含 JSON 线索应判为 json 编码: %+v", found)
	}
	if found.UserField != "username" || found.PassField != "password" {
		t.Fatalf("字段名推断失败: %+v", found)
	}
}

// TestDiscoverLoginEndpointRejectsNoise 静态资源/登出/跨域端点不得成为候选。
func TestDiscoverLoginEndpointRejectsNoise(t *testing.T) {
	html := `<script>var a="/login.js",b="/logout",c="https://cdn.other.com/login";</script>`
	for _, c := range DiscoverLoginCandidates("https://a.com/login", html, nil) {
		if strings.Contains(c.URL, "cdn.other.com") || strings.HasSuffix(c.URL, "login.js") ||
			strings.HasSuffix(c.URL, "/logout") {
			t.Errorf("噪音端点不该成为候选: %+v", c)
		}
	}
}

// TestBruteAutoDiscoverFormLogin 无表单 SPA 登录页 → 自动识别端点并爆破命中。
func TestBruteAutoDiscoverFormLogin(t *testing.T) {
	p := &spaPoster{
		page:      `<html><body><div><input type="text" name="username"><input type="password" name="password"></div></body></html>`,
		loginPath: "https://a.com/login",
		hitUser:   "admin", hitPass: "letmein",
	}
	var logs []string
	hits, err := Brute(p, Options{
		PageURL:    "https://a.com/login",
		Users:      []string{"admin"},
		Passwords:  []string{"letmein"},
		MaxTries:   10,
		OnDiscover: func(l string) { logs = append(logs, l) },
	}, nil)
	if err != nil {
		t.Fatalf("自动识别后应能爆破: %v（日志：%v）", err, logs)
	}
	if len(hits) != 1 || hits[0].User != "admin" || hits[0].Password != "letmein" {
		t.Fatalf("命中失败: %+v", hits)
	}
}

// TestBruteAutoDiscoverJSON 脚本里的 JSON 登录接口 → 自动识别并转 JSON 模式命中。
func TestBruteAutoDiscoverJSON(t *testing.T) {
	p := &spaPoster{
		page:      `<html><body><script src="/app.js"></script><div id="app"></div></body></html>`,
		loginPath: "https://a.com/api/login",
		hitUser:   "admin", hitPass: "letmein",
	}
	hits, err := Brute(p, Options{
		PageURL:   "https://a.com/login",
		Users:     []string{"admin"},
		Passwords: []string{"letmein"},
		MaxTries:  10,
	}, nil)
	if err != nil {
		t.Fatalf("JSON 登录接口自动识别失败: %v", err)
	}
	if len(hits) != 1 || hits[0].Type != "json-api" {
		t.Fatalf("应命中 json-api: %+v", hits)
	}
	if len(p.jsonBodies) == 0 || !strings.Contains(p.jsonBodies[0], "https://a.com/api/login") {
		t.Fatalf("探测应打在识别出的端点: %+v", p.jsonBodies)
	}
}

// TestDiscoverCommonPathsOnlyOnLoginPage 常见路径兜底只在登录页上跑：
// 普通内容页不该被塞 5 个 POST 探针。
func TestDiscoverCommonPathsOnlyOnLoginPage(t *testing.T) {
	page := `<html><body><h1>产品介绍</h1><p>我们提供云服务。</p></body></html>`
	cands := DiscoverLoginCandidates("https://a.com/about", page, nil)
	for _, c := range cands {
		if c.Source == "path" {
			t.Errorf("非登录页不该列常见登录路径候选: %+v", c)
		}
	}
	login := DiscoverLoginCandidates("https://a.com/login", `<html><body><h1>请登录</h1></body></html>`, nil)
	if len(login) == 0 {
		t.Fatal("登录页应列常见登录路径候选")
	}
}

// TestBruteAutoDiscoverDisabled AutoDiscover=false 时回到旧行为（直接报错）。
func TestBruteAutoDiscoverDisabled(t *testing.T) {
	p := &spaPoster{page: `<html><body>no form</body></html>`, loginPath: "https://a.com/api/login"}
	off := false
	_, err := Brute(p, Options{
		PageURL: "https://a.com/", Users: []string{"a"}, Passwords: []string{"b"},
		MaxTries: 5, AutoDiscover: &off,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "未解析到") {
		t.Fatalf("关闭自动识别应报旧错误: %v", err)
	}
}

// TestProbeLoginCandidateRejects 端点语义确认：404/登录页原样回吐 一律否决。
func TestProbeLoginCandidateRejects(t *testing.T) {
	p := &spaPoster{loginPath: "https://a.com/api/login"}
	if ok, why := ProbeLoginCandidate(p, &LoginCandidate{URL: "https://a.com/nope",
		Encoding: "form", UserField: "username", PassField: "password"}); ok {
		t.Fatalf("404 端点不应采信: %s", why)
	}
	// 响应把登录页原样吐回（含 password 框）→ 否决
	back := &loginPageEchoPoster{}
	if ok, why := ProbeLoginCandidate(back, &LoginCandidate{URL: "https://a.com/x",
		Encoding: "form", UserField: "username", PassField: "password"}); ok {
		t.Fatalf("回吐登录页的端点不应采信: %s", why)
	}
	// 401 → 采信
	c := &LoginCandidate{URL: "https://a.com/api/login",
		Encoding: "form", UserField: "username", PassField: "password"}
	if ok, _ := ProbeLoginCandidate(p, c); !ok {
		t.Fatal("401 端点应采信为登录处理器")
	}
	if c.Encoding != "form" {
		t.Fatalf("端点同时收表单时不该改编码: %+v", c)
	}
}

// jsonOnlyPoster 只收 JSON 体的登录接口（表单提交回 415）。
type jsonOnlyPoster struct{ posts int }

func (j *jsonOnlyPoster) GetSmall(string) (int, string, error) { return 200, "<html></html>", nil }
func (j *jsonOnlyPoster) PostForm(string, map[string]string) (int, string, error) {
	j.posts++
	return 415, `{"error":"unsupported media type"}`, nil
}
func (j *jsonOnlyPoster) PostJSON(string, string) (int, string, error) {
	j.posts++
	return 401, `{"error":"invalid credentials"}`, nil
}

// TestProbeLoginCandidateSwitchesToJSON 只吃 JSON 的端点：415 后改按 JSON 探一次并回写编码。
func TestProbeLoginCandidateSwitchesToJSON(t *testing.T) {
	p := &jsonOnlyPoster{}
	c := &LoginCandidate{URL: "https://a.com/api/login", Encoding: "form",
		UserField: "username", PassField: "password"}
	ok, why := ProbeLoginCandidate(p, c)
	if !ok {
		t.Fatalf("JSON 端点应采信: %s", why)
	}
	if c.Encoding != "json" {
		t.Fatalf("只吃 JSON 的端点应回写编码: %+v", c)
	}
	if p.posts != 2 {
		t.Fatalf("应探两次（form 415 → json 401），实际 %d", p.posts)
	}
}

// loginPageEchoPoster 任何提交都返回登录页（含密码框）。
type loginPageEchoPoster struct{}

func (l *loginPageEchoPoster) GetSmall(string) (int, string, error) {
	return 200, `<html>login</html>`, nil
}
func (l *loginPageEchoPoster) PostForm(string, map[string]string) (int, string, error) {
	return 200, `<html><form><input type="password" name="p"></form></html>`, nil
}
func (l *loginPageEchoPoster) PostJSON(string, string) (int, string, error) {
	return 200, `<html><input type="password"></html>`, nil
}

// rateLimitPoster 任意提交都回 429 的站（探测阶段必须立刻停手）。
type rateLimitPoster struct{ posts int }

func (r *rateLimitPoster) GetSmall(string) (int, string, error) {
	return 200, `<html><body>login <script>axios.post("/api/login",{username:1,password:2})</script></body></html>`, nil
}
func (r *rateLimitPoster) PostForm(string, map[string]string) (int, string, error) {
	r.posts++
	return 429, `{"error":"too many requests"}`, nil
}
func (r *rateLimitPoster) PostJSON(string, string) (int, string, error) {
	r.posts++
	return 429, `{"error":"too many requests"}`, nil
}

// TestDiscoverStopsOnRateLimit 探测撞上 429 时立刻停手，不再探剩下的候选。
func TestDiscoverStopsOnRateLimit(t *testing.T) {
	p := &rateLimitPoster{}
	cand, logs := discoverLoginForm(p, nil, "https://a.com/login",
		`<html>login<script>axios.post("/api/login",{username:1,password:2})</script></html>`, nil)
	if cand != nil {
		t.Fatalf("限流响应不该被采信为登录端点: %+v", cand)
	}
	if p.posts != 1 {
		t.Fatalf("撞上限流应只探 1 次，实际 %d", p.posts)
	}
	if len(logs) == 0 || !strings.Contains(logs[0], "限流") {
		t.Fatalf("日志应写明限流停手: %v", logs)
	}
}

// TestProbe403StillConfirmed 403 是登录接口的正常「凭据被拒」应答，不该被当限流。
func TestProbe403StillConfirmed(t *testing.T) {
	p := &statusPoster{status: 403, body: `{"error":"forbidden"}`}
	c := &LoginCandidate{URL: "https://a.com/api/login", Encoding: "json",
		UserField: "username", PassField: "password"}
	if ok, why := ProbeLoginCandidate(p, c); !ok {
		t.Fatalf("403 应采信为登录处理器: %s", why)
	}
}

type statusPoster struct {
	status int
	body   string
}

func (s *statusPoster) GetSmall(string) (int, string, error) { return 200, "<html></html>", nil }
func (s *statusPoster) PostForm(string, map[string]string) (int, string, error) {
	return s.status, s.body, nil
}
func (s *statusPoster) PostJSON(string, string) (int, string, error) {
	return s.status, s.body, nil
}

// TestMultiStepAutoDiscover 多步登录页（无 <form>）也能靠自动识别跑起来。
func TestMultiStepAutoDiscover(t *testing.T) {
	p := &spaPoster{
		page:      `<html><body><script>axios.post("/api/login",{username:1,password:2})</script></body></html>`,
		loginPath: "https://a.com/api/login",
		hitUser:   "admin", hitPass: "letmein",
	}
	hits, err := BruteMultiStep(p, Options{
		PageURL: "https://a.com/login", Users: []string{"admin"},
		Passwords: []string{"letmein"}, MaxTries: 10,
	}, nil, nil)
	if err != nil {
		t.Fatalf("多步登录页无表单应回退自动识别: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("应命中一组: %+v", hits)
	}
}
