package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/dast"
	"cnb.cool/feng-qiao/sitelens/internal/htmlx"
)

// TestCollectFormSignalsLooseLoginBox SPA 登录框（无 <form>）也要登记成
// 弱口令审计入口——此前只从 doc.Forms 取，这类登录页入口为零。
func TestCollectFormSignalsLooseLoginBox(t *testing.T) {
	page := `<html><body><div><input type="text" name="username">
<input type="password" name="password"><button>登录</button></div></body></html>`
	doc := htmlx.Parse(page)
	var links []string
	var forms []dast.FormTarget
	var loginForms []loginFormEntry
	collectFormSignals(doc, "https://a.com/login", &links, &forms, &loginForms)
	if len(loginForms) != 1 || loginForms[0].URL != "https://a.com/login" {
		t.Fatalf("游离密码框应登记为登录入口: %+v", loginForms)
	}
}

// TestWeakAuditAutoDiscoversLoginRequest 端到端：SPA 登录页无 <form>，
// 弱口令审计靠「登录请求自动识别」找出 JSON 登录接口并命中弱口令。
func TestWeakAuditAutoDiscoversLoginRequest(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// 登录框是受控组件（无 <form>），提交走 JS → /api/login
		w.Write([]byte(`<html><body><div id="app">
<input type="text" name="username"><input type="password" name="password">
<script>function go(u,p){return axios.post("/api/login",{username:u,password:p})}</script>
</div></body></html>`))
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		s := string(body[:n])
		if strings.Contains(s, `"admin"`) && strings.Contains(s, `"password"`) {
			w.WriteHeader(200)
			w.Write([]byte(`{"ok":true,"token":"t"}`))
			return
		}
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"invalid credentials"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Scan.RateIntervalMS = 0
	cfg.Target.AllowPrivate = true
	cfg.Active.WordlistDir = "../../data/wordlists"
	cfg.LoginBrute.MaxUsers = 2
	cfg.LoginBrute.MaxPasswords = 3
	cfg.LoginBrute.MaxTries = 20
	cfg.LoginBrute.IntervalMS = 0
	eng := New(cfg, nil, nil)
	opts := Options{Deep: true, WeakAudit: true,
		OnEvent: func(kind, text string) { t.Logf("[%s] %s", kind, text) }}
	res := eng.Scan(srv.URL+"/login", opts, nil, nil)
	for _, v := range res.Verified {
		if v["check"] == "weak-login-form" {
			return
		}
	}
	t.Fatalf("自动识别登录请求后应命中弱口令，实得发现 %d 条: %v", len(res.Verified), res.Verified)
}
