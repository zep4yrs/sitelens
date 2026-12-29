package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// postLoginSite 一个「登录页 + 需认证后台页 + 后台页有反射点」的小站。
// 匿名访问 /admin 返回 302 → /login；带会话访问返回 200 且有参数反射。
func postLoginSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	const loginPage = `<html><body>
<form method="post" action="/login">
<input type="text" name="username"><input type="password" name="password">
</form></body></html>`
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>门户</title></head><body>
<a href="/admin">后台</a>
<a href="/login">登录</a></body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("username") == "admin" && r.Form.Get("password") == "password" {
				w.Header().Set("Set-Cookie", "SESSION=ok123; Path=/; HttpOnly")
				w.Header().Set("Location", "/admin")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte(`<html>redirect to /admin</html>`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
<input name="username"><input type="password" name="password"></form>用户名或密码错误</body></html>`))
			return
		}
		w.Write([]byte(loginPage))
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("SESSION")
		if err != nil || c.Value != "ok123" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>后台</title></head><body>
<a href="/admin/user?id=1">用户</a> welcome admin</body></html>`))
	})
	mux.HandleFunc("/admin/user", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("SESSION")
		if err != nil || c.Value != "ok123" {
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><body>user ` + r.URL.Query().Get("id") + `</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestWeakLoginThenPostLoginScan 命中弱口令后必须带会话复扫登录后可访问页面：
// /admin 匿名 302 跳登录页、带会话 200 → 产一条「弱口令登录后可访问需认证页面」。
func TestWeakLoginThenPostLoginScan(t *testing.T) {
	srv := postLoginSite(t)
	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Active.WordlistDir = "../../data/wordlists"
	cfg.LoginBrute.MaxUsers = 4
	cfg.LoginBrute.MaxPasswords = 10
	cfg.LoginBrute.MaxTries = 30
	cfg.LoginBrute.IntervalMS = 0
	cfg.Crawler.MaxPages = 10
	eng := New(cfg, nil, nil)

	res := eng.Scan(srv.URL+"/login", Options{Deep: true, WeakAudit: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	var weak, priv bool
	for _, v := range res.Verified {
		switch v["check"] {
		case "weak-login-form":
			weak = true
		case "weak-login-privilege":
			priv = true
			if u, _ := v["url"].(string); !strings.Contains(u, "/admin") {
				t.Errorf("可达性发现应指向 /admin 相关页面：%q", u)
			}
		}
	}
	if !weak {
		t.Fatalf("应命中登录表单弱口令：%v", res.Verified)
	}
	if !priv {
		t.Fatalf("命中弱口令后应带会话复扫并实测登录后可访问页面：%v", res.Verified)
	}
	pl, ok := res.Extras["post_login"].(postLoginResult)
	if !ok {
		t.Fatalf("extras[post_login] 应存在：%v", res.Extras["post_login"])
	}
	if !pl.HasSession || pl.Pages == 0 {
		t.Fatalf("登录后复扫汇总异常：%+v", pl)
	}
}

// TestHome401DoesNotAbortScan 入口 401（需认证站点）不终止整次扫描：
// 不报 Error、扫描继续、把入口记进 auth_gate、仍跑后续阶段。
func TestHome401DoesNotAbortScan(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "123456" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html>unauthorized</html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>内网</title></head><body><a href="/a?x=1">a</a></body></html>`))
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>a ` + r.URL.Query().Get("x") + `</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL, Options{Deep: true, DAST: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("入口 401 不应终止扫描：%q", res.Error)
	}
	ag, ok := res.Extras["auth_gate"].(map[string]any)
	if !ok || ag["status"] != http.StatusUnauthorized {
		t.Fatalf("应记录 auth_gate：%v", res.Extras["auth_gate"])
	}
}

// TestHome404StillAborts 非认证类 4xx（404）仍按原行为终止并报错。
func TestHome404StillAborts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	res := New(cfg, nil, nil).Scan(srv.URL, Options{Deep: true}, nil, nil)
	if res.Error == "" || !strings.Contains(res.Error, "404") {
		t.Fatalf("404 入口应报错：%q", res.Error)
	}
}

// TestCookieFromSetCookie 命中证据的 Set-Cookie → Cookie 头（去属性位、去重）。
func TestCookieFromSetCookie(t *testing.T) {
	got := cookieFromSetCookie([]string{
		"SESSION=ok123; Path=/; HttpOnly",
		"csrf=xyz; Path=/",
		"SESSION=dup; Path=/",
	})
	if got != "SESSION=ok123; csrf=xyz" {
		t.Fatalf("Cookie 拼接异常：%q", got)
	}
	if cookieFromSetCookie(nil) != "" {
		t.Fatal("空 Set-Cookie 应返回空串")
	}
}

// TestHome401BasicAuthBrute 入口 401（Basic 认证）时弱口令审计能打到入口本身：
// 此前 401 入口不在目录探测命中里，Basic 弱口令整站爆破不到。
func TestHome401BasicAuthBrute(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "admin" || p != "admin" {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<html>unauthorized</html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>内网</title></head><body>ok</body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Active.WordlistDir = "../../data/wordlists"
	cfg.LoginBrute.MaxUsers = 3
	cfg.LoginBrute.MaxPasswords = 10
	cfg.LoginBrute.MaxTries = 30
	cfg.LoginBrute.IntervalMS = 0
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL, Options{Deep: true, WeakAudit: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("入口 401 不应报错：%s", res.Error)
	}
	for _, v := range res.Verified {
		if v["check"] == "weak-basic-auth" {
			return
		}
	}
	t.Fatalf("401 入口应做 Basic 弱口令审计：%v", res.Verified)
}

// TestPostLoginScanIgnoresMainMaxPages 登录后复扫用独立页数预算：
// 主扫描 crawler.max_pages 只有 2 时，复扫仍应按 postLoginMaxPages 爬完
// 登录后可达页（否则后台/管理页根本看不到，登录后可达面等于白爬）。
func TestPostLoginScanIgnoresMainMaxPages(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("SESSION"); err == nil && c.Value == "ok" {
			links := ""
			for _, q := range []string{"/p1", "/p2", "/p3", "/p4", "/p5"} {
				links += `<a href="` + q + `">` + q + `</a>`
			}
			_, _ = w.Write([]byte(`<html><body>home ` + links + `</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><a href="/login">登录</a></body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("username") == "admin" && r.Form.Get("password") == "password" {
				w.Header().Set("Set-Cookie", "SESSION=ok; Path=/")
				w.Header().Set("Location", "/home")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
<input name="username"><input type="password" name="password"></form>err</body></html>`))
			return
		}
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
<input name="username"><input type="password" name="password"></form></body></html>`))
	})
	pages := []string{"/home", "/p1", "/p2", "/p3", "/p4", "/p5"}
	for _, p := range pages {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			c, err := r.Cookie("SESSION")
			if err != nil || c.Value != "ok" {
				w.Header().Set("Location", "/login")
				w.WriteHeader(http.StatusFound)
				return
			}
			links := ""
			if p == "/home" {
				for _, q := range pages[1:] {
					links += `<a href="` + q + `">` + q + `</a>`
				}
			}
			_, _ = w.Write([]byte(`<html><body>page ` + p + links + `</body></html>`))
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Active.WordlistDir = "../../data/wordlists"
	cfg.LoginBrute.MaxUsers = 4
	cfg.LoginBrute.MaxPasswords = 10
	cfg.LoginBrute.MaxTries = 30
	cfg.LoginBrute.IntervalMS = 0
	cfg.Crawler.MaxPages = 2 // 主扫描只爬 2 页
	eng := New(cfg, nil, nil)

	res := eng.Scan(srv.URL+"/login", Options{Deep: true, WeakAudit: true}, nil, nil)
	pl, ok := res.Extras["post_login"].(postLoginResult)
	if !ok {
		t.Fatalf("extras[post_login] 应存在：%v / verified=%v", res.Extras, res.Verified)
	}
	if pl.Pages < len(pages) {
		t.Fatalf("登录后复扫应爬完 %d 个可达页（不受主扫描 max_pages 限制），实得 %d: %+v",
			len(pages), pl.Pages, pl)
	}
}
