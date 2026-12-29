package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// labWeakLoginSite 复刻 Issue #107 靶场（高校学生信息管理系统）的登录形态：
// 登录口令是 admin/admin123，登录后的页面匿名访问被 302 回登录页。
func labWeakLoginSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	const loginPage = `<html><body>
<form method="post" action="/login.php">
<input type="text" name="username"><input type="password" name="password">
</form></body></html>`
	// "/" 即首页 index.php：匿名访问跳登录页（与靶场的 DirectoryIndex 一致）
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("PHPSESSID")
		if err != nil || c.Value != "lab" {
			http.Redirect(w, r, "/login.php", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>首页</title></head><body>
<a href="/admin.php">用户管理</a></body></html>`))
	})
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("username") == "admin" && r.Form.Get("password") == "admin123" {
				http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "lab", Path: "/"})
				w.Header().Set("Location", "index.php")
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte(`<html>redirect</html>`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body><div class="error">用户名或密码错误</div>
<form method="post" action="/login.php">
<input name="username"><input type="password" name="password"></form></body></html>`))
			return
		}
		_, _ = w.Write([]byte(loginPage))
	})
	mux.HandleFunc("/index.php", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("PHPSESSID")
		if err != nil || c.Value != "lab" {
			http.Redirect(w, r, "login.php", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>首页</title></head><body>
<a href="admin.php">用户管理</a></body></html>`))
	})
	mux.HandleFunc("/admin.php", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("PHPSESSID")
		if err != nil || c.Value != "lab" {
			http.Redirect(w, r, "login.php", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>用户管理</title></head><body>admin</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestLabRecallWeakLoginAndPostLogin Issue #107 回归：默认字典（前 50 条）里
// Admin@huawei / Admin@123 / admin@huawei.com 都排在 admin123 前面，而每账号
// 只有 3 次尝试额度——曾经 admin123 永远轮不到 → 弱口令 0 命中 → 登录后复扫
// 整段不触发，报告只剩登录页那几条。现在 3 次额度内必须命中，并带会话复扫
// 出登录后可访问页面。
func TestLabRecallWeakLoginAndPostLogin(t *testing.T) {
	srv := labWeakLoginSite(t)
	cfg := config.Default()
	cfg.Target.AllowPrivate = true // 靶场夹具监听 127.0.0.1，显式声明允许扫本机
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Active.WordlistDir = "../../data/wordlists"
	cfg.LoginBrute.MaxUsers = 8
	cfg.LoginBrute.MaxPasswords = 50 // 字典默认截取量（admin123 在其内）
	cfg.LoginBrute.MaxTries = 400
	cfg.LoginBrute.IntervalMS = 0
	eng := New(cfg, nil, nil)

	res := eng.Scan(srv.URL, Options{Deep: true, WeakAudit: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	var weak, privAdmin bool
	for _, v := range res.Verified {
		switch v["check"] {
		case "weak-login-form":
			weak = true
		case "weak-login-privilege":
			if u, _ := v["url"].(string); strings.Contains(u, "/admin.php") {
				privAdmin = true
			}
		}
	}
	if !weak {
		t.Fatalf("弱口令应命中 admin/admin123：%v", res.Verified)
	}
	if !privAdmin {
		t.Fatalf("命中弱口令后应带会话复扫到 admin.php：%v", res.Verified)
	}
}
