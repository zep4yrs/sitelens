package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// TestWeakAuditReachesDeepPasswordBeyondOldGuard #107 后续：登录爆破默认护栏
// 放开后（每账号 20 次 / 连续失败 100 次），字典里第 8 个口令就是正确口令时
// 弱口令审计仍能命中。旧默认（每账号 3 次 / 连续失败 5 次）下这个站点必然漏。
// 用默认配置跑（不覆盖 MaxPerUser / MaxConsecutiveFails），顺带钉住
// 「config 的护栏键真的传进了 loginbrute.Options」这条接线。
func TestWeakAuditReachesDeepPasswordBeyondOldGuard(t *testing.T) {
	const want = "deep-pass-8"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form method="post" action="/login">
<input type="text" name="username"><input type="password" name="password"></form></body></html>`))
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("username") == "admin" && r.Form.Get("password") == want {
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "in", Path: "/"})
			w.Header().Set("Location", "/home")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`<html><body><form method="post" action="/login">
<input name="username"><input type="password" name="password"></form>用户名或密码错误</body></html>`))
	})
	mux.HandleFunc("/home", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>后台首页</body></html>`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "weak_users.txt"), []byte("admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pw := ""
	for i := 1; i <= 12; i++ {
		if i == 8 {
			pw += want + "\n"
			continue
		}
		pw += fmt.Sprintf("wrong-%d\n", i)
	}
	if err := os.WriteFile(filepath.Join(dir, "weak_passwords.txt"), []byte(pw), 0o600); err != nil {
		t.Fatal(err)
	}

	newCfg := func() *config.Config {
		cfg := config.Default()
		cfg.Target.AllowPrivate = true
		cfg.Scan.Resolve = false
		cfg.Scan.RateIntervalMS = 0
		cfg.LoginBrute.IntervalMS = 0
		cfg.Active.WordlistDir = dir
		return cfg
	}
	hasWeak := func(res *Result) bool {
		for _, v := range res.Verified {
			if v["check"] == "weak-login-form" {
				return true
			}
		}
		return false
	}

	// 1) 默认配置：护栏是 20/100 → 字典第 8 个口令能试到，命中。
	res := New(newCfg(), nil, nil).Scan(srv.URL, Options{Deep: true, WeakAudit: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	if !hasWeak(res) {
		t.Fatalf("默认护栏下应能试到字典第 8 个口令并命中：%v", res.Verified)
	}

	// 2) 把 config 的 max_per_user 调回旧值 3：同一个站点必须再也命不中——
	// 这条断言的是「config → loginbrute.Options 的护栏接线真接上了」，
	// 只改库层默认值而不接线的话这一步仍会命中。
	cfg := newCfg()
	cfg.LoginBrute.MaxPerUser = 3
	res = New(cfg, nil, nil).Scan(srv.URL, Options{Deep: true, WeakAudit: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	if hasWeak(res) {
		t.Fatalf("loginbrute.max_per_user=3 时不应试到第 8 个口令：%v", res.Verified)
	}
}
