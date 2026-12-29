package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// authDeepSite 登录后可达面铺开在 8 个页面上（后台菜单逐页链式跳转），
// 每页一个带参入口；用于验证「认证态爬取不被匿名态默认 4 页截断」。
func authDeepSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	gate := func(w http.ResponseWriter, r *http.Request) bool {
		c, err := r.Cookie("SID")
		if err != nil || c.Value != "ok" {
			http.Redirect(w, r, "/login.php", http.StatusFound)
			return false
		}
		return true
	}
	const loginPage = `<html><body><form method="post" action="/login.php">
<input type="text" name="username"><input type="password" name="password"></form></body></html>`
	mux.HandleFunc("/login.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.Form.Get("username") == "admin" && r.Form.Get("password") == "pw" {
				http.SetCookie(w, &http.Cookie{Name: "SID", Value: "ok", Path: "/"})
				w.Header().Set("Location", "/index.php")
				w.WriteHeader(http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>用户名或密码错误
<form method="post" action="/login.php"><input name="username">
<input type="password" name="password"></form></body></html>`))
			return
		}
		_, _ = w.Write([]byte(loginPage))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		_, _ = w.Write([]byte(`<html><head><title>首页</title></head><body><a href="/index.php">首页</a></body></html>`))
	})
	mux.HandleFunc("/index.php", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		var links strings.Builder
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(&links, `<a href="/p%d.php">第%d页</a>`, i, i)
		}
		_, _ = w.Write([]byte(`<html><head><title>首页</title></head><body>` + links.String() + `</body></html>`))
	})
	for i := 1; i <= 8; i++ {
		i := i
		mux.HandleFunc(fmt.Sprintf("/p%d.php", i), func(w http.ResponseWriter, r *http.Request) {
			if !gate(w, r) {
				return
			}
			next := ""
			if i < 8 {
				next = fmt.Sprintf(`<a href="/p%d.php">下一页</a>`, i+1)
			}
			// 每页一个带参链接：进不了爬取队列就测不到
			_, _ = w.Write([]byte(fmt.Sprintf(`<html><head><title>第%d页</title></head><body><a href="/p%d.php?id=1">条目</a>%s</body></html>`, i, i, next)))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestAuthModeCrawlNotCappedByAnonDefault 配置了认证登录后，爬取面不该还被
// 匿名态默认 crawler.max_pages=4 截断——Issue #107 靶场配 auth_login 后
// 只报 3 条（admin.php 入口 + 两处 SQLi），admin.php 的增删改表单一条都
// 进不来，根因就是认证态爬取仍按 4 页走。
func TestAuthModeCrawlNotCappedByAnonDefault(t *testing.T) {
	srv := authDeepSite(t)
	cfg := config.Default()
	cfg.Target.AllowPrivate = true // 靶场夹具监听 127.0.0.1，显式声明允许扫本机
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Crawler.MaxPages = 4 // 匿名态默认值（保持不动）
	cfg.Auth = config.AuthConfig{
		LoginURL: srv.URL + "/login.php", UserField: "username", PassField: "password",
		Username: "admin", Password: "pw",
	}
	eng := New(cfg, nil, nil)
	res := eng.Scan(srv.URL+"/", Options{Deep: true}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	if len(res.Pages) <= 4 {
		t.Fatalf("认证态爬取不应停在匿名态默认 4 页：爬到 %d 页", len(res.Pages))
	}
	var deep bool
	for _, p := range res.Pages {
		if strings.Contains(p.URL, "/p8.php") {
			deep = true
		}
	}
	if !deep {
		t.Fatalf("认证态应爬到链尾 /p8.php：%v", res.Pages)
	}
}
