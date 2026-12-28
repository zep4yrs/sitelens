package authn

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// 登录成功返回 Set-Cookie 时必须真正捕获会话 Cookie（httpx 把 Set-Cookie
// 从 Headers 摘出放进 SetCookies，旧实现只读 Headers → 恒为空）。
func TestLoginCapturesSessionCookie(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<html><body><form method="post" action="/login">`+
				`<input name="user"><input type="password" name="pass"></form></body></html>`)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("user") == "admin" && r.FormValue("pass") == "pw" {
			http.SetCookie(w, &http.Cookie{Name: "SESSID", Value: "abc123", Path: "/"})
			http.SetCookie(w, &http.Cookie{Name: "role", Value: "admin", Path: "/"})
			fmt.Fprint(w, "<html><body>welcome</body></html>")
			return
		}
		fmt.Fprint(w, `<html><body>失败<form method="post" action="/login">`+
			`<input type="password" name="pass"></form></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := httpx.New(0)
	cookie, ok, msg := Login(c, config.AuthConfig{
		LoginURL: srv.URL + "/login", Username: "admin", Password: "pw"})
	if !ok {
		t.Fatalf("登录应成功: %s", msg)
	}
	if !strings.Contains(cookie, "SESSID=abc123") || !strings.Contains(cookie, "role=admin") {
		t.Fatalf("会话 Cookie 未捕获: %q", cookie)
	}
}

// 密码错误（响应仍是登录表单）必须判定失败并返回空 Cookie。
func TestLoginFailsWithLoginForm(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprint(w, `<html><body><form method="post" action="/login">`+
				`<input name="user"><input type="password" name="pass"></form></body></html>`)
			return
		}
		w.Header().Set("Set-Cookie", "PHPSESSID=guest; Path=/")
		fmt.Fprint(w, `<html><body>口令错误<form method="post" action="/login">`+
			`<input type="password" name="pass"></form></body></html>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := httpx.New(0)
	if cookie, ok, _ := Login(c, config.AuthConfig{
		LoginURL: srv.URL + "/login", Username: "admin", Password: "bad"}); ok || cookie != "" {
		t.Fatalf("登录失败却判定成功: cookie=%q ok=%v", cookie, ok)
	}
}

// captureSetCookie 逐条解析 + 名称去重（同名后写覆盖），只保留 name=value。
func TestCaptureSetCookieParsing(t *testing.T) {
	resp := &httpx.Response{SetCookies: []string{
		"sid=1; Path=/; HttpOnly",
		"theme=dark; Path=/",
		"sid=2; Path=/",
	}}
	got := captureSetCookie(resp)
	if got != "sid=2; theme=dark" {
		t.Fatalf("captureSetCookie = %q", got)
	}
	if captureSetCookie(&httpx.Response{}) != "" {
		t.Fatal("空响应应返回空串")
	}
}
