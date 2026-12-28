package server

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// /welcome 页面把 api_token 明文填进内嵌 iframe 的 fragment：判据必须是
// 「请求来自本机回环」而不是 Host 头；否则监听非回环地址时任何网络客户端
// GET /welcome 就能拿到 token 并接管全部 /api/*。
func TestWelcomeTokenOnlyForLoopback(t *testing.T) {
	t.Chdir("../..")
	cfg := config.Default()
	cfg.Store.DataDir = t.TempDir()
	cfg.Scan.Resolve = false
	cfg.Web.APIToken = "sk-test-token-0123456789"
	s, err := New(cfg, filepath.Join(t.TempDir(), "cfg.yml"))
	if err != nil {
		t.Fatal(err)
	}
	const secret = "sk-test-token-0123456789"
	get := func(remote, host string) (int, string) {
		req := httptest.NewRequest("GET", "http://127.0.0.1:5000/welcome", nil)
		req.Host = host
		req.RemoteAddr = remote
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	if code, body := get("203.0.113.9:12345", "127.0.0.1:5000"); code != 200 || strings.Contains(body, secret) {
		t.Fatalf("非本机来源不应回填 api_token（status=%d，泄露=%v）", code, strings.Contains(body, secret))
	}
	if _, body := get("127.0.0.1:12345", "127.0.0.1:5000"); !strings.Contains(body, secret) {
		t.Fatal("本机回环访问应回填 api_token（既有行为）")
	}
}
