package crawler

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// newSite 搭一个多页测试站：首页链到 /a 与 /b，/a 链到 /c，/off 是外链。
func newSite(t *testing.T, withRobots bool) *httptest.Server {
	mux := http.NewServeMux()
	pages := map[string]string{
		"/":    `<html><a href="/a?x=1">A</a><a href="/b">B</a><a href="http://ext.example.com/off">外</a></html>`,
		"/a":   `<html><a href="/c">C</a><a href="/">回</a></html>`,
		"/b":   `<html><form action="/login" method="post"><input name="u"><input type="password" name="p"></form></html>`,
		"/c":   `<html>leaf</html>`,
		"/404": `not found`,
	}
	for p, body := range pages {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, body)
		})
	}
	if withRobots {
		mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "User-agent: *\nDisallow: /private/\n")
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func testClient() *httpx.Client {
	return httpx.New(0) // 不限速
}

func TestCrawlBFSCapsAndSameHost(t *testing.T) {
	srv := newSite(t, false)
	opts := config.CrawlerConfig{MaxPages: 10, RespectRobots: false, MaxLinksPerPage: 20}
	c := New(testClient(), opts, srv.URL+"/")
	res := c.Crawl(mustGet(t, srv.URL+"/"), nil)

	if len(res.Pages) != 4 { // / a b c
		t.Fatalf("应爬满 4 页: %d", len(res.Pages))
	}
	extFound := false
	for _, l := range res.AllLinks {
		if hasHost(l, "ext.example.com") {
			extFound = true
		}
	}
	if extFound {
		t.Fatalf("外链不应进入 AllLinks: %v", res.AllLinks)
	}
	if len(res.ParamLinks) != 1 || !containsSub(res.ParamLinks[0], "/a?x=1") {
		t.Fatalf("带参链接收集失败: %v", res.ParamLinks)
	}
	if len(res.Forms) != 1 || !res.Forms[0].HasPwd {
		t.Fatalf("表单收集失败: %+v", res.Forms)
	}
}

func TestCrawlMaxPagesCap(t *testing.T) {
	srv := newSite(t, false)
	opts := config.CrawlerConfig{MaxPages: 2, RespectRobots: false, MaxLinksPerPage: 20}
	c := New(testClient(), opts, srv.URL+"/")
	res := c.Crawl(mustGet(t, srv.URL+"/"), nil)
	if len(res.Pages) != 2 {
		t.Fatalf("MaxPages=2 应只爬 2 页: %d", len(res.Pages))
	}
}

func TestRobotsDisallowed(t *testing.T) {
	srv := newSite(t, true)
	// /private/ 被 robots 禁止：站上没有该页，直接验证 allowed 逻辑
	opts := config.CrawlerConfig{MaxPages: 10, RespectRobots: true, MaxLinksPerPage: 20}
	c := New(testClient(), opts, srv.URL+"/")
	c.loadRobots(srv.URL + "/")
	if !c.allowed(srv.URL + "/public/x") {
		t.Fatal("/public/x 应放行")
	}
	if c.allowed(srv.URL + "/private/admin") {
		t.Fatal("/private/admin 应被 robots 拦截")
	}
}

func TestNormalizeDedup(t *testing.T) {
	if normalize("http://a.com/x") != normalize("http://a.com/x#frag") {
		t.Fatal("fragment 差异应归一")
	}
	if normalize("http://a.com/x") == normalize("http://a.com/y") {
		t.Fatal("不同路径不应归一")
	}
}

func TestPhaseTimeout(t *testing.T) {
	srv := newSite(t, false)
	opts := config.CrawlerConfig{MaxPages: 10, RespectRobots: false,
		MaxLinksPerPage: 20, TimeoutSec: 1}
	c := New(testClient(), opts, srv.URL+"/")
	c.start = time.Now().Add(-2 * time.Second) // 已超时 2 秒
	res := c.Crawl(mustGet(t, srv.URL+"/"), nil)
	if len(res.Pages) != 1 { // 只有首页（已采到的），后续全部超时终止
		t.Fatalf("超时应终止爬取: %d", len(res.Pages))
	}
}

// ---- helpers ----

func mustGet(t *testing.T, url string) *httpx.Response {
	t.Helper()
	resp, err := testClient().GetFollow(url)
	if err != nil || resp == nil {
		t.Fatalf("测试站请求失败: %v", err)
	}
	return resp
}

func containsSub(s, sub string) bool { return strings.Contains(s, sub) }

func hasHost(raw, host string) bool { return strings.Contains(raw, host) }

// recordingRenderer 记录 Render 调用的 URL，恒返回空渲染结果。
// （spa_test.go 已有带渲染内容的 fakeRenderer，这里只要调用记录。）
type recordingRenderer struct{ called []string }

func (f *recordingRenderer) Render(rawURL string) (string, bool) {
	f.called = append(f.called, rawURL)
	return "", true
}

// TestHeadlessAllPages 渲染范围开关：默认仅首页；开启后覆盖全部已爬页。
func TestHeadlessAllPages(t *testing.T) {
	srv := newSite(t, false)

	r1 := &recordingRenderer{}
	opts := config.CrawlerConfig{MaxPages: 10, RespectRobots: false, MaxLinksPerPage: 20}
	c1 := New(testClient(), opts, srv.URL+"/")
	c1.SetRenderer(r1)
	c1.Crawl(mustGet(t, srv.URL+"/"), nil)
	if len(r1.called) != 1 {
		t.Fatalf("默认应仅渲染首页 1 次: %v", r1.called)
	}

	r2 := &recordingRenderer{}
	opts2 := opts
	opts2.HeadlessAllPages = true
	c2 := New(testClient(), opts2, srv.URL+"/")
	c2.SetRenderer(r2)
	c2.Crawl(mustGet(t, srv.URL+"/"), nil)
	if len(r2.called) != 4 { // / a b c 全部渲染
		t.Fatalf("开启后应渲染全部 4 页: %v", r2.called)
	}
}

// TestCrawlSkipsSessionKillPaths 登出/注销路径不进爬取队列。
// 带会话复扫时跟进 /logout 会把会话注销，后续页面全部退化成跳登录页。
func TestCrawlSkipsSessionKillPaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, `<a href="/logout.php">退出</a>
<a href="/user/sign-out">退出2</a>
<a href="/keep.php">保留</a>`)
	})
	mux.HandleFunc("/logout.php", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "bye")
	})
	mux.HandleFunc("/user/sign-out", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "bye")
	})
	mux.HandleFunc("/keep.php", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "keep")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	opts := config.CrawlerConfig{MaxPages: 10, RespectRobots: false, MaxLinksPerPage: 20}
	res := New(testClient(), opts, srv.URL+"/").Crawl(mustGet(t, srv.URL+"/"), nil)
	for _, p := range res.Pages {
		if strings.Contains(p.URL, "logout") || strings.Contains(p.URL, "sign-out") {
			t.Fatalf("登出路径不应被爬取: %v", p.URL)
		}
	}
	if len(res.Pages) != 2 {
		t.Fatalf("应只爬到首页 + /keep.php: %+v", len(res.Pages))
	}
	for _, l := range res.AllLinks {
		if strings.Contains(l, "logout") || strings.Contains(l, "sign-out") {
			t.Fatalf("登出链接不应进入 AllLinks: %s", l)
		}
	}
}

// TestIsSessionKillPath 独立路径段匹配，不误伤同名子串。
func TestIsSessionKillPath(t *testing.T) {
	yes := []string{"/logout", "/logout.php", "/user/signout", "/api/session/end",
		"/log-out.asp", "/Logout.php?next=/home"}
	for _, p := range yes {
		if !isSessionKillPath(p) {
			t.Errorf("%q 应判为会话销毁路径", p)
		}
	}
	no := []string{"/", "/index.php", "/logout_audit.php", "/login.php",
		"/audit", "/user/exits", "/notice.php"}
	for _, p := range no {
		if isSessionKillPath(p) {
			t.Errorf("%q 不应判为会话销毁路径", p)
		}
	}
}
