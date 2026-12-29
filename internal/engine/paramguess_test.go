package engine

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// sqliStyleSite sqli-labs 形态：索引页用 <area> 列关卡，关卡页**没有任何
// 带参链接与表单**，参数只存在于服务端 $_GET['id']（GET 型）。
// 带 id 的页面按 id 取值回显不同内容（等价于真实的注入入口）。
func sqliStyleSite(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= 6; i++ {
			fmt.Fprintf(&b, `<area href="/Less-%d" alt="Less-%d">`, i, i)
		}
		b.WriteString("</body></html>")
		_, _ = w.Write([]byte(b.String()))
	})
	for i := 1; i <= 6; i++ {
		i := i
		mux.HandleFunc(fmt.Sprintf("/Less-%d", i), func(w http.ResponseWriter, r *http.Request) {
			id := r.URL.Query().Get("id")
			if id == "" {
				_, _ = w.Write([]byte("<html><body>Please input the ID as parameter</body></html>"))
				return
			}
			if strings.ContainsAny(id, "'\"") {
				w.WriteHeader(http.StatusInternalServerError) // 注入引号 → 空 500（display_errors=off）
				return
			}
			_, _ = w.Write([]byte("<html><body>Your Login name:Dumb id=" + id + "</body></html>"))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestDASTGuessesParamOnParamlessLinks 链接里没有 query、页面也没有表单时，
// DAST 仍应通过参数名猜测找到入口并报出 SQLi。
// 这是 Issue #107 的 sqli-labs GET 关卡形态：索引页只列 Less-N，参数 id
// 全靠人输 → 老实现 collectParams 一个参数都收不到，整站 0 条 SQL。
func TestDASTGuessesParamOnParamlessLinks(t *testing.T) {
	srv := sqliStyleSite(t)
	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Checks.Level = "none"
	cfg.Crawler.MaxPages = 4 // 匿名态默认值：DAST 开启时应被抬到 dastCrawlMaxPages
	eng := New(cfg, nil, nil)

	res := eng.Scan(srv.URL+"/", Options{Deep: true, DAST: true, Checks: "none"}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	hits := 0
	for _, v := range res.Verified {
		if v["check"] == "sqli-error" {
			hits++
		}
	}
	if hits == 0 {
		t.Fatalf("无参链接的 SQLi 入口应被参数猜测找到并报出，实际 0 条（pages=%d）", len(res.Pages))
	}
}

// TestDASTCrawlPagesRaisedOnlyWhenDAST 爬取页数下限只在 DAST 开启时抬到
// dastCrawlMaxPages；不开 DAST 的扫描仍走配置的保守值（4 页）。
func TestDASTCrawlPagesRaisedOnlyWhenDAST(t *testing.T) {
	srv := sqliStyleSite(t)

	mk := func() *Engine {
		cfg := config.Default()
		cfg.Target.AllowPrivate = true
		cfg.Scan.Resolve = false
		cfg.Scan.RateIntervalMS = 0
		cfg.Checks.Level = "none"
		cfg.Crawler.MaxPages = 4
		return New(cfg, nil, nil)
	}
	off := mk().Scan(srv.URL+"/", Options{Deep: true, Checks: "none"}, nil, nil)
	if len(off.Pages) > 4 {
		t.Fatalf("未开 DAST 时爬取页数应保持配置的 4 页，实际 %d", len(off.Pages))
	}
	on := mk().Scan(srv.URL+"/", Options{Deep: true, DAST: true, Checks: "none"}, nil, nil)
	if len(on.Pages) <= 4 {
		t.Fatalf("DAST 开启时爬取应抬到至少 %d 页，实际 %d", dastCrawlMaxPages, len(on.Pages))
	}
}

// TestFormSQLiStatusDiff 表单通道的状态差分：POST 表单字段注入引号后由
// 200 翻 500（正文无任何 SQL 报错特征）必须报出 sqli-error。
// sqli-labs Less-11..16 就是这种形态（display_errors=off）。
func TestFormSQLiStatusDiff(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if strings.ContainsAny(r.PostFormValue("uname"), "'\"") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`<html><body><form method="post" action="/login">
<input name="uname"><input name="passwd"></form></body></html>`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Checks.Level = "none"
	cfg.Crawler.MaxPages = 4
	res := New(cfg, nil, nil).Scan(srv.URL+"/login", Options{Deep: true, DAST: true, Checks: "none"}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	for _, v := range res.Verified {
		if v["check"] == "sqli-error" && (v["param"] == "uname" || v["param"] == "passwd") {
			return
		}
	}
	t.Fatalf("表单字段注入引号触发 500 应报 sqli-error，实际 0 条：%+v", res.Verified)
}

// TestDASTParamGuessBeyondOldBudget 「爬到 48 页 × 每页一个无参入口」时
// 尾部入口也要探到：三个预算都往上抬后才成立（Issue #107 复测，sqli-labs
// 形态：Less-25 往后全部爬到但一条不报）。
//
//  1. dastCrawlMaxPages 24 → 48（爬取页数下限）
//  2. paramGuessMaxPages 24 → 48、paramGuessMaxProbes 48 → 192（参数名猜测覆盖面）
//  3. dast.max_params 默认 24 → 48（探测点预算，先到先得会挤掉队尾）
//
// 任一未抬，第 30 个入口都拿不到 DAST 发现 —— 改动前本用例红。
func TestDASTParamGuessBeyondOldBudget(t *testing.T) {
	const pages = 34
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		var b strings.Builder
		b.WriteString("<html><body>")
		for i := 1; i <= pages; i++ {
			fmt.Fprintf(&b, `<a href="/item-%d">item-%d</a>`, i, i)
		}
		b.WriteString("</body></html>")
		_, _ = w.Write([]byte(b.String()))
	})
	for i := 1; i <= pages; i++ {
		i := i
		mux.HandleFunc(fmt.Sprintf("/item-%d", i), func(w http.ResponseWriter, r *http.Request) {
			id := r.URL.Query().Get("id")
			if id == "" {
				_, _ = w.Write([]byte("<html><body>Please input the ID as parameter</body></html>"))
				return
			}
			if strings.ContainsAny(id, `'"`) {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("<html><body>Your Login name:Dumb id=" + id + "</body></html>"))
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	cfg := config.Default()
	cfg.Target.AllowPrivate = true
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Checks.Level = "none"
	cfg.Crawler.MaxPages = 4 // 匿名态默认；DAST 开启时应被抬到 dastCrawlMaxPages
	cfg.DAST.TimeBlind = false
	cfg.DAST.BoolBlind = false
	cfg.DAST.DeepProbes = false
	cfg.DAST.MaxProbesPerClass = 1

	res := New(cfg, nil, nil).Scan(srv.URL+"/", Options{Deep: true, DAST: true, Checks: "none"}, nil, nil)
	if res.Error != "" {
		t.Fatalf("扫描不应报错：%s", res.Error)
	}
	last := fmt.Sprintf("/item-%d", pages)
	for _, v := range res.Verified {
		u, _ := v["url"].(string)
		if v["check"] == "sqli-error" && strings.Contains(u, last) {
			return
		}
	}
	t.Fatalf("尾部无参入口 %s 应报 sqli-error（页数 %d，参数猜测页上限 %d，max_params %d）：%d 条发现",
		last, len(res.Pages), paramGuessMaxPages, cfg.DAST.MaxParams, len(res.Verified))
}
