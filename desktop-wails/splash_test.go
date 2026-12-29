package main

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
)

// 启动页组装：版本与品牌图都必须随文档交付。
func TestBuildSplashHTML(t *testing.T) {
	h := buildSplashHTML()
	if strings.Contains(h, "{{LOGO}}") || strings.Contains(h, "{{VER}}") {
		t.Fatalf("占位符未替换: LOGO=%v VER=%v", strings.Contains(h, "{{LOGO}}"), strings.Contains(h, "{{VER}}"))
	}
	if len(splashPNG) == 0 || !strings.Contains(h, "data:image/png;base64,") {
		t.Fatal("启动页缺少内嵌品牌图标")
	}
	for _, fn := range []string{"setStatus", "setReady", "setError", "fadeOut"} {
		if !strings.Contains(h, "function "+fn+"(") {
			t.Errorf("启动页缺少外部接口 %s", fn)
		}
	}
}

func TestSplashAppAssets(t *testing.T) {
	handler := newAppOptions(nil, nil).Assets.Handler
	for _, path := range []string{splashPath, "/index.html", "/icon.png"} {
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, httptest.NewRequest("GET", path, nil))
		if res.Code != http.StatusOK {
			t.Errorf("local asset %s returned %d", path, res.Code)
			continue
		}
		switch path {
		case splashPath:
			if !strings.Contains(res.Body.String(), "data:image/png;base64,") {
				t.Error("startup icon missing from application handler")
			}
		case "/index.html":
			if !strings.Contains(res.Body.String(), `src="icon.png"`) {
				t.Error("offline fallback must show the original icon")
			}
		case "/icon.png":
			if !bytes.Equal(res.Body.Bytes(), splashPNG) {
				t.Error("offline fallback icon does not match startup")
			}
		}
	}
}

// The original mark must be in the normal document, not a scriptless fallback.
func TestSplashLogoInNormalFlow(t *testing.T) {
	doc := buildSplashHTML()
	_, main, ok := strings.Cut(doc, "<main")
	if !ok {
		t.Fatal("missing splash content")
	}
	main, _, _ = strings.Cut(main, "</main>")
	if strings.Contains(main, "<noscript") || strings.Count(main, `<img class="logo"`) != 1 {
		t.Fatal("expected one unconditional SiteLens logo in the startup view")
	}
	_, src, ok := strings.Cut(main, `src="data:image/png;base64,`)
	if !ok {
		t.Fatal("logo must be bundled with the splash document")
	}
	src, _, _ = strings.Cut(src, `"`)
	data, err := base64.StdEncoding.DecodeString(src)
	if err != nil || !bytes.Equal(data, splashPNG) {
		t.Fatal("logo does not match assets/icon.png")
	}
	img, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || img.Width != img.Height || img.Width < 256 {
		t.Fatalf("expected a high-resolution square app icon: %v, %v", img, err)
	}
}

func TestSplashLocalDocument(t *testing.T) {
	handler := withSplash(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", splashPath, 200}, {"HEAD", splashPath, 200},
		{"POST", splashPath, 405}, {"GET", "/index.html", 418}, {"GET", "/startup.html/more", 418},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status {
			t.Fatalf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.status)
		}
		if tc.status == 200 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("do not reuse a previous release's branding")
		}
		if tc.method == "GET" && tc.status == 200 {
			html := w.Body.String()
			if strings.Count(html, `src="/wails/runtime.js"`) != 1 || !strings.Contains(html, "v"+Version) ||
				strings.Contains(html, `src="http`) || strings.Contains(html, "<!--SHELL_RUNTIME-->") {
				t.Fatal("local splash must include the Wails runtime, version and no remote scripts")
			}
		} else if w.Body.Len() != 0 {
			t.Fatal("splash content returned for an unrelated request")
		}
	}
}

type splashWindowSpy struct {
	application.Window
	calls *[]string
}

func (s *splashWindowSpy) ExecJS(js string)         { *s.calls = append(*s.calls, js) }
func (s *splashWindowSpy) Show() application.Window { *s.calls = append(*s.calls, "show"); return s }
func (s *splashWindowSpy) Close()                   { *s.calls = append(*s.calls, "close") }

// 入场计时锚在启动页首帧：ApplicationStarted 之后到首帧之前（引擎预热、WebView
// 冷启动）不算进 870ms 入场预算。否则预算被前算耗尽，主窗与启动页同一瞬间现身，
// 开屏动画等于没播。
func TestSplashPaintAnchor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		painted  bool
		paintAt  time.Duration
		wantTime time.Duration
	}{
		{"painted", true, 300 * time.Millisecond, 300 * time.Millisecond},
		{"missing", false, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ch := make(chan time.Time, 1)
				start := time.Now()
				if tc.painted {
					go func() {
						time.Sleep(tc.paintAt)
						ch <- time.Now()
					}()
				}
				got := awaitSplashPaint(ch, start)
				if d := got.Sub(start); d != tc.wantTime {
					t.Errorf("入场起点 = launch+%v，want launch+%v", d, tc.wantTime)
				}
			})
		})
	}
}

func TestSplashHandoff(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		loaded, hidden, reduced bool
		// paint：入场起点距 now 多久（0=首帧刚画完，越大=首帧早画完）
		paint    time.Duration
		duration time.Duration
		want     []string
	}{
		// 首帧刚画完：完整 870ms 入场 + 190ms 就绪 + 260ms 退场
		{"warm", true, false, false, 0, 1320 * time.Millisecond, []string{"setReady()", "show", "fadeOut()", "close"}},
		// 首帧早已画完（2s 前）：入场预算耗尽 → 直接交接
		{"slow", true, false, false, 2 * time.Second, 450 * time.Millisecond, []string{"setReady()", "show", "fadeOut()", "close"}},
		// 首帧后 500ms：入场还剩 370ms，不再是「来不及播」
		{"mid", true, false, false, 500 * time.Millisecond, 820 * time.Millisecond, []string{"setReady()", "show", "fadeOut()", "close"}},
		{"missing-event", false, false, false, 2 * time.Second, 610 * time.Millisecond, []string{"show", "fadeOut()", "close"}},
		{"reduced", true, false, true, 0, 0, []string{"setReady()", "show", "fadeOut()", "close"}},
		{"hidden", true, true, false, 0, 1320 * time.Millisecond, []string{"setReady()", "fadeOut()", "close"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				loaded := make(chan struct{})
				if tc.loaded {
					close(loaded)
				}
				var calls []string
				start := time.Now()
				showWorkspace(&splashWindowSpy{calls: &calls}, &splashWindowSpy{calls: &calls}, loaded,
					start.Add(-tc.paint), tc.hidden, tc.reduced)
				if !slices.Equal(calls, tc.want) || time.Since(start) != tc.duration {
					t.Errorf("got %v in %v, want %v in %v", calls, time.Since(start), tc.want, tc.duration)
				}
			})
		})
	}
}

// 入场预算从启动页首帧起算，不从进程启动起算——冷启动「什么都没显示」的那段
// 时间不能把 870ms 入场预算吃光（吃光了主窗与启动页就同一瞬间现身）。
func TestSplashPacing(t *testing.T) {
	for _, tc := range []struct {
		name         string
		sincePaint   time.Duration
		reduced      bool
		wantEntrance time.Duration
	}{
		{"首帧刚画完", 0, false, 870 * time.Millisecond},
		{"首帧后 500ms", 500 * time.Millisecond, false, 370 * time.Millisecond},
		{"首帧后 1s 无入场", time.Second, false, 0},
		{"降级路径", 0, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := splashPacing(tc.sincePaint, tc.reduced).entrance; got != tc.wantEntrance {
				t.Errorf("entrance = %v, want %v", got, tc.wantEntrance)
			}
		})
	}
}
