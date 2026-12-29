package main

import (
	_ "embed"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

// This is a Wails-local asset, never a route on the engine's HTTP server.
const splashPath = "/startup.html"

//go:embed assets/splash.html
var splashTmpl string

//go:embed assets/icon.png
var splashPNG []byte

func buildSplashHTML() string {
	document := strings.ReplaceAll(splashTmpl, "{{VER}}", "v"+Version)
	return strings.Replace(document, `src="icon.png"`, `src="data:image/png;base64,`+
		base64.StdEncoding.EncodeToString(splashPNG)+`"`, 1)
}

// The small, local runtime releases Wails' ExecJS queue. A file opened in a
// browser can still display the same artwork without Wails or a running app.
func withSplash(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != splashPath {
			next.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			doc := strings.Replace(buildSplashHTML(), "<!--SHELL_RUNTIME-->",
				`<script type="module" src="/wails/runtime.js"></script>`, 1)
			_, _ = io.WriteString(w, doc)
		}
	})
}

func firstPageEvent(platform string) events.WindowEventType {
	switch platform {
	case "darwin":
		return events.Mac.WebViewDidFinishNavigation
	case "linux":
		return events.Linux.WindowLoadFinished
	default:
		return events.Windows.WebViewNavigationCompleted
	}
}

type splashTiming struct{ entrance, ready, exit time.Duration }

// splashPaintWait 是等启动页首帧的上限。冷启动的 WebView 可能一秒多才把
// 第一帧放上屏幕，这段时间必须等——正是它把入场预算吃掉才导致动画被跳过。
// 但首帧通知也可能丢失/平台不上报，不能让主窗永远不现身：超时后退回应用
// 启动时刻（此时已过 2s，动画本来就该播完了）。
const splashPaintWait = 2 * time.Second

// Time spent initialising the workbench counts toward the entrance, but the
// clock starts at the splash's first paint, not at process start: whatever
// happened before anything was on screen took nothing away from the animation.
func splashPacing(elapsed time.Duration, reduced bool) splashTiming {
	if reduced {
		return splashTiming{}
	}
	return splashTiming{
		entrance: max(0, 870*time.Millisecond-elapsed),
		ready:    190 * time.Millisecond,
		exit:     260 * time.Millisecond,
	}
}

// awaitSplashPaint 返回入场动画的起点：启动页首帧画上来的那一刻。
//
// 锚在首帧而不是 ApplicationStarted——引擎预热、WebView 冷启动这些「屏幕上
// 什么都没有」的时间若被前算进 870ms 入场预算，预算会归零，主窗与启动页同一
// 瞬间现身（开屏动画等于没播）。首帧通知没来则退回 launch：那时本来就没有
// 动画在播，早交接比一直等好。
func awaitSplashPaint(painted <-chan time.Time, launch time.Time) time.Time {
	select {
	case at := <-painted:
		return at
	case <-time.After(splashPaintWait):
		return launch
	}
}

// The first navigation can complete before Wails installs the listener. A
// missed notification must not strand an always-on-top transparent window.
func showWorkspace(splash, main application.Window, loaded <-chan struct{}, paintedAt time.Time, hidden, reduced bool) {
	timing := splashPacing(time.Since(paintedAt), reduced)
	time.Sleep(timing.entrance)
	// Never spend more than the visual lead-in (or a short grace period
	// after a cold launch) waiting for an event which may already be lost.
	select {
	case <-loaded:
		splash.ExecJS("setReady()")
		time.Sleep(timing.ready)
	case <-time.After(350 * time.Millisecond):
		// A timeout is not a successful page load. Keep the opening label.
	}
	if !hidden {
		main.Show()
	}
	splash.ExecJS("fadeOut()")
	time.Sleep(timing.exit)
	splash.Close()
}
