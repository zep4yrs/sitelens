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

// Time spent initialising the workbench counts toward the entrance. This
// keeps a slow cold launch from incurring a second full animation delay.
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

// The first navigation can complete before Wails installs the listener. A
// missed notification must not strand an always-on-top transparent window.
func showWorkspace(splash, main application.Window, loaded <-chan struct{}, started time.Time, hidden, reduced bool) {
	timing := splashPacing(time.Since(started), reduced)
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
