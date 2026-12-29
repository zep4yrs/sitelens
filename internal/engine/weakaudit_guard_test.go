package engine

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/target"
)

// TestWeakAuditDisabledDoesNotBruteForce V-P0-1 回归：当 opts.WeakAudit=false 时，
// 即便开启了主动模块且目标存在登录表单或 401 Basic Auth 入口，
// 也绝不能自动触发登录表单弱口令或 BasicAuth 爆破；显式开启 WeakAudit=true 时正常触发。
func TestWeakAuditDisabledDoesNotBruteForce(t *testing.T) {
	old := target.AllowPrivate()
	t.Cleanup(func() { target.SetAllowPrivate(old) })

	newCfg := func() *config.Config {
		cfg := config.Default()
		cfg.Target.AllowPrivate = true
		cfg.Scan.Resolve = false
		cfg.Scan.RateIntervalMS = 0
		cfg.LoginBrute.MaxUsers = 2
		cfg.LoginBrute.MaxPasswords = 2
		cfg.LoginBrute.MaxTries = 4
		cfg.LoginBrute.IntervalMS = 0
		cfg.Active.WordlistDir = filepath.Join("..", "..", "data", "wordlists")
		return cfg
	}

	t.Run("login-form", func(t *testing.T) {
		var postLoginCount atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				postLoginCount.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><title>Login</title></head><body>` +
				`<form action="/login" method="post">` +
				`<input name="username"><input type="password" name="password">` +
				`<button type="submit">Login</button></form></body></html>`))
		})
		mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				postLoginCount.Add(1)
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid credentials"))
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()

		eng := New(newCfg(), nil, nil)
		res := eng.Scan(srv.URL+"/", Options{Deep: true, ActiveFP: true, WeakAudit: false}, nil, nil)
		if res.Error != "" {
			t.Fatalf("扫描失败: %s", res.Error)
		}
		if n := postLoginCount.Load(); n != 0 {
			t.Fatalf("WeakAudit=false 时不应发送任何登录 POST 尝试，实际收到 %d 次", n)
		}
		for _, v := range res.Verified {
			if chk, _ := v["check"].(string); chk == "weak-login-form" || chk == "weak-basic-auth" {
				t.Fatalf("WeakAudit=false 时不应产出弱口令发现: %+v", v)
			}
		}

		resOn := eng.Scan(srv.URL+"/", Options{Deep: true, WeakAudit: true}, nil, nil)
		if resOn.Error != "" {
			t.Fatalf("WeakAudit=true 扫描失败: %s", resOn.Error)
		}
		if postLoginCount.Load() == 0 {
			t.Fatal("WeakAudit=true 时应触发登录表单弱口令审计")
		}
	})

	t.Run("basic-auth-401", func(t *testing.T) {
		var basicAuthCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				basicAuthCount.Add(1)
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="test"`)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized"))
		}))
		defer srv.Close()

		eng := New(newCfg(), nil, nil)
		res := eng.Scan(srv.URL+"/", Options{Deep: true, ActiveFP: true, WeakAudit: false}, nil, nil)
		if res.Error != "" {
			t.Fatalf("401 首页扫描失败: %s", res.Error)
		}
		if n := basicAuthCount.Load(); n != 0 {
			t.Fatalf("WeakAudit=false 时不应发送任何 BasicAuth 爆破尝试，实际收到 %d 次", n)
		}

		resOn := eng.Scan(srv.URL+"/", Options{Deep: true, WeakAudit: true}, nil, nil)
		if resOn.Error != "" {
			t.Fatalf("WeakAudit=true 401 扫描失败: %s", resOn.Error)
		}
		if basicAuthCount.Load() == 0 {
			t.Fatal("WeakAudit=true 时应对 401 入口触发 BasicAuth 弱口令审计")
		}
	})
}
