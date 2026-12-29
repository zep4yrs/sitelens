package server

import (
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/httpx"
	"cnb.cool/feng-qiao/sitelens/internal/protochk"
)

// TestVersionSingleSource 版本号防漂移：服务端 Version 是唯一权威，自报 UA
// 必须带上同一个版本。
//
// 历史上漂过两次：httpx 默认 UA 与批量 webhook 一直停在 `SiteLens/3.0.0`，
// protochk 则在 5.3.4 时被单独更新过——目标侧从 User-Agent 判断不出扫描器
// 到底哪个版本在打它。
func TestVersionSingleSource(t *testing.T) {
	want := "SiteLens/" + Version

	if ua := strings.TrimSpace(webhookUserAgent); !strings.HasPrefix(ua, want+" ") {
		t.Errorf("webhook UA %q 未跟随 Version %q", ua, Version)
	}
	// httpx 默认 UA（配置未指定 user_agent 时实际发出去的那个）。
	c := httpx.NewWithOptions(httpx.ClientOptions{})
	if ua := c.UserAgent(); !strings.HasPrefix(ua, want+" ") {
		t.Errorf("httpx 默认 UA %q 未跟随 Version %q", ua, Version)
	}
	// protochk 协议探测 UA（零值 Options 即默认）。
	if ua := protochk.DefaultUserAgent(); !strings.HasPrefix(ua, want+" ") {
		t.Errorf("protochk 默认 UA %q 未跟随 Version %q", ua, Version)
	}
}
