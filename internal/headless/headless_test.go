package headless

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
)

func TestNewChromeDefaultTimeout(t *testing.T) {
	c := NewChrome(0, "")
	if c.timeout != 20*time.Second {
		t.Fatalf("默认超时应为 20s，实际 %v", c.timeout)
	}
	c2 := NewChrome(5*time.Second, "/path/to/chrome")
	if c2.timeout != 5*time.Second || c2.execPath != "/path/to/chrome" {
		t.Fatalf("显式参数未保留: %+v", c2)
	}
	if err := c2.Close(); err != nil {
		t.Fatalf("Close 不应返回错误: %v", err)
	}
}

func TestRenderRejectsNonHTTPScheme(t *testing.T) {
	c := NewChrome(time.Second, "")
	for _, u := range []string{"", "file:///etc/passwd", "ftp://example.com/a", "javascript:alert(1)"} {
		if _, err := c.Render(u); err == nil {
			t.Errorf("非 http/https 地址 %q 应被拒绝", u)
		}
	}
}

// TestRenderCreatesBrowserContextBeforeRun 回归：Render 必须先通过
// chromedp.NewContext(allocCtx) 创建浏览器上下文再 chromedp.Run，
// 否则永远立刻报 chromedp.ErrInvalidContext（连浏览器进程都不会尝试启动）。
func TestRenderCreatesBrowserContextBeforeRun(t *testing.T) {
	missingBin := filepath.Join(t.TempDir(), "no-such-chromium-binary")
	c := NewChrome(2*time.Second, missingBin)
	_, err := c.Render("http://127.0.0.1:1/")
	if err == nil {
		t.Fatal("不存在的浏览器路径应报错")
	}
	if errors.Is(err, chromedp.ErrInvalidContext) {
		t.Fatalf("Render 缺少 chromedp.NewContext(allocCtx)，报 ErrInvalidContext: %v", err)
	}
}
