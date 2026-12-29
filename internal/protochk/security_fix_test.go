package protochk

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/target"
)

func allowLocalInTest(t *testing.T) {
	t.Helper()
	old := target.AllowPrivate()
	target.SetAllowPrivate(true)
	t.Cleanup(func() { target.SetAllowPrivate(old) })
}

// TestProtochkSafeDialBlocksLoopback 验证 allow_private=false 时 HTTP/2 与 WebSocket
// 探测经 SafeDialContext 拦截，不向本地回环建立 TCP 连接。
func TestProtochkSafeDialBlocksLoopback(t *testing.T) {
	old := target.AllowPrivate()
	t.Cleanup(func() { target.SetAllowPrivate(old) })
	target.SetAllowPrivate(false)

	var accepted atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	addr := ln.Addr().String()

	if _, err := CheckHTTP2(context.Background(), "http://"+addr+"/", Options{}); err == nil {
		t.Fatal("allow_private=false 时 CheckHTTP2(http://127.0.0.1) 必须被拒")
	}
	if _, err := CheckWebSocket(context.Background(), "ws://"+addr+"/ws", Options{}); err == nil {
		t.Fatal("allow_private=false 时 CheckWebSocket(ws://127.0.0.1) 必须被拒")
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("被拦截目标不应触发 TCP 建连，实际收到 %d 次", n)
	}

	// TLS 分支同样经 SafeDialContext 拦截。
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		accepted.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	if _, err := CheckHTTP2(context.Background(), tlsSrv.URL, Options{Insecure: true}); err == nil {
		t.Fatal("allow_private=false 时 CheckHTTP2(https://127.0.0.1) 必须被拒")
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("被拦截 TLS 目标不应触发建连，实际收到 %d 次", n)
	}
}

// TestReadHTTP1ResponseHeaderLimit 验证超过 maxHTTP1Headers 行响应头时被拒绝。
func TestReadHTTP1ResponseHeaderLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("HTTP/1.1 200 OK\r\n")
	for i := 0; i < maxHTTP1Headers+5; i++ {
		b.WriteString("X-H: v\r\n")
	}
	b.WriteString("\r\n")
	if _, _, err := readHTTP1Response(bufio.NewReader(strings.NewReader(b.String()))); err == nil {
		t.Fatal("响应头超过上限应返回错误")
	}
}
