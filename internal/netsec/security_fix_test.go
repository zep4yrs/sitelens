package netsec

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/target"
)

// allowLocalInTest 在本机回环夹具测试期间临时开启 allow_private，并在测试结束后恢复。
func allowLocalInTest(t *testing.T) {
	t.Helper()
	old := target.AllowPrivate()
	target.SetAllowPrivate(true)
	t.Cleanup(func() { target.SetAllowPrivate(old) })
}

// TestNetsecSafeDialBlocksPrivateAndMetadata 验证 SafeDialContext 与 ValidateHostPort
// 在 allow_private=false 时零连接拦截回环地址，在 allow_private=true 时仍永久拦截云元数据。
func TestNetsecSafeDialBlocksPrivateAndMetadata(t *testing.T) {
	old := target.AllowPrivate()
	t.Cleanup(func() { target.SetAllowPrivate(old) })
	target.SetAllowPrivate(false)

	var tcpAccepted atomic.Int32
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
			tcpAccepted.Add(1)
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	var httpHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if hits := CheckPorts("127.0.0.1", []int{port}, 300*time.Millisecond); len(hits) != 0 {
		t.Fatalf("allow_private=false 时 CheckPorts 不应放行回环: %+v", hits)
	}
	if hits := CheckTLS("127.0.0.1", port); len(hits) != 0 {
		t.Fatalf("allow_private=false 时 CheckTLS 不应放行回环: %+v", hits)
	}
	if hits := CheckHost("127.0.0.1", port, false); len(hits) != 0 {
		t.Fatalf("allow_private=false 时 CheckHost 不应放行回环: %+v", hits)
	}
	if got := CheckHosts([]string{"127.0.0.1"}, port, false, 2); len(got["127.0.0.1"]) != 0 {
		t.Fatalf("allow_private=false 时 CheckHosts 不应放行回环: %+v", got)
	}
	if hits := CheckHTTP(srv.URL, nil); len(hits) != 0 {
		t.Fatalf("allow_private=false 时 CheckHTTP 不应放行回环: %+v", hits)
	}
	if n := tcpAccepted.Load(); n != 0 {
		t.Fatalf("被拦截的回环 TCP 监听不应收到连接，实际 %d", n)
	}
	if n := httpHits.Load(); n != 0 {
		t.Fatalf("被拦截的回环 HTTP 服务不应收到请求，实际 %d", n)
	}

	// allow_private=true 仍拦截云元数据与 gov.cn。
	target.SetAllowPrivate(true)
	if hits := CheckHost("169.254.169.254", 80, false); len(hits) != 0 {
		t.Fatalf("云元数据端点不应产出探测结果: %+v", hits)
	}
	if hits := CheckHost("www.gov.cn", 443, false); len(hits) != 0 {
		t.Fatalf("gov.cn 不应产出探测结果: %+v", hits)
	}
}
