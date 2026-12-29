package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/modules"
	"cnb.cool/feng-qiao/sitelens/internal/netx"
	"cnb.cool/feng-qiao/sitelens/internal/nuclei"
)

func waitDirMtimesSettled(t *testing.T, dir string) {
	t.Helper()
	snap := func() map[string]int64 {
		m := map[string]int64{}
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				if info, ierr := d.Info(); ierr == nil {
					m[p] = info.ModTime().UnixNano()
				}
			}
			return nil
		})
		return m
	}
	prev := snap()
	stable := 0
	for i := 0; i < 400; i++ {
		time.Sleep(5 * time.Millisecond)
		cur := snap()
		same := len(cur) == len(prev)
		for k, v := range cur {
			if prev[k] != v {
				same = false
				break
			}
		}
		if same {
			stable++
			if stable >= 2 {
				return
			}
		} else {
			stable = 0
		}
		prev = cur
	}
}

func setupNetprotoFixtures(t *testing.T) *config.Config {
	t.Helper()
	root := t.TempDir()
	nucleiDir := filepath.Join(root, "nuclei")
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(nucleiDir, "dns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(nucleiDir, "network"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(nucleiDir, "ssl"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}

	dnsTPL := `id: test-dns-txt
info:
  name: Test DNS TXT
  severity: info
dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words:
          - "v=spf1"
`
	tcpTPL := `id: test-redis-ping
info:
  name: Test Redis Ping
  severity: high
tcp:
  - port: 6379
    inputs:
      - data: "PING\r\n"
    matchers:
      - type: word
        words:
          - "+PONG"
`
	sslTPL := `id: test-ssl-cert
info:
  name: Test SSL Cert
  severity: medium
ssl:
  - matchers:
      - type: word
        words:
          - "subject="
`
	if err := os.WriteFile(filepath.Join(nucleiDir, "dns", "test-dns.yaml"), []byte(dnsTPL), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nucleiDir, "network", "test-tcp.yaml"), []byte(tcpTPL), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nucleiDir, "ssl", "test-ssl.yaml"), []byte(sslTPL), 0o644); err != nil {
		t.Fatal(err)
	}

	waitDirMtimesSettled(t, nucleiDir)
	cachePath := filepath.Join(dataDir, "nuclei_index.json")
	entries, err := nuclei.Index(nucleiDir, cachePath)
	if err != nil || len(entries) != 3 {
		t.Fatalf("建立测试索引失败: entries=%d err=%v", len(entries), err)
	}

	cfg := config.Default()
	cfg.Checks.NucleiDir = nucleiDir
	cfg.Store.DataDir = dataDir
	cfg.Scan.Resolve = true
	return cfg
}

// TestNetprotoScanDNSRunsOnceAndPropagatesResolve 回归：
// 1) services 为空时，DNS 模板必须仍然执行一次（非 DNS 跳过）；
// 2) services 含多端口时，DNS 模板仍只执行一次（Port=0，不按端口 N 倍重复）；
// 3) SSL 模板构造 netx.Target 时 Scheme 归一为 "tls"（避免被 netx/target 拒绝）；
// 4) resolve 透传 cfg.Scan.Resolve（不再硬编码 false）。
func TestNetprotoScanDNSRunsOnceAndPropagatesResolve(t *testing.T) {
	cfg := setupNetprotoFixtures(t)
	eng := New(cfg, nil, nil)

	type call struct {
		id      string
		proto   string
		scheme  string
		host    string
		port    int
		resolve bool
	}
	var calls []call
	old := runNetCheck
	runNetCheck = func(nc *nuclei.NetCheck, tgt netx.Target, _ netx.Config, resolve bool) (bool, string, error) {
		calls = append(calls, call{
			id: nc.ID, proto: nc.Proto, scheme: tgt.Scheme,
			host: tgt.Host, port: tgt.Port, resolve: resolve,
		})
		return true, "matched-" + nc.Proto, nil
	}
	defer func() { runNetCheck = old }()

	// 场景 1：services 为空 → 只执行 1 次 DNS 模板，且 Port=0、resolve=true
	hitsEmpty := eng.netprotoScan(cfg, "example.com", nil, nil, func() bool { return false })
	if len(calls) != 1 {
		t.Fatalf("services 为空时应只执行 1 次 DNS 模板，实际 %+v", calls)
	}
	if calls[0].proto != "dns" || calls[0].scheme != "dns" || calls[0].port != 0 || !calls[0].resolve {
		t.Fatalf("空 services 时 DNS 调用参数异常: %+v", calls[0])
	}
	if len(hitsEmpty) != 1 || hitsEmpty[0].Proto != "dns" || hitsEmpty[0].Port != 0 {
		t.Fatalf("空 services 应产出 1 条 DNS 命中: %+v", hitsEmpty)
	}

	// 场景 2：services 含 3 个端口 → DNS 仍只执行 1 次、TCP 仅匹配 6379、SSL 用 tls scheme
	calls = nil
	services := []modules.ServiceHit{
		{Port: 80, Service: "http"},
		{Port: 443, Service: "https"},
		{Port: 6379, Service: "redis"},
	}
	hitsMulti := eng.netprotoScan(cfg, "example.com", services, nil, func() bool { return false })
	dnsCount, tcpCount, sslCount := 0, 0, 0
	for _, c := range calls {
		if !c.resolve {
			t.Errorf("resolve 应透传 cfg.Scan.Resolve=true: %+v", c)
		}
		switch c.proto {
		case "dns":
			dnsCount++
			if c.port != 0 {
				t.Errorf("DNS 端口应为 0: %+v", c)
			}
		case "tcp":
			tcpCount++
			if c.port != 6379 {
				t.Errorf("TCP 模板声明端口 6379，不应在其他端口执行: %+v", c)
			}
		case "ssl":
			sslCount++
			if c.scheme != "tls" {
				t.Errorf("SSL 模板拨号 Scheme 应归一为 tls，实际 %q", c.scheme)
			}
		}
	}
	if dnsCount != 1 {
		t.Fatalf("多端口时 DNS 模板仍只应执行 1 次，实际 %d 次: %+v", dnsCount, calls)
	}
	if tcpCount != 1 || sslCount != 3 {
		t.Fatalf("TCP/SSL 调用次数异常: tcp=%d ssl=%d calls=%+v", tcpCount, sslCount, calls)
	}
	if len(hitsMulti) != 5 {
		t.Fatalf("预期命中 5 条（1 DNS + 1 TCP + 3 SSL），实际 %d: %+v", len(hitsMulti), hitsMulti)
	}
}
