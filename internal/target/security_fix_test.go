package target

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestValidateIPCloudMetadataZoneAndReserved 验证 IPv6 Zone ID、NAT64/6to4
// 过渡段、新增云元数据地址在 allow_private=true 时仍永久拦截。
func TestValidateIPCloudMetadataZoneAndReserved(t *testing.T) {
	old := AllowPrivate()
	defer SetAllowPrivate(old)

	alwaysBlocked := []string{
		"169.254.169.254",
		"169.254.170.2",
		"169.254.170.23",
		"168.63.129.16",
		"100.100.100.200",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"fe80::1%eth0",
		"::1%lo0",
		"64:ff9b::7f00:1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::100.100.100.200",
		"2002:a9fe:a9fe::1",
		"198.18.0.1",
		"192.0.2.10",
		"fec0::1",
	}
	for _, priv := range []bool{false, true} {
		SetAllowPrivate(priv)
		for _, raw := range alwaysBlocked {
			addr := netip.MustParseAddr(raw)
			if err := ValidateIP(addr); err == nil {
				t.Errorf("allow_private=%v 时 ValidateIP(%s) 必须拒绝", priv, raw)
			}
			if err := ValidateHostPort("tcp", raw, 80, false); err == nil {
				t.Errorf("allow_private=%v 时 ValidateHostPort(%s) 必须拒绝", priv, raw)
			}
		}
		// URL 形态：IPv6 Zone ID 经 %25 编码进入 url.Parse 后必须被拦截。
		for _, rawURL := range []string{
			"http://[fd00:ec2::254%25eth0]/latest/meta-data/",
			"http://[64:ff9b::169.254.169.254]/",
			"http://[2002:a9fe:a9fe::1]/",
			"http://169.254.170.2/v2/credentials",
			"http://169.254.170.23/v1/credentials",
			"http://168.63.129.16/",
		} {
			for _, resolve := range []bool{false, true} {
				if _, _, _, err := Validate(rawURL, resolve); err == nil {
					t.Errorf("allow_private=%v resolve=%v 时 Validate(%s) 必须拒绝", priv, resolve, rawURL)
				}
			}
		}
	}
}

// TestValidateLiteralIPWhenResolveFalse 验证 Validate(rawURL, false) 对字面量
// 私网/回环 IP 同样走完整 ValidateIP，不再因 resolve=false 放行。
func TestValidateLiteralIPWhenResolveFalse(t *testing.T) {
	old := AllowPrivate()
	defer SetAllowPrivate(old)

	SetAllowPrivate(false)
	for _, rawURL := range []string{
		"http://127.0.0.1:8080/",
		"http://10.0.0.1/",
		"http://192.168.1.1/",
		"http://[::1]:5000/",
		"http://[::ffff:127.0.0.1]/",
	} {
		if _, _, _, err := Validate(rawURL, false); err == nil {
			t.Errorf("allow_private=false resolve=false 时 %s 必须拒绝", rawURL)
		}
	}

	SetAllowPrivate(true)
	if _, _, _, err := Validate("http://127.0.0.1:8080/", false); err != nil {
		t.Errorf("allow_private=true resolve=false 时回环地址应放行: %v", err)
	}
}

// TestSafeDialContextPinsDNSAndBlocksRebinding 验证 SafeDialContextWith 单次解析、
// 按已校验 IP 字面量拨号、以及对混入私网/元数据/gov.cn 目标零拨号拒绝。
func TestSafeDialContextPinsDNSAndBlocksRebinding(t *testing.T) {
	old := AllowPrivate()
	defer SetAllowPrivate(old)
	SetAllowPrivate(false)

	var lookups atomic.Int32
	var dialedAddr string
	var dialCalls atomic.Int32

	dialFn := SafeDialContextWith(SafeDialerOptions{
		Timeout: time.Second,
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			lookups.Add(1)
			switch host {
			case "public.example":
				return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
			case "rebind.example":
				return []netip.Addr{
					netip.MustParseAddr("93.184.216.34"),
					netip.MustParseAddr("127.0.0.1"),
				}, nil
			case "meta.example":
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			default:
				return nil, &Error{"unknown"}
			}
		},
		Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialCalls.Add(1)
			dialedAddr = addr
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	// 1) 公网域名：仅解析 1 次，且拨号目标固定为已校验 IP 字面量（而非域名）。
	conn, err := dialFn(context.Background(), "tcp", "public.example:443")
	if err != nil {
		t.Fatalf("公网域名应拨号成功: %v", err)
	}
	_ = conn.Close()
	if lookups.Load() != 1 {
		t.Fatalf("应仅解析 1 次，实际 %d", lookups.Load())
	}
	if dialedAddr != "93.184.216.34:443" {
		t.Fatalf("应按已校验 IP 字面量拨号，实际 %q", dialedAddr)
	}

	// 2) DNS 混入私网 / 元数据 / gov.cn / 字面量私网：必须零拨号拒绝。
	before := dialCalls.Load()
	for _, addr := range []string{
		"rebind.example:443",
		"meta.example:80",
		"www.gov.cn:443",
		"metadata.google.internal:80",
		"127.0.0.1:80",
		"[fd00:ec2::254%eth0]:80",
		"[64:ff9b::169.254.169.254]:80",
	} {
		if c, derr := dialFn(context.Background(), "tcp", addr); derr == nil {
			if c != nil {
				_ = c.Close()
			}
			t.Errorf("SafeDialContext(%s) 应被拒绝", addr)
		}
	}
	if dialCalls.Load() != before {
		t.Fatalf("被拦截目标不应触发底层拨号，新增拨号次数=%d", dialCalls.Load()-before)
	}

	// 3) allow_private=true 仍拦截云元数据与保留段。
	SetAllowPrivate(true)
	if _, derr := dialFn(context.Background(), "tcp", "meta.example:80"); derr == nil || !strings.Contains(derr.Error(), "元数据") {
		t.Fatalf("allow_private=true 时元数据仍必须拒绝，实际 %v", derr)
	}
}
