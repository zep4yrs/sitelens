package target

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

// SafeDialerOptions SafeDialContextWith 的可选参数（供单测注入解析与拨号钩子）。
type SafeDialerOptions struct {
	Timeout  time.Duration
	LookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
}

// SafeDialContext 构造统一的 DNS 固定安全拨号器：
//   - 校验主机名（永久阻断云元数据主机名 / gov.cn / 未开启 allow_private 时的本地保留名）；
//   - 字面 IP 直接执行 ValidateIP；域名经单次 ResolveHostIPs 解析后执行 ValidateIPs 全量校验；
//   - 仅按已校验的规范化 IP 字面量拨号，彻底消除校验与建连之间的 DNS 重绑定 TOCTOU 窗口。
func SafeDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SafeDialContextWith(SafeDialerOptions{Timeout: timeout})
}

// SafeDialContextWith 允许注入 LookupIP / Dial 的安全拨号器构造器。
func SafeDialContextWith(opts SafeDialerOptions) func(ctx context.Context, network, addr string) (net.Conn, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	baseDial := opts.Dial
	if baseDial == nil {
		d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		baseDial = d.DialContext
	}
	lookup := opts.LookupIP
	if lookup == nil {
		lookup = ResolveHostIPs
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		h := strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
		if h == "" {
			return nil, &Error{"目标缺少主机名"}
		}
		if hostBlocked(h) {
			return nil, &Error{"不允许扫描内网或保留主机名"}
		}
		if isGovCn(h) {
			return nil, &Error{"gov.cn 政府网站受代码级保护，SiteLens 拒绝探测（不可通过配置关闭）"}
		}
		if ip, perr := netip.ParseAddr(h); perr == nil {
			if verr := ValidateIP(ip); verr != nil {
				return nil, verr
			}
			return baseDial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		ips, lerr := lookup(ctx, h)
		if lerr != nil {
			return nil, lerr
		}
		if verr := ValidateIPs(ips); verr != nil {
			return nil, verr
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := baseDial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
			if ctx.Err() != nil {
				break
			}
		}
		if lastErr == nil {
			lastErr = errors.New("dial failed")
		}
		return nil, lastErr
	}
}
