// 协议模板扫描编排（3.0 非 HTTP 检测）：tcp/dns/ssl 模板 × 探测到的
// 服务端口。门禁与主动模块同闸（仅在授权目标 + 主动开启时执行）。
package engine

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/modules"
	"cnb.cool/feng-qiao/sitelens/internal/netx"
	"cnb.cool/feng-qiao/sitelens/internal/nuclei"
)

// NetHit 一条协议模板命中（落 Extras["netproto"]）。
type NetHit struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
	Proto    string `json:"proto"`
	Port     int    `json:"port,omitempty"`
	Evidence string `json:"evidence"`
}

// runNetCheck 协议模板执行 seam（运行期恒为 nuclei.RunNetCheck，测试可注入）。
var runNetCheck = nuclei.RunNetCheck

// netprotoScan 对探测到的服务端口执行协议模板。services 为空时仅跑
// dns 类模板（查询目标域名自身）。返回命中列表（可能为空）。
// cfg 为本次扫描入口捕获的配置快照（A-09）。
func (e *Engine) netprotoScan(cfg *config.Config, host string, services []modules.ServiceHit,
	emit func(kind, text string), cancelled func() bool) []NetHit {

	if cfg == nil {
		cfg = config.Default()
	}
	if cfg.Checks.NucleiDir == "" {
		return nil
	}
	entries := nuclei.IndexCached(filepath.Join(cfg.Store.DataDir, "nuclei_index.json"))
	if len(entries) == 0 {
		return nil
	}
	var protos []nuclei.Entry
	for _, en := range entries {
		if en.Proto == "" {
			continue
		}
		if len(services) == 0 && en.Proto != "dns" {
			continue // 无探测端口时只跑 dns 类模板
		}
		protos = append(protos, en)
	}
	if len(protos) == 0 {
		return nil
	}
	// 严重度优先；协议模板量级 ~两百，独立于 HTTP 模板上限全量调度
	// （B24 解耦：不再复用 NucleiCap，避免 HTTP 子集调参误伤协议覆盖）
	sort.Slice(protos, func(i, j int) bool { return protos[i].Sev < protos[j].Sev })

	ncfg := netx.Config{TimeoutMS: cfg.Active.ProbeTimeoutMS, MaxRounds: 4, AllowedHosts: cfg.Scan.AllowHosts}
	if ncfg.TimeoutMS <= 0 {
		ncfg.TimeoutMS = 3000
	}
	var out []NetHit
	for _, en := range protos {
		if cancelled != nil && cancelled() {
			break
		}
		data, err := os.ReadFile(filepath.Join(cfg.Checks.NucleiDir,
			filepath.FromSlash(en.Path)))
		if err != nil {
			continue
		}
		nc := nuclei.ConvertNetwork(data)
		if nc == nil {
			continue
		}
		if nc.Proto == "dns" {
			// DNS 模板针对域名本身只执行一次（不随端口数重复，也不受 services 为空阻塞）。
			tgt := netx.Target{Scheme: "dns", Host: host}
			hit, sig, err := runNetCheck(nc, tgt, ncfg, cfg.Scan.Resolve)
			if err == nil && hit {
				out = append(out, NetHit{
					ID: nc.ID, Name: nc.Name, Severity: nc.Severity(),
					Proto: nc.Proto, Port: 0, Evidence: sig,
				})
				if emit != nil {
					emit("hit", fmt.Sprintf("协议命中 %s（dns）%s", nc.ID, sig))
				}
			}
			continue
		}
		for _, svc := range services {
			if cancelled != nil && cancelled() {
				break
			}
			// 端口路由：模板声明端口与探测端口一致才跑；无声明端口的全端口跑
			if nc.Proto == "tcp" && nc.Port != 0 && nc.Port != svc.Port {
				continue
			}
			scheme := nc.Proto
			if scheme == "ssl" {
				scheme = "tls"
			}
			tgt := netx.Target{Scheme: scheme, Host: host, Port: svc.Port}
			hit, sig, err := runNetCheck(nc, tgt, ncfg, cfg.Scan.Resolve)
			if err != nil || !hit {
				continue
			}
			out = append(out, NetHit{
				ID: nc.ID, Name: nc.Name, Severity: nc.Severity(),
				Proto: nc.Proto, Port: svc.Port, Evidence: sig,
			})
			if emit != nil {
				emit("hit", fmt.Sprintf("协议命中 %s（%s :%d）%s",
					nc.ID, nc.Proto, svc.Port, sig))
			}
		}
	}
	return out
}
