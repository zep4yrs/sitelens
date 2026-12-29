// 参数名猜测（参数发现）：DAST 只探测「链接里见过的参数」，但很多入口的
// 参数只存在于服务端的 $_GET 里——页面上一个带参链接都没有。
// sqli-labs 的 GET 关卡正是这种形态：索引页只列 Less-N，参数 id 全靠人输，
// 于是「只认已见参数」的口径下 DAST 在这类页面恒零覆盖（Issue #107 实测：
// 匿名态综合扫描对 sqli-labs-php7 一条 SQLi 都报不出）。
//
// 做法：按候选名逐个、跨页面探（外层名、内层页）——先用最可能的 "id" 扫
// 一遍所有无参页，命中的页面直接收下，不再试其它名；没命中的才轮到下一个
// 候选名。这样 24 个关卡只花 24 发就全认出来（按页扫完 12 个名要 288 发）。
//
// 纪律：本步只扩大探测面，不产出任何发现（报不报仍由 DAST 的证据链决定）。
// 请求量有硬上限；关 DAST 的扫描完全不跑。
package engine

import (
	"net/url"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// paramGuessCandidates 候选参数名（顺序即优先级：最常见的 id 最前）。
var paramGuessCandidates = []string{
	"id", "page", "p", "pid", "uid", "cid", "cat", "sort", "kw", "q", "name", "type",
	"item", "no", "num", "key", "s", "search", "lang", "view", "action", "file", "path",
	"user", "username", "pass", "passwd", "email", "code", "token", "order", "limit",
	"offset", "start", "end", "from", "to", "cmd", "exec", "ip", "host", "url", "dir",
}

// 参数发现的资源上限：单次扫描最多 1000 发探针、最多覆盖 200 个页面、
// 单页只认第一个被服务端接受的参数名。
//
// 页数跟上 dastCrawlMaxPages（200）：此前只猜 24 页，爬到第 25 页之后的无参
// 入口（sqli-labs 的 Less-25 往后）即使进了爬取队列也永远拿不到参数名，
// 表现为「爬到了但 DAST 一条都不报」（Issue #107 复测：24 页 22 处 vs
// 48 页 34 处）。探针预算 = 首轮 200 页 + 命中页的对照探针 + 后续候选名。
const (
	paramGuessMaxProbes = 1000
	paramGuessMaxPages  = 200
	paramGuessPerPage   = 1
)

// guessDASTParams 对爬到的无参页面做参数名猜测，返回合成的带参 URL。
// base 是首页/种子响应，pages 是爬取页响应。
func guessDASTParams(base *httpx.Response, pages []*httpx.Response, client *httpx.Client,
	blocked *blockedTracker, live *liveTracker) []string {
	if client == nil {
		return nil
	}
	// 候选页：首页 + 爬取页，只收不带 query 的（带参页由爬寻参数通道覆盖）。
	var cands []*httpx.Response
	seen := map[string]bool{}
	add := func(p *httpx.Response) {
		if p == nil || p.FinalURL == "" || len(cands) >= paramGuessMaxPages {
			return
		}
		u, err := url.Parse(p.FinalURL)
		if err != nil || u.RawQuery != "" {
			return
		}
		key := u.Host + u.Path
		if seen[key] {
			return
		}
		seen[key] = true
		cands = append(cands, p)
	}
	add(base)
	for _, p := range pages {
		add(p)
	}
	if len(cands) == 0 {
		return nil
	}

	var out []string
	done := make([]bool, len(cands)) // 已认到参数名的页面不再试其它候选名
	picked := make([]int, len(cands))
	// ctrl[i] 该页的「对照探针」响应：一个几乎不可能存在的参数名。
	// 若候选名的响应与对照探针一模一样，说明页面只是「见参数就变」
	// （例如任何 query 都回 500 的站点）——不认这个参数名，避免把这类
	// 站点上的猜测探针喂给 DAST 造成整片误报。
	ctrl := make([]*httpx.Response, len(cands))
	probes := 0
	get := func(rawURL string) *httpx.Response {
		probes++
		resp, err := client.GetDirect(rawURL)
		if live != nil {
			live.touch()
		}
		if err != nil || resp == nil {
			return nil
		}
		if blocked != nil && blocked.note(resp) {
			return nil
		}
		return resp
	}
	for _, name := range paramGuessCandidates {
		for i, p := range cands {
			if probes >= paramGuessMaxProbes {
				return out
			}
			if done[i] || picked[i] >= paramGuessPerPage {
				continue
			}
			u, err := url.Parse(p.FinalURL)
			if err != nil {
				continue
			}
			probeURL := withQueryParam(u, name, "1")
			resp := get(probeURL)
			if resp == nil || !paramAccepted(p, resp) {
				continue
			}
			if ctrl[i] == nil {
				cu, cerr := url.Parse(p.FinalURL)
				if cerr != nil {
					continue
				}
				ctrl[i] = get(withQueryParam(cu, "sl_nx_probe_q", "1"))
			}
			if ctrl[i] != nil && sameResp(ctrl[i], resp) {
				continue // 「见参数就变」的页面：不认这个参数名
			}
			picked[i]++
			if picked[i] >= paramGuessPerPage {
				done[i] = true
			}
			out = append(out, probeURL)
		}
	}
	return out
}

// sameResp 两份响应是否等价（状态码相同 + 正文去首尾空白后相同）。
func sameResp(a, b *httpx.Response) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Status == b.Status && strings.TrimSpace(a.Body) == strings.TrimSpace(b.Body)
}

// withQueryParam 在 URL 上追加一个查询参数（编码交给 url.Values）。
func withQueryParam(u *url.URL, name, value string) string {
	c := *u
	q := c.Query()
	q.Set(name, value)
	c.RawQuery = q.Encode()
	return c.String()
}

// paramAccepted 参数被服务端接受的判据（宽松口径，只看「这个参数名服务端
// 读到了没有」）：状态码翻转，或正文（去首尾空白）与裸页不同。
//
// 为什么不做尺寸阈值：sqli-labs Less-1 裸页 691B、`?id=1` 721B 只差 4%——
// 阈值卡严了就把真实入口全漏掉。宽松判据不会带来误报：本步只登记探测点，
// 报不报仍由 DAST 的证据链（报错特征 / 状态翻转 / 布尔差分）决定。
func paramAccepted(base, probe *httpx.Response) bool {
	if base == nil || probe == nil {
		return false
	}
	if base.Status != probe.Status {
		return true
	}
	return strings.TrimSpace(base.Body) != strings.TrimSpace(probe.Body)
}
