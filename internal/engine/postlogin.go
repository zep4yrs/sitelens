// 登录后复扫（弱口令命中之后）。
//
// 此前弱口令命中只产一条「登录表单弱口令」——命中就结束了：
// 登录之后的页面（后台/账户页/接口）第一次扫描根本看不到（爬虫是匿名态），
// 而「低权 → 高权可达性」也只有图里的 priv_change 标注，没有实测。
//
// 这里接上：
//  1. 用命中凭据拿到的会话 Cookie 建一个带认证态的客户端，从首页重新浅爬；
//  2. 逐页做「匿名 vs 登录后」可达性差分：匿名 401/403/跳登录页、登录后 200
//     → 记一条登录后可越权访问的实测发现（不是猜的）；
//  3. 对新发现的链接/表单跑一遍参数级 DAST（复用主流程同一套判定与预算口径，
//     请求量按 cfg.DAST 上限约束）。
//
// 全程失败隔离：任何一步出错只记入 extras["post_login"] 的 note，
// 不影响主扫描结果（登录页永远不该把整次漏扫带挂）。
package engine

import (
	"fmt"
	"log"
	"runtime/debug"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/crawler"
	"cnb.cool/feng-qiao/sitelens/internal/dast"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
	"cnb.cool/feng-qiao/sitelens/internal/loginbrute"
)

// postLoginMaxPages 登录后复扫的爬取页数上限（复扫是追加面，不占主预算）。
// 可由 crawler.post_login_max_pages 覆盖（config.CrawlerConfig）。
const postLoginMaxPages = 100

// postLoginMaxAnonChecks 「匿名 vs 登录后」逐页可达性差分的匿名探活上限。
// 可由 crawler.post_login_max_anon_checks 覆盖。
const postLoginMaxAnonChecks = 50

// cookieFromSetCookie 把命中证据里的 Set-Cookie 列表拼成 Cookie 请求头值。
// 只取 name=value 首段（属性位不进行）。
func cookieFromSetCookie(setCookies []string) string {
	var pairs []string
	seen := map[string]bool{}
	for _, raw := range setCookies {
		head := strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
		kv := strings.SplitN(head, "=", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		pairs = append(pairs, name+"="+strings.TrimSpace(kv[1]))
	}
	return strings.Join(pairs, "; ")
}

// postLoginResult 登录后复扫的汇总（写 extras["post_login"]）。
type postLoginResult struct {
	User            string   `json:"user"`
	LoginURL        string   `json:"login_url"`
	HasSession      bool     `json:"has_session"`
	Pages           int      `json:"pages"`
	Links           int      `json:"links"`
	Forms           int      `json:"forms"`
	NewlyAccessible []string `json:"newly_accessible,omitempty"`
	StillDenied     []string `json:"still_denied,omitempty"`
	DASTHits        int      `json:"dast_hits"`
	Note            string   `json:"note,omitempty"`
}

// isAuthGateStatus 匿名访问的「需登录」响应：401/403 或跳到登录页的 3xx。
func isAuthGateStatus(status int, location string) bool {
	if status == 401 || status == 403 {
		return true
	}
	if status >= 300 && status < 400 && loginbrute.LooksLikeLoginPath(location) {
		return true
	}
	return false
}

// runPostLoginScan 命中弱口令后带会话复扫。返回新增的 verified 发现（已 append 进 res）
// 与汇总；调用方只在有命中且有会话 Cookie 时调用。
//
// 失败隔离：内部每一步的失败都折成 note 返回，不向上返错、不 panic 穿透。
func (e *Engine) runPostLoginScan(cfg *config.Config, opts Options, baseURL, loginURL string,
	hit loginbrute.Hit, homeAnonStatus int, anon *httpx.Client, emit func(kind, text string),
	res *Result, col *collector, cancelled func() bool) {

	sum := postLoginResult{User: hit.User, LoginURL: loginURL}
	cookie := cookieFromSetCookie(hit.SetCookie)
	sum.HasSession = cookie != ""
	defer func() {
		res.Extras["post_login"] = sum
	}()

	if cookie == "" {
		sum.Note = "命中响应未带回会话 Cookie（无 Set-Cookie）：无法带会话复扫"
		emit("login", "登录后复扫跳过："+sum.Note)
		return
	}

	sessOpts := opts
	sessOpts.AuthCookie = cookie
	sc := e.newClientWith(cfg, sessOpts)
	defer sc.Close() // 复扫结束释放连接池（带会话客户端只在本次复扫内有效）

	// 1) 带会话从首页重新浅爬
	homeURL := baseURL
	if homeAnonStatus == 401 || homeAnonStatus == 403 {
		homeURL = loginURL // 首页本身就要认证：拿登录页当入口（登录后应可过）
	}
	homeResp, herr := sc.GetFollow(homeURL)
	if herr != nil || homeResp == nil {
		sum.Note = "带会话请求入口页失败"
		emit("login", "登录后复扫跳过："+sum.Note)
		return
	}
	// 复扫用独立页数预算：主扫描的 crawler.max_pages 默认只有 4，直接沿用
	// 会让「登录后可达面」刚到第 2 页就被 cap 掉（后台/管理页全看不到）。
	// 复扫是追加的面，不占主预算，固定按 postLoginMaxPages 走。
	cc := cfg.Crawler
	cc.MaxPages = cfg.Crawler.PostLoginMaxPages
	if cc.MaxPages <= 0 {
		cc.MaxPages = postLoginMaxPages
	}
	anonCap := cfg.Crawler.PostLoginMaxAnonChecks
	if anonCap <= 0 {
		anonCap = postLoginMaxAnonChecks
	}
	cr := crawler.New(sc, cc, baseURL)
	cr.MaxDepth = cfg.Crawler.MaxDepth
	resCr := cr.Crawl(homeResp, nil)
	sum.Pages = len(resCr.Pages)
	sum.Links = len(resCr.ParamLinks)
	sum.Forms = len(resCr.Forms)

	// 2) 「匿名 vs 登录后」可达性差分
	var anonChecked int
	seen := map[string]bool{}
	for _, p := range resCr.Pages {
		u := p.FinalURL
		if u == "" || seen[u] || anonChecked >= anonCap {
			continue
		}
		seen[u] = true
		if strings.TrimSpace(u) == strings.TrimSpace(homeURL) || strings.TrimSpace(u) == strings.TrimSpace(loginURL) {
			continue
		}
		anonChecked++
		ar, aerr := anon.GetDirect(u)
		if aerr != nil || ar == nil {
			continue
		}
		if !isAuthGateStatus(ar.Status, ar.Header("Location")) {
			continue // 匿名也能访问：不是权限变化
		}
		if p.Status < 200 || p.Status >= 400 {
			sum.StillDenied = append(sum.StillDenied, u)
			continue
		}
		sum.NewlyAccessible = append(sum.NewlyAccessible, u)
		res.Verified = append(res.Verified, verifiedMap(map[string]any{
			"check":    "weak-login-privilege",
			"title":    "弱口令登录后可访问需认证页面",
			"severity": "high",
			"url":      u,
			"evidence": fmt.Sprintf("匿名访问 %s 返回 HTTP %d（需认证）；用弱口令账号 %s 登录后返回 HTTP %d",
				u, ar.Status, hit.User, p.Status),
			"advice": "改用强口令与多因素认证；对受限页面做服务端访问控制并记录越权访问审计",
			"src":    "postlogin",
		}))
		emit("hit", "high · 弱口令登录后可访问需认证页面 — "+u)
		if col != nil {
			col.addWeakCredential(hit)
		}
	}

	// 3) 登录后新面跑参数级 DAST（复用主流程同一套判定；预算按 cfg.DAST 且减半）
	links := resCr.ParamLinks
	forms := make([]dast.FormTarget, 0, len(resCr.Forms))
	for _, f := range resCr.Forms {
		if f.Action == "" || len(f.Names) == 0 {
			continue
		}
		forms = append(forms, dast.FormTarget{
			Action: f.Action, Fields: f.Names, FileFields: f.FileFields,
			LoginFields: f.LoginFields, Method: strings.ToLower(f.Method),
		})
	}
	// DAST 只在本次扫描开了 DAST 时跑：只用 WeakAudit 的扫描不该被塞进
	// 大量参数级探针（可达性差分才是这一段的必产出）。
	if opts.DAST && (len(links) > 0 || len(forms) > 0) {
		deepOn := cfg.DAST.DeepProbes
		r := dast.New(dastFetcher{c: sc, blocked: newBlockedTracker(), live: nil}, dast.Options{
			MaxParams:         cfg.DAST.MaxParams,
			MaxURLLen:         cfg.DAST.MaxURLLen,
			DeepProbes:        &deepOn,
			MaxProbesPerClass: cfg.DAST.MaxProbesPerClass,
		})
		for _, f := range r.RunForms(forms) {
			res.Verified = append(res.Verified, dastVerified(f, "postlogin-dast"))
			sum.DASTHits++
		}
		for _, f := range r.Run(links) {
			res.Verified = append(res.Verified, dastVerified(f, "postlogin-dast"))
			sum.DASTHits++
		}
	}
	if sum.Pages == 0 {
		sum.Note = "带会话未爬到登录后可访问的页面"
	}
}

// dastVerified DAST 发现转 verified map（登录后复扫侧，src 标注通道）。
func dastVerified(f dast.Finding, src string) map[string]any {
	return verifiedMap(map[string]any{
		"check": f.Check, "title": f.Title, "severity": f.Severity,
		"url": f.URL, "evidence": f.Evidence, "advice": f.Advice,
		"src": src, "param": f.Param, "payload": f.Payload, "replay": f.Replay,
	})
}

// safePostLogin 带 panic 隔离的登录后复扫入口（登录页不该把整次扫描带挂）。
func safePostLogin(e *Engine, cfg *config.Config, opts Options, baseURL, loginURL string,
	hit loginbrute.Hit, homeAnonStatus int, anon *httpx.Client,
	emit func(kind, text string), res *Result, col *collector, cancelled func() bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[panic] post-login scan: %v\n%s", r, debug.Stack())
			res.Extras["post_login"] = postLoginResult{
				User: hit.User, LoginURL: loginURL,
				Note: "登录后复扫异常（已隔离，主扫描结果不受影响）：" + panicSummary(r),
			}
			emit("login", "登录后复扫异常（已隔离）："+panicSummary(r))
		}
	}()
	e.runPostLoginScan(cfg, opts, baseURL, loginURL, hit, homeAnonStatus, anon, emit, res, col, cancelled)
}
