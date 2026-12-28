// 登录请求自动识别（不依赖 <form>）。
//
// 现实里的登录页越来越少见「标准表单」：SPA 用 <input type=password> +
// onClick 调 axios/fetch 提交；表单的 action 被 JS 接管；登录页只有用户名框
// （先用户名后密码）；甚至入口藏在 bundle 里的接口字面量上。这些情况下
// 「解析含密码框的 <form>」必然失败，登录爆破直接报「未解析到登录表单」。
//
// 本文件换一条路：直接识别「登录请求」本身。
//  1. 从页面内联脚本 / 同域外链脚本 / HTML 里抽候选端点（引号包裹的路径字面量）；
//  2. 用端点两侧的窗口文本推断字段名（username/password 之类的键）与编码（form/json）；
//  3. 没有脚本线索时退化到「页面自身的游离输入框」与常见登录路径；
//  4. 每个候选发一次**故意错误**的凭据探测，按响应语义确认它确实是登录处理器
//     （401/403/422、JSON 错误语义、登录失败关键词），且排除「把登录页原样吐回」
//     与「404/405/5xx」——宁少报不误报，最多 5 个候选。
//
// 全部只读探测：一次错误凭据 POST，不写入、不破坏，护栏（限速/白名单/锁号）
// 与表单模式共用。
package loginbrute

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/htmlx"
)

// LoginCandidate 一个候选登录请求（自动识别产物）。
type LoginCandidate struct {
	URL       string
	Encoding  string // form | json
	UserField string
	PassField string
	Extra     map[string]string // 额外字段（空值占位，仅字段名有意义）
	Source    string            // script | html | loose-input | path
	Evidence  string            // 发现依据（片段，截断；不含凭据）
}

// 候选端点路径线索（小写比对）。命中任一即视为「可能是登录接口」。
var loginPathHints = []string{
	"login", "signin", "sign-in", "sign_in", "logon", "log-in", "auth/login",
	"authenticate", "session/new", "users/sign_in",
}

// 端点路径排除词（登出/静态资源明显不是登录入口）。
var loginPathExcludes = []string{
	"logout", "log-out", "log_out", "signout", "sign-out", "sign_out",
	".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".map",
	".woff", ".woff2", ".ttf", ".eot", ".mp4", ".pdf",
}

// 常见登录接口路径（无任何脚本线索时的兜底，最多 5 个候选）。
var commonLoginPaths = []string{
	"/api/login", "/api/auth/login", "/auth/login", "/login", "/api/signin",
}

var (
	// quotedLiteralRe 引号包裹的字面量（JS/HTML 通用）。
	quotedLiteralRe = regexp.MustCompile(`["'` + "`" + `]([^"'` + "`" + `\s]{1,160})["'` + "`" + `]`)
	// userKeyRe 用户名键名（JSON 键或 form 键）。
	userKeyRe = regexp.MustCompile(`(?i)["']?(username|user_name|user|email|account|loginname|login_name|uname|mobile|phone)["']?\s*[:=]`)
	// passKeyRe 口令键名。
	passKeyRe = regexp.MustCompile(`(?i)["']?(password|passwd|pwd|pass|pass_word|userpwd)["']?\s*[:=]`)
	// jsonHintRe 窗口内出现 JSON 提交线索：显式 JSON 头/序列化，或
	// 「请求体是对象字面量」（axios.post(url, {…}) / fetch body: {...}）——
	// SPA 这样提交默认就是 application/json，按 form 提交会被后端拒。
	jsonHintRe = regexp.MustCompile(`(?i)JSON\.stringify|application/json|` +
		`axios\s*\.\s*(?:post|put)\s*\([^,()]{0,120},\s*\{|` +
		`body\s*:\s*(?:JSON\.stringify\s*\()?\{`)
)

// DiscoverLoginCandidates 从页面 HTML 与脚本内容里推断候选登录请求（不发请求）。
// scriptBodies 为同域外链脚本正文（由调用方拉取后传入，可为空）。
func DiscoverLoginCandidates(pageURL, html string, scriptBodies []string) []LoginCandidate {
	var out []LoginCandidate
	seen := map[string]bool{}
	add := func(c LoginCandidate) {
		key := c.URL + "|" + c.Encoding
		if c.URL == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, c)
	}

	// 1) 脚本 / HTML 里的端点字面量
	texts := append([]string{html}, scriptBodies...)
	for _, text := range texts {
		if text == "" {
			continue
		}
		for _, loc := range quotedLiteralRe.FindAllStringSubmatchIndex(text, -1) {
			lit := text[loc[2]:loc[3]]
			if !looksLikeLoginEndpoint(lit) {
				continue
			}
			abs := resolveEndpoint(pageURL, lit)
			if abs == "" {
				continue
			}
			window := text[maxInt(0, loc[2]-260):minInt(len(text), loc[3]+260)]
			add(candidateFromWindow(abs, window, "script", lit))
		}
	}

	// 2) 页面里游离的密码框（无 form 包裹）：端点=页面自身，字段名按输入框推断
	if doc := htmlx.Parse(html); doc != nil && len(doc.LooseInputs) > 0 {
		if c, ok := candidateFromLooseInputs(doc.LooseInputs, pageURL); ok {
			add(c)
		}
	}

	// 3) 常见登录接口路径（兜底；仍需探测确认才采信）。
	// 只在「页面确实像登录页」时才列：页面有任何登录线索（password 框、
	// login/登录 字样、登录端点线索）才试；否则一个普通内容页也会被塞 5 个
	// POST 探针，纯属浪费请求预算。
	if len(out) == 0 && looksLikeLoginPage(pageURL, html) {
		for _, p := range commonLoginPaths {
			add(LoginCandidate{URL: resolveEndpoint(pageURL, p), Encoding: "form",
				UserField: "username", PassField: "password", Source: "path",
				Evidence: "常见登录接口路径 " + p})
		}
	}
	return out
}

// looksLikeLoginPage 页面是否像登录页（常见路径兜底的前置条件）。
func looksLikeLoginPage(pageURL, html string) bool {
	low := strings.ToLower(html + " " + pageURL)
	for _, kw := range []string{"login", "signin", "sign in", "登录", "登陆", "password"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// candidateFromWindow 按端点两侧窗口文本推断字段名与编码。
func candidateFromWindow(abs, window, source, lit string) LoginCandidate {
	c := LoginCandidate{URL: abs, Encoding: "form", Source: source,
		UserField: "username", PassField: "password",
		Evidence: "端点字面量 " + clipLit(lit)}
	if m := userKeyRe.FindStringSubmatch(window); m != nil {
		c.UserField = m[1]
	}
	if m := passKeyRe.FindStringSubmatch(window); m != nil {
		c.PassField = m[1]
	}
	if jsonHintRe.MatchString(window) {
		c.Encoding = "json"
	}
	return c
}

// candidateFromLooseInputs 无 <form> 包裹的密码框 → 端点取页面自身。
func candidateFromLooseInputs(inputs []htmlx.Input, pageURL string) (LoginCandidate, bool) {
	c := LoginCandidate{URL: pageURL, Encoding: "form", Source: "loose-input",
		Extra: map[string]string{}, Evidence: "页面存在 <form> 之外的密码输入框",
		UserField: "username", PassField: "password"}
	foundPass := false
	userPicked := false
	for _, in := range inputs {
		if in.Type == "password" {
			if !foundPass {
				c.PassField = firstNonEmpty(in.Name, in.ID, in.Placeholder, "password")
				foundPass = true
			}
			continue
		}
		if in.Type == "hidden" {
			if in.Name != "" {
				c.Extra[in.Name] = in.Value
			}
			continue
		}
		if userPicked || (in.Type != "text" && in.Type != "email" && in.Type != "tel") {
			continue
		}
		key := strings.ToLower(in.Name + " " + in.ID + " " + in.Placeholder)
		if hasAny(key, userHints) || hasAny(strings.ToLower(in.Placeholder), toLower(userHintZh)) {
			c.UserField = firstNonEmpty(in.Name, in.ID, "username")
			userPicked = true
		}
	}
	return c, foundPass
}

// looksLikeLoginEndpoint 字面量是否像一个登录端点路径。
func looksLikeLoginEndpoint(lit string) bool {
	s := strings.TrimSpace(lit)
	if s == "" || len(s) > 160 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n<>{}()$") {
		return false
	}
	low := strings.ToLower(s)
	for _, ex := range loginPathExcludes {
		if strings.Contains(low, ex) {
			return false
		}
	}
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return false
		}
		low = strings.ToLower(u.Path)
	}
	if !strings.HasPrefix(low, "/") && !strings.HasPrefix(low, "./") && !strings.HasPrefix(low, "../") {
		return false
	}
	return hasAny(low, loginPathHints)
}

// resolveEndpoint 相对端点按页面地址解析为绝对 URL（同源校验：跨域端点丢弃，
// 避免把第三方 SDK 的 /login 当成本目标）。
func resolveEndpoint(pageURL, ref string) string {
	base, err := url.Parse(strings.TrimSpace(pageURL))
	if err != nil {
		return ""
	}
	ru, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(ru)
	if abs.Host == "" || !strings.EqualFold(abs.Host, base.Host) {
		return ""
	}
	abs.Fragment = ""
	return abs.String()
}

// 探测用凭据（必然错误的组合；只用于确认端点语义，不参与命中）。
const (
	probeUser = "__sl_probe_user__"
	probePass = "__sl_probe_pass__"
)

// maxDiscoverCandidates 单次自动识别最多探测的候选数（成本上限）。
const maxDiscoverCandidates = 5

// ProbeLoginCandidate 向候选端点发一次**错误凭据**探测，按响应语义确认它是否
// 登录处理器。返回 (是否确认, 依据/否决原因)。
//
// 采信条件（任一）：401/403/422；响应含登录失败关键词；JSON 响应带错误语义字段。
// 否决：404/405/5xx/网络错误；响应仍是登录页（含 password 输入框）；
// 其余无任何语义信号的一律不采信（宁少报不误报）。
//
// 编码回写：按 form 探测被 415（不支持的媒体类型）打回时，改按 JSON 再探一次
// ——「表单提交 + JSON 响应」很常见（PHP 也多），响应是 JSON 不代表请求体是
// JSON，所以只有 415/400 这种「你的编码我不收」的明确信号才换编码。
func ProbeLoginCandidate(p Poster, c *LoginCandidate) (bool, string) {
	status, body, err := probeOnce(p, c)
	if err != nil {
		return false, "请求失败：" + err.Error()
	}
	if c.Encoding == "form" && (status == 415 || status == 400) {
		alt := *c
		alt.Encoding = "json"
		if s2, b2, e2 := probeOnce(p, &alt); e2 == nil {
			status, body = s2, b2
			c.Encoding = "json" // 端点只吃 JSON 体：回写给爆破阶段
		}
	}
	low := strings.ToLower(body)
	// 限流信号：立即停止识别（不再继续探后面的候选）。
	// 只看 429 与正文关键词——403 在登录接口上通常是「凭据被拒」的正常应答，
	// 按锁号处理会把可用的端点误判掉（锁号保护仍由爆破阶段的 lockoutSignal 兜）。
	if sig := probeRateLimitSignal(status, body); sig != "" {
		return false, "探测即触发限流信号（" + sig + "）：已停止继续探测"
	}
	switch status {
	case 401, 403, 422:
		return true, fmt.Sprintf("HTTP %d（凭据被拒绝，符合登录处理器语义）", status)
	case 0, 404, 405:
		return false, fmt.Sprintf("HTTP %d（端点不存在/不接受 POST）", status)
	}
	if status >= 500 {
		return false, fmt.Sprintf("HTTP %d（服务端错误）", status)
	}
	if strings.Contains(low, `type="password"`) || strings.Contains(low, "type='password'") {
		return false, "响应仍是登录页（含密码框），非登录处理器"
	}
	if anySubstr(low, classifyInvalidPasswordKeywords) || anySubstr(low, classifyInvalidUserKeywords) {
		return true, "响应含登录失败语义（HTTP " + strconv.Itoa(status) + "）"
	}
	if jsonish(body) && anySubstr(low, []string{`"error"`, `"message"`, `"msg"`, `"code"`, `"success"`, `"ok"`}) {
		return true, "JSON 响应带语义字段（HTTP " + strconv.Itoa(status) + "）"
	}
	return false, "响应无登录处理器语义信号（HTTP " + strconv.Itoa(status) + "）"
}

// probeRateLimitSignal 探测阶段的限流信号（429 或正文限流关键词）。
func probeRateLimitSignal(status int, body string) string {
	if status == http.StatusTooManyRequests {
		return "HTTP 429（尝试次数过多/限流）"
	}
	low := strings.ToLower(body)
	for _, kw := range classifyRateLimitKeywords {
		if strings.Contains(low, kw) {
			return "响应含限流特征「" + kw + "」"
		}
	}
	return ""
}

// probeOnce 按候选编码发一次错误凭据探测。
func probeOnce(p Poster, c *LoginCandidate) (int, string, error) {
	if c.Encoding == "json" {
		return p.PostJSON(c.URL, jsonTemplateOf(*c, probeUser, probePass))
	}
	fields := make(map[string]string, len(c.Extra)+2)
	for k, v := range c.Extra {
		fields[k] = v
	}
	fields[c.UserField] = probeUser
	fields[c.PassField] = probePass
	return p.PostForm(c.URL, fields)
}

// jsonTemplateOf 由候选字段合成 JSON 登录体模板（{user}/{pass} 占位）。
func jsonTemplateOf(c LoginCandidate, user, pass string) string {
	uf, pf := c.UserField, c.PassField
	if uf == "" {
		uf = "username"
	}
	if pf == "" {
		pf = "password"
	}
	var b strings.Builder
	b.WriteString("{")
	b.WriteString(strconv.Quote(uf) + ":" + strconv.Quote(user))
	b.WriteString("," + strconv.Quote(pf) + ":" + strconv.Quote(pass))
	b.WriteString("}")
	return b.String()
}

// discoverLoginForm 自动识别登录请求：逐个候选探测，返回确认的候选与探测日志。
// allow 为授权白名单（Options.AllowHosts）：候选端点逐个校验。
func discoverLoginForm(p Poster, allow []string, pageURL, pageBody string, doc *htmlx.Doc) (*LoginCandidate, []string) {
	var logs []string
	// 同域外链脚本：登录接口常写在 bundle 里（最多 4 个，单个 256KB 上限）
	var scripts []string
	if doc != nil {
		for i, src := range doc.ScriptSrcs {
			if i >= 4 {
				break
			}
			abs := resolveRef(pageURL, src)
			if abs == "" || !sameOrigin(pageURL, abs) {
				continue // 只拉同源脚本，避免把 CDN 上的通用库当成本站点线索
			}
			_, body, err := p.GetSmall(abs)
			if err != nil || body == "" {
				continue
			}
			if len(body) > 256<<10 {
				body = body[:256<<10]
			}
			scripts = append(scripts, body)
		}
	}
	cands := DiscoverLoginCandidates(pageURL, pageBody, scripts)
	if len(cands) > maxDiscoverCandidates {
		cands = cands[:maxDiscoverCandidates]
	}
	for i := range cands {
		c := cands[i]
		// 授权白名单：探测候选端点前先校验（跨域候选已在 resolveEndpoint 丢弃，
		// allow_hosts 启用时仍需拦）
		if err := requireAllowedURL(allow, c.URL); err != nil {
			logs = append(logs, fmt.Sprintf("候选 %s 被白名单拒绝：%v", c.URL, err))
			continue
		}
		ok, why := ProbeLoginCandidate(p, &c)
		logs = append(logs, fmt.Sprintf("候选 %s（%s/%s）→ %s：%s",
			c.URL, c.Source, c.Encoding, map[bool]string{true: "确认", false: "否决"}[ok], why))
		if strings.Contains(why, "限流信号") {
			break // 别把一个正在限流的站点再探下去
		}
		if ok {
			cands[i] = c
			return &cands[i], logs
		}
	}
	return nil, logs
}

// sameOrigin 两个绝对 URL 是否同源（scheme+host）。
func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host) && strings.EqualFold(ua.Scheme, ub.Scheme)
}

// jsonish 响应体是否像 JSON（对象/数组开头，或带 JSON 语义键）。
func jsonish(body string) bool {
	s := strings.TrimSpace(body)
	if s == "" {
		return false
	}
	if s[0] == '{' || s[0] == '[' {
		return true
	}
	return strings.Contains(strings.ToLower(s), `"content-type":"application/json"`)
}

// anySubstr 正文里是否出现任一子串（全小写调用方保证）。
func anySubstr(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func clipLit(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// autoDiscover 在「解析不到登录表单」时的兜底：自动识别登录请求。
// AutoDiscover 显式关闭时返回错误（回到只认表单的旧行为）。
func autoDiscover(p Poster, opts *Options, pageURL, pageBody string, doc *htmlx.Doc) (*LoginCandidate, error) {
	if opts.AutoDiscover != nil && !*opts.AutoDiscover {
		return nil, fmt.Errorf("登录请求自动识别已关闭（Options.AutoDiscover=false）")
	}
	report := opts.OnDiscover
	if report == nil {
		report = func(string) {}
	}
	cand, logs := discoverLoginForm(p, allowHostList(opts.AllowHosts), pageURL, pageBody, doc)
	for _, l := range logs {
		report(l)
	}
	if cand == nil {
		if len(logs) == 0 {
			return nil, fmt.Errorf("没有可探测的登录端点候选（页面无脚本线索、无游离密码框）")
		}
		return nil, fmt.Errorf("探测了 %d 个候选端点，均无登录处理器语义（详见识别日志）", len(logs))
	}
	return cand, nil
}

func boolPtr(v bool) *bool { return &v }
