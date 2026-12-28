// 深度探测面（v5.1）：在核心四类（反射 XSS / 报错 SQLi / 开放重定向 /
// 目录遍历）之外补齐的主动注入家族。
//
// 设计沿用核心探针同一套语义：探针序列按优先级、类内首个命中即短路、
// 判定与基线求差剔除固有回显、命中即填证据链（请求/响应/信号/复现）。
// 全部为无害探针——只触发可观测的解析/执行信号（回显、报错、延迟、
// 响应头新增），不写入、不破坏、不外发真实数据。
//
// 家族清单：
//
//	SSTI        模板注入（四族语法 × 唯一算术乘积回显）
//	SQLi 报错扩展 堆叠/ORDER BY/注释闭合等上下文变体
//	命令注入     分号/管道 sleep 时间差分 + 双确认
//	CRLF 头注入  参数值中 \r\n 注入 → 响应头集合新增
//	NoSQL 注入   操作符注入触发数据层报错回显
//	XPath 注入   引号闭合触发 XPath 解析报错回显
//	LDAP 注入    通配/括号注入触发 LDAP 解析报错回显
//	SSTI/表达式  SpEL / OGNL / EL 报错特征
//	XXE          XML 外部实体解析信号（POST XML 通道）
//	SSRF 内网    指向回环/元数据地址的回显或状态变化（无出带依赖）
//	Log4Shell    ${jndi:} 注入触发的解析特征
package dast

import (
	"regexp"
	"strings"
	"time"
)

// sstiProbes SSTI 探针：四族模板语法 + 唯一算术乘积。
// 乘积 7393*8453=62500029 是 8 位唯一随机值，正常页面不可能天然出现；
// 回显该乘积即说明参数进入了模板求值链（与单纯回显 7393*8453 区分）。
const sstiExpr = "7393*8453"
const sstiResult = "62500029"

var sstiProbes = []string{
	"{{" + sstiExpr + "}}",    // Jinja2 / Twig / Nunjucks / Django
	"${" + sstiExpr + "}",     // JSP EL / FreeMarker / Spring
	"#{" + sstiExpr + "}",     // Thymeleaf / Seam
	"<%= " + sstiExpr + " %>", // ERB / EJS / Rails
	"@(" + sstiExpr + ")",     // Razor / Thymeleaf 部分方言
	"{" + sstiExpr + "}",      // Python format / 部分方言
	"*{" + sstiExpr + "}",     // 部分表达式引擎
}

// cmdProbes 命令注入探针：命令分隔符 + sleep（时间差分确认执行）。
// 只做 sleep，不执行任何破坏性/读取性命令。
var cmdProbes = []string{
	";sleep %ds", "|sleep %ds", "||sleep %ds", "&sleep %ds", "&&sleep %ds",
	"`sleep %ds`", "$(sleep %ds)", "%%0asleep %ds", "\nsleep %ds",
}

// cmdEchoProbes 命令注入的「回显型」探针：命令分隔符 + echo 算术表达式。
// 与 cmdProbes 的分工：sleep 只覆盖「盲」场景（回显不可见），而
// DVWA Command Injection 这类模块把命令输出直接回显在响应正文里，
// 时间差分通道对它完全无效（命令秒回，延迟不超阈值）——那条通道
// 此前被当成"命令注入能力已具备"的证据，实际是判定面缺一条路。
//
// 风险控制：只 echo 一个唯一算术乘积，不读文件、不写文件、不连网。
// 乘积用与 SSTI 不同的常量，避免两族探针在同一响应里互相误判。
const cmdEchoExpr = "7393*8453+11"
const cmdEchoResult = "62500040"

var cmdEchoProbes = []string{
	";echo %s", "|echo %s", "||echo %s", "&echo %s", "&&echo %s",
	"`echo %s`", "$(echo %s)", "%%0aecho %s", "\necho %s",
}

// crlfHeaders CRLF 注入时观测的注入头名（参数值注入 \r\n 后响应头应新增）。
const crlfHeaderName = "X-Sitelens-Crlf"
const crlfInject = "%0d%0a" + crlfHeaderName + ":%20sl9z7"

// nosqlMarkers NoSQL 操作符注入触发数据层报错的回显特征。
// 不列 "$ne"/"$gt"/"$where" 等操作符字面量——它们在探针自身里，
// 反射回显会被误判；只认数据层报错文本。
var nosqlMarkers = []string{
	"mongoerror", "mongodb", "bson", "unknown operator",
	"objectid", "cast to objectid", "cannot canonicalize",
	"redis error", "wrong number of arguments for",
}

// xpathMarkers XPath 注入触发解析报错的回显特征。
var xpathMarkers = []string{
	"xpathexception", "invalid xpath", "xpath syntax", "unterminated literal",
	"system.xml.xpath", "xpathselect", "xml.xpath", "invalid expression",
}

// ldapMarkers LDAP 注入触发解析报错的回显特征。
var ldapMarkers = []string{
	"ldapexception", "ldap_search", "invalid dn syntax", "javax.naming",
	"ldap error", "bad search filter", "protocol error", "namingexception",
}

// spelMarkers 表达式注入（SpEL / OGNL / EL）触发的解析报错特征。
var spelMarkers = []string{
	"spelparseexception", "el1007e", "el exception", "ognlexception",
	"methodnotfoundexception", "expression evaluation", "propertynotfoundexception",
	"javax.el.", "el.expressionfactory", "templateinputexception",
}

// log4jMarkers Log4Shell 注入触发的解析特征（回显型误用；出带依赖另计）。
// 只认异常类名/堆栈特征，不认 "jndi"/"ldap://" 这类出现在探针自身或正常
// 文档里的字符串——反射回显型靶场会把探针原样吐出，弱标记必误报。
var log4jMarkers = []string{
	"javax.naming.communicationexception", "javax.naming.namingexception",
	"javax.naming.ldapexception", "lookup failed for", "javax.naming.name",
}

// expressionProbes 表达式注入探针（SpEL / OGNL / EL 常见定界符）。
var expressionProbes = []string{"${7393*8453}", "*{7393*8453}", "%{7393*8453}", "#{7393*8453}"}

// nosqlProbes NoSQL 操作符注入探针（对象形态 + 数组形态 + 逻辑恒真）。
var nosqlProbes = []string{
	`{"$ne":""}`, `[$ne]=1`, `' || '1'=='1`,
	`{"$gt":""}`, `[$gt]=`, `{"$where":"1"}`,
}

// xpathProbes XPath 注入探针（引号闭合 / 谓词恒真）。
var xpathProbes = []string{"'", `"`, "']", "1' or '1'='1", `x' or 'x'='x`}

// ldapProbes LDAP 注入探针（通配符 / 括号闭合）。
var ldapProbes = []string{"*", "*)(", "*))%00", ")(cn=*", `\*`}

// log4jProbes Log4Shell 探针（JNDI lookup 三形态）。
var log4jProbes = []string{
	"${jndi:ldap://127.0.0.1/sl}",
	"${jndi:rmi://127.0.0.1/sl}",
	"${${lower:j}ndi:ldap://127.0.0.1/a}",
}

// sqliErrorExtra 报错 SQLi 的上下文变体探针（堆叠/排序/注释闭合）。
// 与核心 sqliErrorProbes 合并使用，覆盖不同 DBMS 与拼接上下文。
var sqliErrorExtra = []string{
	"' AND 1=CONVERT(int,(SELECT @@version))--",
	"1 ORDER BY 100--",
	"';--",
	"1')--",
	"\");--",
	"' UNION SELECT 1,2,3--",
}

// deepResidual 深度面里探针序列循环覆盖不到的两件（每目标一次）：
//   - CRLF 头注入：判定要看响应头集合与基线求差，不是单纯回显匹配；
//   - 命令注入：时间差分 + 双确认，一次判定要发多个请求。
//
// 其余深度家族（SSTI / 表达式 / NoSQL / XPath / LDAP / Log4j）都是标准
// 「单发探针 + 类内短路」形态，统一由 probeSequences 的类表跑，
// 这里不再重复发请求。
func (r *Runner) deepResidual(tgt Target, baseHeaders map[string]bool, done *int, total int) []Finding {
	if !r.deepEnabled() {
		return nil
	}
	label := shortLabel(tgt)
	var hits []Finding
	emit := func(f Finding) {
		if r.opts.OnHit != nil {
			r.opts.OnHit(f)
		}
		hits = append(hits, f)
	}

	// 1) CRLF 头注入：注入 \r\n 后响应头集合新增
	if r.opts.CRLF {
		// crlfInject 是预编码形态（%0d%0a…），必须原样上线，不能走 setParam
		// 的 url.Values.Encode——否则 "%" 被二次编码成 "%25"，服务端只解码
		// 出字面 %0d%0a 文本，注入实际不生效（BUG-017）。
		u := rawSetParam(tgt.URL, tgt.Param, crlfInject)
		if len(u) <= r.opts.MaxURLLen {
			resp := probeGet(r, u, label, done, total)
			if resp != nil {
				if f := judgeDeep("crlf", resp, "", Target{URL: tgt.URL, Param: tgt.Param}, crlfInject); f != nil {
					f.Payload = crlfInject
					chainEvidence(f, u, resp)
					f.Signals = []string{"响应头新增 " + crlfHeaderName}
					emit(*f)
				}
			}
		}
	}

	// 2) 命令注入：分隔符 + sleep 时间差分 + 双确认
	if r.opts.CmdInject {
		if f := r.cmdInject(tgt, label, done, total); f != nil {
			emit(*f)
		}
	}

	// 3) 命令注入（回显型）：分隔符 + echo 算术表达式，以求值回显判定。
	// 与时间差分互补——回显型目标命令秒回，时间通道必然漏。
	if r.opts.CmdInject {
		if f := r.cmdEchoInject(tgt, label, done, total); f != nil {
			emit(*f)
		}
	}

	// 4) 随机差分：同一个带参页面连打两次，看会话类载体的值是否「每刷必变」。
	// 这是弱随机标识的强信号——时间戳型会话 ID / 无状态防缓存令牌都这样。
	// 只能走路径级判定（要拿同一 URL 的两次完整响应），故不入探针序列表。
	if f := r.sessionDiff(tgt, label, done, total); f != nil {
		emit(*f)
	}
	return hits
}

// cmdEchoInject 命令注入回显通道：注入 echo <唯一乘积>，以运算结果回显判定。
//
// 关键误报防线：回显型站点会把 payload 原样吐出（`127.0.0.1;echo 7393*8453+11`），
// 响应里因此**也含**表达式子串。因此不能只看"结果出现"，必须看：
//  1. 出现了**求值结果**（62500040），而 payload 自身不含它（算术式 vs 结果）；
//  2. 该结果在基线与原始 payload 回显里都不存在；
//  3. 结果出现处不是被命令/算术标记包裹的字面量（URL 编码回显形态亦然）。
func (r *Runner) cmdEchoInject(tgt Target, label string, done *int, total int) *Finding {
	budget := r.opts.MaxProbesPerClass
	if budget <= 0 {
		budget = 12
	}
	probes := cmdEchoProbes
	if len(probes) > budget {
		probes = probes[:budget]
	}
	// 基线：正常值响应，取正文做差（benign 基线，可跨通道复用；payload 不复用）
	base := probeGetBenign(r, tgt.URL, label, done, total)
	if base == nil || r.stopped() {
		return nil
	}
	baseBody := strings.ToLower(base.Body)

	for _, tmpl := range probes {
		if r.stopped() {
			return nil
		}
		payload := strings.ReplaceAll(tmpl, "%s", cmdEchoExpr)
		u := setParam(tgt.URL, tgt.Param, payload)
		if len(u) > r.opts.MaxURLLen {
			continue
		}
		resp := probeGet(r, u, label, done, total)
		if resp == nil {
			continue
		}
		if !cmdEchoConfirmed(resp.Body, baseBody) {
			continue
		}
		f := &Finding{
			Check: "cmd-inject", Title: "命令注入（echo 回显确认）",
			Severity: "critical", URL: tgt.URL, Param: tgt.Param, Payload: payload,
			Evidence: "参数注入 echo 表达式后回显求值结果 " + cmdEchoResult +
				"（算式 " + cmdEchoExpr + " 本身不含该结果，排除原样回显）",
			Advice: "禁止将用户输入拼接进系统命令；使用参数化 API 与白名单",
		}
		chainEvidence(f, u, resp)
		f.Signals = []string{"echo 算术表达式求值回显", "结果仅在注入响应出现、基线不含"}
		return f
	}
	return nil
}

// sessionDiff 会话载体随机差分探测。
//
// 判据：同一 URL 两次取样，提取出的会话类载体值「全变」且形态低熵。
// 只报形态本身就弱的（时间戳 / 短整数 / 近全数字短十六进制）——
// 强随机串每次刷新当然也变，那是正常的，不算弱点（不做熵统计：单样本
// 测不出分布，泛报就是误报）。
func (r *Runner) sessionDiff(tgt Target, label string, done *int, total int) *Finding {
	if !r.opts.RandomDiff {
		return nil
	}
	first := probeGet(r, tgt.URL, label, done, total)
	if first == nil {
		return nil
	}
	second := probeGet(r, tgt.URL, label, done, total)
	if second == nil {
		return nil
	}
	// Cookie 载体不参与差分（DVWA 的 dvwaSession 由服务器在登录时下发，
	// 同一会话内稳定）。差分看的是「响应里每次都重新生成的载体」：
	// 隐藏字段 / 内联脚本 / 变量赋值——时间戳型会话 ID 与防缓存令牌就在那里。
	keys := []string{"csrftoken", "csrf_token", "_token", "xsrf", "nonce",
		"requestverificationtoken", "authenticity_token", "viewstate"}
	for _, key := range keys {
		f := r.diffOneKey(tgt, key, first.Body, second.Body)
		if f != nil {
			f.Signals = []string{"两次取样该标识值均变化且形态低熵"}
			return f
		}
	}
	return nil
}

// cmdEchoForm 表单字段的命令回显探测：与 cmdEchoInject 同一判定，
// 差异只在注入走 POST 表单字段（其余字段填基线值）。
func (r *Runner) cmdEchoForm(ft FormTarget, field, baseBody string, done *int, total int) *Finding {
	budget := r.opts.MaxProbesPerClass
	if budget <= 0 {
		budget = 12
	}
	probes := cmdEchoProbes
	if len(probes) > budget {
		probes = probes[:budget]
	}
	base := map[string]string{}
	for _, f := range ft.Fields {
		if f != "" {
			base[f] = "sl-dast-base"
		}
	}
	for _, tmpl := range probes {
		if r.stopped() {
			return nil
		}
		payload := strings.ReplaceAll(tmpl, "%s", cmdEchoExpr)
		data := map[string]string{}
		for k := range base {
			data[k] = base[k]
		}
		data[field] = payload
		resp := r.fetch.PostFormSmall(ft.Action, data)
		*done++
		if r.prog != nil {
			r.prog(*done, total, field+"@"+ft.Action)
		}
		if resp == nil {
			continue
		}
		if !cmdEchoConfirmed(resp.Body, baseBody) {
			continue
		}
		f := &Finding{
			Check: "cmd-inject", Title: "命令注入（echo 回显确认）",
			Severity: "critical", URL: ft.Action, Param: field, Payload: payload,
			Evidence: "表单字段 " + field + " 注入 echo 表达式后回显求值结果 " +
				cmdEchoResult + "（算式本身不含该结果，排除原样回显）",
			Advice: "禁止将用户输入拼接进系统命令；使用参数化 API 与白名单",
		}
		f.Replay = formReplay(ft.Action, field, payload)
		f.Signals = []string{"echo 算术表达式求值回显", "表单字段通道"}
		return f
	}
	return nil
}

// cmdEchoConfirmed 判定响应是否为「命令真执行后的求值回显」。
//
// 判定逻辑：找到求值结果串的每一处出现，看它是否「紧贴算式字面量」。
// 回显型站点会把 `1.1.1.1;echo 7393*8453+11` 原样吐出（算式在正文里），
// 但那种情况算式与结果**不会贴在一起**——原样回显只有算式、没有结果；
// 真求值是命令把算式换成结果，正文里结果独立成串。
//
// 因此：结果串的每一处出现，若其紧前就是算式（允许空白/命令分隔符间隔），
// 视为 payload 字面量的一部分（防御性）；存在一处独立出现即为真求值。
func cmdEchoConfirmed(body, baseBody string) bool {
	low := strings.ToLower(body)
	if strings.Contains(strings.ToLower(baseBody), cmdEchoResult) {
		return false // 基线本来就含该串，判不准
	}
	if !strings.Contains(low, cmdEchoResult) {
		return false
	}
	idx := 0
	for {
		i := strings.Index(low[idx:], cmdEchoResult)
		if i < 0 {
			break
		}
		pos := idx + i
		before := low[:pos]
		// 取结果前面一小段（只允许空白与常见命令分隔符），判断是否紧贴算式。
		j := len(before)
		for j > 0 && isSepOrSpace(before[j-1]) {
			j--
		}
		head := before[:j]
		if strings.HasSuffix(head, cmdEchoExpr) {
			idx = pos + len(cmdEchoResult)
			continue // 这一处是算式后紧跟的结果（payload 字面量形态）
		}
		return true // 独立出现 => 真求值
	}
	return false
}

// isSepOrSpace 结果与算式之间的容许间隔字符（空白 / 命令分隔符 / 引号）。
func isSepOrSpace(b byte) bool {
	switch b {
	case ' ', '\t', '\n', '\r', ';', '|', '&', '`', ')', '(', '\'', '"', '+', '-':
		return true
	}
	return false
}

// diffOneKey 单个键的差分判定。
func (r *Runner) diffOneKey(tgt Target, key, bodyA, bodyB string) *Finding {
	a := extractHiddenValue(bodyA, key)
	b := extractHiddenValue(bodyB, key)
	if a == "" || b == "" || a == b {
		return nil
	}
	weak, shape := lowEntropyShape(a)
	if !weak {
		weak, shape = lowEntropyShape(b)
	}
	if !weak {
		return nil
	}
	return &Finding{
		Check: "weak-random-id", Title: "弱随机标识（时间戳/低熵形态）",
		Severity: "medium", URL: tgt.URL, Param: key,
		Evidence: "标识 " + key + " 每次响应重新生成且形态低熵：" + shape + "（两次取样值不同）",
		Advice:   "改用密码学安全的随机源（≥128 位）生成会话标识与令牌",
	}
}

// extractHiddenValue 从响应正文里提取隐藏输入值 / 变量赋值（值载体）。
// 覆盖三种常见形态：<input ... name="k" value="v">、name 在前、
// 以及 JS 里的 "k":"v" / k = "v"。
func extractHiddenValue(body, key string) string {
	if key == "" {
		return ""
	}
	// key 来自参数名清单（可能源自页面/接口提取），拼进正则前必须转义：
	// 未转义时 key 里的元字符会改判据语义，甚至构造出回溯爆炸的表达式。
	qk := regexp.QuoteMeta(key)
	// 形态 1：input name=X ... value=Y（属性顺序任意，取该标签内 value）
	for _, namePat := range []string{`name="` + qk + `"`, `name='` + qk + `'`, `name=` + qk + `\b`} {
		re := regexp.MustCompile(`(?is)<input[^>]*` + namePat + `[^>]*>`)
		if m := re.FindString(body); m != "" {
			if v := firstAttr(m, "value"); v != "" {
				return v
			}
		}
	}
	// 形态 2：value 在前 name 在后
	re := regexp.MustCompile(`(?is)<input[^>]*value=["']([^"']+)["'][^>]*name=["']?` + qk + `["']?[^>]*>`)
	if m := re.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	// 形态 3：JS 对象属性 "k":"v" 或 k: 'v'
	re = regexp.MustCompile(`(?is)["']?` + qk + `["']?\s*[:=]\s*["']([0-9a-fA-F-]{4,64})["']`)
	if m := re.FindStringSubmatch(body); len(m) > 1 {
		return m[1]
	}
	return ""
}

// firstAttr 取标签内首个同名属性值。
func firstAttr(tag, attr string) string {
	re := regexp.MustCompile(`(?is)` + regexp.QuoteMeta(attr) + `\s*=\s*["']([^"']*)["']`)
	if m := re.FindStringSubmatch(tag); len(m) > 1 {
		return m[1]
	}
	return ""
}

// cmdInject 命令注入时间差分探测：注入 sleep 后响应延迟超阈值 + 复测确认。
func (r *Runner) cmdInject(tgt Target, label string, done *int, total int) *Finding {
	sleep := r.opts.SleepSeconds
	if sleep <= 0 {
		sleep = 4
	}
	// 基线计时（复用 Run 阶段已取过的 benign 基线及其真实 RTT，不重发同一请求）
	if r.stopped() {
		return nil
	}
	_, baseRTT := r.benignGETTimed(tgt.URL)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	baseMS := baseRTT.Milliseconds()
	if baseMS >= r.opts.BlindThresholdMS {
		return nil // 基线慢，判不准
	}
	budget := r.opts.MaxProbesPerClass
	if budget <= 0 {
		budget = 12
	}
	probes := cmdProbes
	if len(probes) > budget {
		probes = probes[:budget]
	}
	for _, tmpl := range probes {
		if r.stopped() {
			return nil
		}
		payload := strings.ReplaceAll(tmpl, "%d", itoa(sleep))
		u := setParam(tgt.URL, tgt.Param, payload)
		if len(u) > r.opts.MaxURLLen {
			continue
		}
		start := time.Now()
		resp := probeGet(r, u, label, done, total)
		injMS := time.Since(start).Milliseconds()
		if resp == nil || injMS < r.opts.BlindThresholdMS {
			continue
		}
		// 双确认
		if r.stopped() {
			return nil
		}
		start = time.Now()
		again := probeGet(r, u, label, done, total)
		againMS := time.Since(start).Milliseconds()
		if again == nil || againMS < r.opts.BlindThresholdMS {
			continue
		}
		f := &Finding{
			Check: "cmd-inject", Title: "命令注入（时间差分确认）",
			Severity: "critical", URL: tgt.URL, Param: tgt.Param, Payload: payload,
			Evidence: "参数注入 sleep 命令后响应耗时两次为 " +
				formatMS(injMS) + " / " + formatMS(againMS) + "，基线 " + formatMS(baseMS),
			Advice: "禁止将用户输入拼接进系统命令；使用参数化 API 与白名单",
		}
		chainEvidence(f, u, resp)
		f.Signals = []string{"命令分隔符触发延迟（双确认）",
			"基线 " + formatMS(baseMS) + " / 注入 " + formatMS(injMS) + " / 复测 " + formatMS(againMS)}
		return f
	}
	return nil
}

// probeGet 单次探测请求 + 进度/取消处理（deep.go 内复用）。
func probeGet(r *Runner, u, label string, done *int, total int) *Resp {
	resp := r.fetch.GetSmall(u)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	return resp
}

// probeGetBenign 同 probeGet 的进度/取消语义，但请求是 benign 基线：
// 走 Runner 的基线复用（同一 target 的基线在 Run/deepResidual/cmdEchoInject/
// boolBlind 等通道间只实际发一次）。仅限「差分基准」类请求。
func probeGetBenign(r *Runner, u, label string, done *int, total int) *Resp {
	resp := r.benignGET(u)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	return resp
}

// matchMarker 在响应正文中找标记且基线中没有（区分固有回显）。
//
// 关键误报防线：标记若本就是注入 payload 的字面量（如把 "%s" 塞进
// LDAP 通配探针，页面原样回显探针），回显匹配会把「参数被回显」误判成
// 「解析报错」。这里额外传入 payload，若标记出现在 payload 字面量里
// 则跳过——真正触发解析异常时，报错文本不是探针自己的字符。
func matchMarker(body, baseBody string, markers []string) string {
	return matchMarkerNotIn(body, baseBody, "", markers)
}

// matchMarkerNotIn 在 matchMarker 基础上排除「标记来自 payload 回显」。
func matchMarkerNotIn(body, baseBody, payload string, markers []string) string {
	low := strings.ToLower(body)
	base := strings.ToLower(baseBody)
	pl := strings.ToLower(payload)
	for _, m := range markers {
		if strings.Contains(pl, m) {
			continue // 标记是探针自身字面量 → 回显不算命中
		}
		if strings.Contains(low, m) && !strings.Contains(base, m) {
			return m
		}
	}
	return ""
}

// captureHeaders 记录响应头名集合（CRLF 基线用）。
func headerNameSet(resp *Resp) map[string]bool {
	out := map[string]bool{}
	if resp == nil {
		return out
	}
	for k := range resp.Headers {
		out[strings.ToLower(k)] = true
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// deepEnabled 深度探测面总闸（nil = 默认开，兼容旧调用方）。
func (r *Runner) deepEnabled() bool {
	return r.opts.DeepProbes == nil || *r.opts.DeepProbes
}

// errorStatusEnabled 报错状态差分通道（nil = 默认开）。
func (r *Runner) errorStatusEnabled() bool {
	return r.opts.ErrorStatus == nil || *r.opts.ErrorStatus
}

// sqliErrorAll 核心报错 SQLi 探针 + 上下文变体扩展（堆叠/排序/注释闭合）。
func sqliErrorAll() []string {
	out := make([]string, 0, len(sqliErrorProbes)+len(sqliErrorExtra))
	out = append(out, sqliErrorProbes...)
	out = append(out, sqliErrorExtra...)
	return out
}

// xxeBody XXE 探测的 XML 体：外部实体引用本地文件。无害——只引用
// 目标自身文件系统的常见文件，不写库、不外发数据。
func xxeBody(marker string) string {
	return `<?xml version="1.0"?><!DOCTYPE sltest [<!ENTITY slx SYSTEM "file:///etc/passwd">]>` +
		`<root><sl>` + marker + `</sl><x>&slx;</x></root>`
}

// xxeMarkers XXE 解析成功时正文可能出现的特征（实体展开的文件内容）。
var xxeMarkers = []string{"root:x:0:0:", "[extensions]", "for 16-bit app support"}

// xxeProbe 对表单/端点做 XML 外部实体探测（POST XML 通道）。
// 若响应正文出现实体展开的文件特征，即确认 XML 解析器未禁用外部实体。
func (r *Runner) xxeProbe(action string, done *int, total int) *Finding {
	label := action + " (XXE)"
	body := xxeBody("sl-xxe-7393")
	resp := r.fetch.PostRawSmall(action, "application/xml", body)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	if resp == nil {
		return nil
	}
	low := strings.ToLower(resp.Body)
	for _, m := range xxeMarkers {
		if strings.Contains(low, strings.ToLower(m)) {
			f := &Finding{
				Check: "xxe", Title: "XML 外部实体注入（XXE）",
				Severity: "high", URL: action, Param: "(XML body)",
				Payload:  xxeBody("sl-xxe"),
				Evidence: "POST XML 体引用外部实体后正文出现文件内容特征：" + m,
				Advice:   "禁用 DTD/外部实体（禁用外部实体解析与网络访问）",
			}
			f.Request = "POST " + action + " HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n" + body
			f.Response = &RespSnap{Status: resp.Status, Size: len(resp.Body), Snippet: snippetOf(resp.Body)}
			f.Signals = []string{"外部实体展开特征：" + m}
			return f
		}
	}
	return nil
}

// ---- 上传面探测（非破坏性） ----------------------------------------------
//
// 语义：向检测到的上传表单提交一个**无害文本文件**（唯一标记，不是
// webshell、不含可执行内容），依据响应判定服务端是否「接受」该上传：
//   - 出现拒绝特征（扩展名/类型/MIME 黑名单提示）→ 未命中；
//   - 出现成功特征（上传成功/文件路径/唯一标记回显）→ 命中上传受理面。
//
// 这是「探测面存在性」判定，不是「上传绕过可利用」确认——报告里以
// medium + 明确措辞给出，绕过验证属后续 exploit 层职责，杜绝夸大成利用。

// uploadRejectMarkers 上传被拒绝时的响应特征（命中即不算受理）。
var uploadRejectMarkers = []string{
	"not allowed", "不允许", "禁止上传", "invalid file", "invalid extension",
	"file type not", "unsupported", "拒绝", "黑名单", "not permitted",
	"extension is not", "类型不允许", "上传失败", "upload failed", "error",
}

// uploadAcceptMarkers 上传被受理时的响应特征。
var uploadAcceptMarkers = []string{
	"upload success", "uploaded", "上传成功", "successfully uploaded",
	"file saved", "文件已", "上传完成", "image uploaded", "upload ok",
}

// uploadProbeMarker 无害上传文件的唯一标记（用于确认文件被服务端接收）。
const uploadProbeMarker = "sitelens-upload-probe-not-malicious"

// uploadProbe 对单个表单目标做上传受理面探测。
// 只提交一次无害文本文件；拒绝/受理都据实记录，不重复刷请求。
func (r *Runner) uploadProbe(action string, fileField string, extra map[string]string, done *int, total int) *Finding {
	label := action + " (upload)"
	fname := "sitelens_probe.txt"
	content := uploadProbeMarker
	resp := r.fetch.PostMultipartSmall(action, fileField, fname, content, extra)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	if resp == nil {
		return nil
	}
	low := strings.ToLower(resp.Body)
	// 拒绝优先：出现拒绝特征即判定未受理（避免把错误页当受理）。
	for _, m := range uploadRejectMarkers {
		if strings.Contains(low, strings.ToLower(m)) {
			return nil
		}
	}
	accepted := false
	why := ""
	for _, m := range uploadAcceptMarkers {
		if strings.Contains(low, strings.ToLower(m)) {
			accepted = true
			why = m
			break
		}
	}
	// 无条件成功信号：正文回显了上传文件的唯一标记（说明读到了文件内容）
	if !accepted && strings.Contains(resp.Body, uploadProbeMarker) {
		accepted = true
		why = "响应回显上传文件内容标记"
	}
	if !accepted {
		return nil
	}
	f := &Finding{
		Check: "upload-surface", Title: "文件上传受理面（未做绕过验证）",
		Severity: "medium", URL: action, Param: fileField, Payload: fname,
		Evidence: "上传无害文本文件被服务端受理（信号：" + why +
			"）；仅证明存在上传受理面，未验证扩展名/内容绕过",
		Advice: "上传做白名单扩展名 + 内容类型校验 + 落盘目录禁止执行",
	}
	f.Request = "POST " + action + " HTTP/1.1\r\nContent-Type: multipart/form-data\r\n\r\n" +
		"(文件字段 " + fileField + " = " + fname + "，内容为无害探针标记)"
	f.Response = &RespSnap{Status: resp.Status, Size: len(resp.Body), Snippet: snippetOf(resp.Body)}
	f.Signals = []string{"上传受理信号：" + why}
	return f
}

// ---- Cookie / Header 注入通道 --------------------------------------------
//
// sqli-labs Less-24/42~45 与大量真实系统的注入点不在 query/表单，而在
// Cookie 或 User-Agent/Referer/X-Forwarded-For 等头。此前 DAST 只看
// query 参数，这类入口整块进不了探测面。
//
// 语义：对目标 URL 注入改造后的 Cookie/头值，判定复用报错 SQLi 与
// 反射 XSS 的特征。Cookie 保留原有键值、只对值追加探测串（不破坏
// 会话语义）；头注入为附加（不覆盖原请求头）。

// cookieProbeSuffixes Cookie 值注入的探针后缀（报错/盲注形态）。
var cookieProbeSuffixes = []string{
	"'", `"`, "' AND '1'='1", "' ORDER BY 100--", "1')--",
}

// headerInjectTargets 常用注入头（值追加探针）。
var headerInjectTargets = []string{"User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP"}

// cookieHeaderProbe 对目标做 Cookie / Header 注入探测（报错 SQLi / 反射 XSS）。
// 需要 Fetcher 支持带自定义头的请求（扩展接口 HeaderFetcher）。
func (r *Runner) cookieHeaderProbe(tgt Target, baseBody string, done *int, total int) []Finding {
	hf, ok := r.fetch.(HeaderFetcher)
	if !ok {
		return nil
	}
	label := shortLabel(tgt)
	var hits []Finding
	emit := func(f Finding) {
		if r.opts.OnHit != nil {
			r.opts.OnHit(f)
		}
		hits = append(hits, f)
	}

	// 1) Cookie 注入（保留键、只改值）
	for _, suf := range cookieProbeSuffixes {
		if r.stopped() {
			return hits
		}
		cookie := "sl=" + suf
		resp := probeGetH(r, hf, tgt.URL, map[string]string{"Cookie": cookie}, label, done, total)
		if resp == nil {
			continue
		}
		if f := judgeHeaderInject("cookie", "Cookie", suf, resp, baseBody, tgt); f != nil {
			emit(*f)
			break
		}
	}

	// 2) 头注入（User-Agent / Referer / XFF）
	for _, hn := range headerInjectTargets {
		if r.stopped() {
			return hits
		}
		hit := false
		for _, suf := range []string{"'", "' AND '1'='1", `"`} {
			resp := probeGetH(r, hf, tgt.URL, map[string]string{hn: "sl-probe" + suf}, label, done, total)
			if resp == nil {
				continue
			}
			if f := judgeHeaderInject("header", hn, suf, resp, baseBody, tgt); f != nil {
				emit(*f)
				hit = true
				break
			}
		}
		if hit {
			continue
		}
	}
	return hits
}

// judgeHeaderInject 头/Cookie 注入判定：报错 SQLi 特征或反射 XSS 标记。
func judgeHeaderInject(channel, name, payload string, resp *Resp, baseBody string, tgt Target) *Finding {
	body := strings.ToLower(resp.Body)
	base := strings.ToLower(baseBody)
	for _, e := range sqlErrors {
		if strings.Contains(body, e) && !strings.Contains(base, e) {
			f := &Finding{
				Check: "sqli-error-" + channel, Title: "报错型 SQL 注入（" + name + " 通道）",
				Severity: "high", URL: tgt.URL, Param: name, Payload: payload,
				Evidence: name + " 注入探针后响应出现数据库报错特征：" + e,
				Advice:   "对 Cookie/头做参数化处理；不要在查询中拼接这些来源",
			}
			f.Signals = []string{name + " 通道报错特征：" + e}
			return f
		}
	}
	if strings.Contains(body, xssRaw) && !strings.Contains(base, xssRaw) {
		f := &Finding{
			Check: "xss-reflect-" + channel, Title: "反射型 XSS（" + name + " 通道）",
			Severity: "high", URL: tgt.URL, Param: name, Payload: payload,
			Evidence: name + " 值未转义回显到页面（标记原样出现）",
			Advice:   "对该头的回显做 HTML 转义",
		}
		f.Signals = []string{name + " 通道反射回显"}
		return f
	}
	return nil
}

// probeGetH 带自定义头单请求 + 进度/取消（HeaderFetcher 通道）。
func probeGetH(r *Runner, hf HeaderFetcher, rawURL string, headers map[string]string,
	label string, done *int, total int) *Resp {
	resp := hf.GetWithHeaders(rawURL, headers)
	*done++
	if r.prog != nil {
		r.prog(*done, total, label)
	}
	return resp
}

// ---- 表单侧深度面插件（PR #29 增量层） -----------------------------------
//
// 与 URL 侧的 deepSequences 分开：表单通道没有响应头基线（CRLF 语义弱），
// 命令注入在 POST 上没有携带 sleep 的形态，故表单侧只接可判定的子集。

// formDeepProbeClasses 表单侧深度面探针类（类名 → 探针序列）。
// 与 deepProbeClasses 同源：SSTI / CRLF 在 POST 体里同样成立；
// NoSQL / XPath 的表单判定与 URL 判定共用 judgeDeep，一并接入。
//
// crlf 一项走「原始表单体」可选通道（rawFormPoster）：预编码 %0d%0a 不能被
// url.Values.Encode 二次编码；Fetcher 未实现该通道时此探针跳过（宁少报）。
func formDeepProbeClasses() []struct {
	Kind   string
	Values []string
} {
	return []struct {
		Kind   string
		Values []string
	}{
		{"ssti", sstiProbes},
		{"crlf", []string{crlfInject}},
		{"nosql", nosqlFormProbes},
		{"xpath", xpathFormProbes},
		{"cmd-echo", cmdEchoFormProbes},
	}
}

// cmdEchoFormProbes 表单侧命令注入回显探针：与 URL 侧同源（cmdEchoProbes），
// 只去掉 %0a 换行形态——POST 体里的换行分隔符语义与 URL 不同。
var cmdEchoFormProbes = cmdEchoProbes[:6]

// nosqlFormProbes 表单侧 NoSQL 探针（POST 体不做操作符数组形态）。
var nosqlFormProbes = []string{`{"$ne":""}`, `' || '1'=='1`, `{"$where":"1"}`}

// xpathFormProbes 表单侧 XPath 探针（引号闭合形态）。
var xpathFormProbes = []string{"'", `"`, "1' or '1'='1"}

// judgeDeep 深度面判定（SSTI / CRLF / NoSQL / XPath）。
// 与 judge 分开维护：核心四类走 judge，新增面走这里，文件边界清晰。
//
// payload 为可选实参：传入本次真正发出的探针串后，matchMarkerNotIn 的
// 「标记是 payload 自身字面量 → 回显不算命中」防线才真正生效（B-11；
// 此前所有调用点传空串，该防线是死代码）。不传等价于旧行为。
func judgeDeep(kind string, resp *Resp, baseline string, tgt Target, payload ...string) *Finding {
	if resp == nil {
		return nil
	}
	pl := ""
	if len(payload) > 0 {
		pl = payload[0]
	}
	switch kind {
	case "ssti":
		if strings.Contains(resp.Body, sstiResult) && !strings.Contains(baseline, sstiResult) {
			return &Finding{
				Check: "ssti", Title: "服务端模板注入（表达式求值回显）",
				Severity: "high", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数 " + tgt.Param + " 注入模板表达式后回显算术乘积 " + sstiResult,
				Advice:   "模板表达式与用户输入隔离；禁止用户输入直接进模板引擎求值",
			}
		}
	case "crlf":
		for k := range resp.Headers {
			if strings.EqualFold(k, crlfHeaderName) {
				return &Finding{
					Check: "crlf-inject", Title: "CRLF 响应头注入",
					Severity: "medium", URL: tgt.URL, Param: tgt.Param,
					Evidence: "参数 " + tgt.Param + " 注入 CRLF 序列后响应头新增 " + crlfHeaderName,
					Advice:   "过滤输入中的 CR/LF；响应头输出做编码",
				}
			}
		}
	case "expression":
		// 表达式求值回显优先，其次解析报错特征。
		if strings.Contains(resp.Body, sstiResult) && !strings.Contains(baseline, sstiResult) {
			return &Finding{
				Check: "expression-inject", Title: "表达式注入（EL/SpEL/OGNL 求值回显）",
				Severity: "high", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数 " + tgt.Param + " 注入表达式后回显求值结果 " + sstiResult,
				Advice:   "禁止对用户输入做表达式求值",
			}
		}
		if m := matchMarkerNotIn(resp.Body, baseline, pl, spelMarkers); m != "" {
			return &Finding{
				Check: "expression-inject", Title: "表达式注入（解析报错特征）",
				Severity: "medium", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数注入表达式触发解析异常：" + m,
				Advice:   "禁止对用户输入做表达式求值",
			}
		}
	case "nosql":
		if m := matchMarkerNotIn(resp.Body, baseline, pl, nosqlMarkers); m != "" {
			return &Finding{
				Check: "nosql-inject", Title: "NoSQL 注入（数据层报错特征）",
				Severity: "high", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数注入 NoSQL 操作符触发数据层报错：" + m,
				Advice:   "对 NoSQL 查询输入做强类型校验，拒绝对象/操作符形态输入",
			}
		}
	case "xpath":
		if m := matchMarkerNotIn(resp.Body, baseline, pl, xpathMarkers); m != "" {
			return &Finding{
				Check: "xpath-inject", Title: "XPath 注入（解析报错特征）",
				Severity: "high", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数注入引号触发 XPath 解析异常：" + m,
				Advice:   "参数化 XPath 查询；过滤引号与谓词字符",
			}
		}
	case "ldap":
		if m := matchMarkerNotIn(resp.Body, baseline, pl, ldapMarkers); m != "" {
			return &Finding{
				Check: "ldap-inject", Title: "LDAP 注入（解析报错特征）",
				Severity: "high", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数注入 LDAP 通配/括号触发解析异常：" + m,
				Advice:   "使用参数化 LDAP 查询；转义 * ( ) \\ 等元字符",
			}
		}
	case "cmd-echo":
		// 回显型命令注入与 URL 通道共用同一判定（cmdEchoConfirmed）：
		// 求值结果必须**独立成串**才算真执行，紧贴算式的一律视为 payload
		// 字面量回显。同一条通道只留一个判据，避免两处判准漂移。
		if !cmdEchoConfirmed(resp.Body, baseline) {
			break
		}
		return &Finding{
			Check: "cmd-inject", Title: "命令注入（运算结果回显确认）",
			Severity: "critical", URL: tgt.URL, Param: tgt.Param,
			Evidence: "参数 " + tgt.Param + " 注入 echo 表达式后回显求值结果 " + cmdEchoResult +
				"（算式 " + cmdEchoExpr + " 本身不含该结果，排除原样回显）",
			Advice: "禁止将用户输入拼接进系统命令；使用参数化 API 与白名单",
		}
	case "php-lfi":
		// PHP 包装器文件包含（php://filter）：与 traversal 互补，判定在
		// php.go（base64 解码后比对特征，宁少报不误报）。
		return judgePHPFilter(resp, baseline, pl)
	case "php-ssti", "php-deser", "php-allowurl", "php-pearcmd", "php-tpl":
		// PHP 语义类（模板注入/反序列化入口/allow_url_include/pearcmd 包含链）：
		// 判定在 php_semantic.go。
		return judgePHPSemantic(kind, resp, baseline, pl)
	case "log4j":
		if m := matchMarkerNotIn(resp.Body, baseline, pl, log4jMarkers); m != "" {
			return &Finding{
				Check: "log4j-inject", Title: "疑似 Log4Shell / JNDI 注入特征",
				Severity: "critical", URL: tgt.URL, Param: tgt.Param,
				Evidence: "参数注入 ${jndi:} 后响应出现 JNDI 解析特征：" + m,
				Advice:   "升级 log4j 至安全版本；过滤 ${jndi:} 等 lookup 语法",
			}
		}
	}
	return nil
}

// probeJudge 探针判定分发。
//
// 深度面的家族名各自有专属判定（expression / nosql / xpath / ldap / log4j），
// 直接走 judgeDeep，不要落回核心 judge——否则类名语义被折叠，
// 比如 expression 会被当成 ssti 判、ldap/log4j 干脆判不出来。
//
// payload 为可选实参，透传给 judgeDeep 用于「排除探针自身字面量回显」。
func probeJudge(kind string, resp *Resp, baseline string, tgt Target, payload ...string) *Finding {
	if hit := judgeDeep(kind, resp, baseline, tgt, payload...); hit != nil {
		return hit
	}
	return judge(kind, resp, baseline, tgt)
}

// ---- 请求预算口径（生产与测试共用，单一来源） ---------------------------
//
// 历史上进度条估算与测试上界各写一份，改探针数就得两处同改、极易漂移。
// 这里统一成 maxURLRequestsPerParam / maxFormRequestsPerField 两个口径函数，
// 进度条与测试都调它们。

// maxURLRequestsPerParam URL 参数单参数请求数上界。
//
// 口径与 Runner.Run 的实际请求序列严格对齐，共四段：
//
//  1. 基线响应 1
//  2. probeSequences：四类核心 4.0 + 深度面各家族（都走同一个探针序列循环，
//     逐类受 MaxProbesPerClass 约束）
//  3. 深度面专属：CRLF 响应头基线 1 + 命令注入（基线 + 探针 + 复测）
//  4. 时间盲注 3 + 布尔盲注 5 + 反序列化 1
//
// 这个函数是生产（进度条总长）与测试（上界断言）的单一来源——探针表一变，
// 两边同时跟着变，不会再出现「改了探针数、预算没跟」的漂移。
func maxURLRequestsPerParam(o Options) int {
	n := 1 // 基线响应
	n += probeSequenceBudget(o)
	if deepEnabled(o) {
		n += 1 // CRLF 响应头基线
		if o.CmdInject {
			n += 1 + capOpt(len(cmdProbes), o) + 1 // 时间差分：基线 + 注入 + 复测
			n += 1 + capOpt(len(cmdEchoProbes), o) // 回显通道：基线 + 探针序列
		}
	}
	if o.TimeBlind {
		n += 3
	}
	if o.BoolBlind {
		n += 5
	}
	n += 1 // 反序列化探针
	n += 2 // 随机差分（同一 URL 两次取样）
	return n
}

// probeSequenceBudget probeSequences 的请求数上界：四类核心 + 深度面各家族，
// 每类按 MaxProbesPerClass 截断。
func probeSequenceBudget(o Options) int {
	n := capOpt(len(xssProbes), o) + capOpt(len(sqliErrorAll()), o) +
		capOpt(len(redirProbes), o) + capOpt(len(traversalProbes), o)
	if deepEnabled(o) {
		for _, dc := range probeSequenceDeepClasses() {
			n += capOpt(len(dc.Values), o)
		}
	}
	return n
}

// maxFormRequestsPerField 表单字段单字段请求数上界：
// 基线 1 + 四类核心探针序列 + 表单侧深度面 + 布尔盲注 5。
func maxFormRequestsPerField(o Options) int {
	n := 1 + capOpt(len(xssProbes), o) + capOpt(len(sqliErrorAll()), o) +
		capOpt(len(redirProbes), o) + capOpt(len(traversalProbes), o)
	if deepEnabled(o) {
		for _, dc := range formDeepProbeClasses() {
			n += capOpt(len(dc.Values), o)
		}
	}
	if o.BoolBlind {
		n += 5
	}
	if deepEnabled(o) && o.CmdInject {
		n += capOpt(len(cmdEchoProbes), o) // 表单侧命令回显通道
	}
	if o.StoredXSS {
		n += 1 // 存储型 XSS：每表单一次写入
	}
	return n
}

// deepEnabled Options 口径的深度面总闸（nil = 默认开）。
func deepEnabled(o Options) bool { return o.DeepProbes == nil || *o.DeepProbes }

// errorStatusEnabled 报错状态差分通道总闸（nil = 默认开）。
func errorStatusEnabled(o Options) bool { return o.ErrorStatus == nil || *o.ErrorStatus }

// boolP 取 bool 地址（Options 里三态开关用 nil 表示"未设置=默认开"）。
func boolP(v bool) *bool { return &v }

// capOpt 单类上限口径（0 = 不限）。
func capOpt(n int, o Options) int {
	if o.MaxProbesPerClass > 0 && n > o.MaxProbesPerClass {
		return o.MaxProbesPerClass
	}
	return n
}

// probeSequenceDeepClasses 能走「单发探针 + 类内短路」的深度面家族。
// 排除 crlf：它要响应头基线与集合求差，归 deepResidual。
func probeSequenceDeepClasses() []struct {
	Kind   string
	Values []string
} {
	out := []struct {
		Kind   string
		Values []string
	}{}
	for _, dc := range deepProbeClasses() {
		if dc.Kind == "crlf" {
			continue
		}
		out = append(out, dc)
	}
	return out
}

// deepProbeClasses 深度面探针类（类名 → 探针序列）。
// 必须与 deepSequences 实际跑的家族一一对应——预算口径从这里累计，
// 漏一类（如表达式/LDAP/Log4j）就会让进度条总长与测试上界同时算少。
func deepProbeClasses() []struct {
	Kind   string
	Values []string
} {
	return []struct {
		Kind   string
		Values []string
	}{
		{"ssti", sstiProbes},
		{"expression", expressionProbes},
		{"crlf", []string{crlfInject}},
		{"nosql", nosqlProbes},
		{"xpath", xpathProbes},
		{"ldap", ldapProbes},
		{"log4j", log4jProbes},
		{"cmd-echo", cmdEchoAll()},
		{"php-lfi", phpFilterProbes},
		{"php-ssti", phpSSTIProbes},
		{"php-deser", phpDeserProbes},
		{"php-allowurl", phpAllowURLProbes},
		{"php-pearcmd", phpPearcmdProbes},
		{"php-tpl", phpTplProbes},
	}
}

// cmdEchoAll 命令注入回显通道的探针全集。
// 算式 7393*8453+11=62500040 是 8 位唯一乘积，正常页面不会天然出现，
// 单一算式即可，无需多算式交替。
func cmdEchoAll() []string { return cmdEchoProbes }
