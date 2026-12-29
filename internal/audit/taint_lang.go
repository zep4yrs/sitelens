// TAINT-lite（JS/TS、Java、Go）：行级近似污点数据流追踪。
//
// 与 taint.go（Python）、taint_php.go（PHP）同一套思路，换语言规格：
// 变量在某行被赋值为污点表达式（或含污点变量的拼接）后，出现在后续行的
// sink 调用参数里即报 `TAINT-LANG-<sink>`。行级近似（无函数作用域/流敏感
// 分析），宁少报不误报——每条仍只是辅助人工复查的线索；AST 通道（astx）
// 可用时提供真实作用域，这里是 AST 未开启/非 CGO 构建/未命中形态的兜底。
package audit

import (
	"regexp"
	"strconv"
	"strings"
)

// taintSink 一个危险终点（按声明顺序取首个命中）。
type taintSink struct {
	name string
	re   *regexp.Regexp
}

// langSanitizer 分通道净化器：仅对 channels 列出的 sink 生效。
type langSanitizer struct {
	re       *regexp.Regexp
	channels map[string]bool
}

func chanSet(chs ...string) map[string]bool {
	m := make(map[string]bool, len(chs))
	for _, c := range chs {
		m[c] = true
	}
	return m
}

// taintSpec 单语言污点规格。
type taintSpec struct {
	prefix     string          // 规则名前缀（规则 ID = prefix + "-TAINT-" + sink）
	srcRe      *regexp.Regexp  // 污点源
	sinks      []taintSink     // 危险终点
	assignRe   *regexp.Regexp  // 赋值：子匹配 1 = 左值变量（可逗号分隔），2 = 操作符，3 = 右值
	varRe      *regexp.Regexp  // 变量引用（用于 sink 行匹配）
	cleanRe    *regexp.Regexp  // 全量净化正则（兼容 stripCleanCalls 单测）
	sanitizers []langSanitizer // 分通道净化器
}

var (
	// JS/TS 污点源：Express/Koa 请求对象、浏览器地址栏、进程参数。
	jsSrcRe = regexp.MustCompile(`\b(?:req|request)\.(?:query|body|params|cookies|headers)\b` +
		`|document\.location|window\.location|\blocation\.(?:search|hash|href)\b` +
		`|new\s+URLSearchParams|process\.argv`)
	jsAssignRe = regexp.MustCompile(`^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(=)\s*(.+)$`)
	jsVarRe    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	// jsSinks JS 危险终点：代码执行 / DOM 注入 / 命令 / SQL / 文件。
	jsSinks = []taintSink{
		{"eval", regexp.MustCompile(`\beval\s*\(|new\s+Function\s*\(`)},
		{"cmd", regexp.MustCompile(`\b(?:exec|execSync|execFile|spawn|spawnSync)\s*\(`)},
		{"xss", regexp.MustCompile(`\.innerHTML\s*=|document\.write\s*\(|\$\([^)]*\)\.html\s*\(`)},
		{"sql", regexp.MustCompile(`\.(?:query|execute|raw)\s*\(`)},
		{"path", regexp.MustCompile(`\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync)\s*\(`)},
	}
	// 净化（不含尾部 `(`，与 stripCleanCalls 的括号定位口径一致）。
	jsCleanRe    = regexp.MustCompile(`\b(?:encodeURIComponent|encodeURI|parseInt|parseFloat|Number|escape|escapeHtml|DOMPurify\.sanitize)\b`)
	jsNumCleanRe = regexp.MustCompile(`\b(?:parseInt|parseFloat|Number)\b`)
	jsXSSCleanRe = regexp.MustCompile(`\b(?:encodeURIComponent|encodeURI|escape|escapeHtml|DOMPurify\.sanitize)\b`)
	jsSanitizers = []langSanitizer{
		{re: jsNumCleanRe, channels: chanSet("eval", "cmd", "xss", "sql", "path")},
		{re: jsXSSCleanRe, channels: chanSet("xss")},
	}

	// Java 污点源：Servlet 请求参数/头、Spring @RequestParam 形参。
	javaSrcRe = regexp.MustCompile(`\brequest\.(?:getParameter|getParameterValues|getQueryString|getHeader|getInputStream|getCookies)\s*\(` +
		`|@RequestParam\b|@PathVariable\b|@RequestBody\b`)
	javaAssignRe = regexp.MustCompile(`^\s*(?:final\s+)?(?:[\w<>\[\],.]+\s+)?([A-Za-z_$][\w$]*)\s*(=)\s*(.+)$`)
	javaVarRe    = regexp.MustCompile(`\b[A-Za-z_$][\w$]*\b`)
	javaSinks    = []taintSink{
		{"cmd", regexp.MustCompile(`Runtime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(|new\s+ProcessBuilder\s*\(`)},
		{"sql", regexp.MustCompile(`\.(?:executeQuery|executeUpdate|execute)\s*\(`)},
		{"xss", regexp.MustCompile(`getWriter\s*\(\s*\)\s*\.(?:print|println|write)\s*\(`)},
		{"path", regexp.MustCompile(`new\s+File\s*\(|Paths\.get\s*\(|new\s+FileInputStream\s*\(`)},
		{"deserialize", regexp.MustCompile(`new\s+ObjectInputStream\s*\(|\.readObject\s*\(\s*\)`)},
	}
	javaCleanRe     = regexp.MustCompile(`\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|UUID\.fromString|ESAPI\.encoder|StringEscapeUtils)\b`)
	javaStrictClean = regexp.MustCompile(`\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|UUID\.fromString)\b`)
	javaESAPIClean  = regexp.MustCompile(`\bESAPI\.encoder\b`)
	javaEscapeClean = regexp.MustCompile(`\bStringEscapeUtils\b`)
	javaSanitizers  = []langSanitizer{
		{re: javaStrictClean, channels: chanSet("cmd", "sql", "xss", "path", "deserialize")},
		{re: javaESAPIClean, channels: chanSet("xss", "sql")},
		{re: javaEscapeClean, channels: chanSet("xss")},
	}

	// Go 污点源：net/http 请求参数/头/路径、Gin 上下文、body 读取。
	goSrcRe = regexp.MustCompile(`\b(?:r|req|request)\.(?:URL\.Query\s*\(\s*\)\.Get|FormValue|PostFormValue|Header\.Get|URL\.Path|PathValue)\s*\(` +
		`|\b(?:c|ctx)\.(?:Query|Param|DefaultQuery|PostForm)\s*\(` +
		`|io\.ReadAll\s*\(\s*(?:r|req|request)\.Body`)
	// 支持 Go 习惯的多返回值赋值（如 `body, err := io.ReadAll(r.Body)`、`id, _ := strconv.Atoi(...)`）。
	goAssignRe = regexp.MustCompile(`^\s*([A-Za-z_][\w]*(?:\s*,\s*[A-Za-z_][\w]*)*)\s*(:=|=)\s*(.+)$`)
	goVarRe    = regexp.MustCompile(`\b[A-Za-z_][\w]*\b`)
	goSinks    = []taintSink{
		{"cmd", regexp.MustCompile(`\bexec\.Command\s*\(`)},
		// 要求 `(` 之后至少一个字符：`r.URL.Query()` / `u.Query()` 是 url.Values
		// 的取值方法（零参数），此前被 `\.Query\(` 当成 SQL sink，
		// 让每个读查询参数的 Go handler 都误报「污点流入 sql」。
		{"sql", regexp.MustCompile(`\.(?:Query|QueryRow|Exec)\s*\([^)]`)},
		{"xss", regexp.MustCompile(`\b(?:template\.HTML|template\.JS|template\.URL)\s*\(|\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b`)},
		{"path", regexp.MustCompile(`\b(?:os\.Open|os\.ReadFile|os\.Remove|ioutil\.ReadFile|http\.Get)\s*\(`)},
	}
	goCleanRe     = regexp.MustCompile(`\b(?:strconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)|filepath\.Base|url\.QueryEscape|html\.EscapeString)\b`)
	goNumCleanRe  = regexp.MustCompile(`\bstrconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)\b`)
	goPathCleanRe = regexp.MustCompile(`\bfilepath\.Base\b`)
	goXSSCleanRe  = regexp.MustCompile(`\b(?:url\.QueryEscape|html\.EscapeString)\b`)
	goSanitizers  = []langSanitizer{
		{re: goNumCleanRe, channels: chanSet("cmd", "sql", "xss", "path")},
		{re: goPathCleanRe, channels: chanSet("path")},
		{re: goXSSCleanRe, channels: chanSet("xss")},
	}
)

// langTaintSpecs 各语言污点规格（文件后缀 → 规格）。
var langTaintSpecs = map[string]taintSpec{
	"js":   {prefix: "JS", srcRe: jsSrcRe, sinks: jsSinks, assignRe: jsAssignRe, varRe: jsVarRe, cleanRe: jsCleanRe, sanitizers: jsSanitizers},
	"ts":   {prefix: "TS", srcRe: jsSrcRe, sinks: jsSinks, assignRe: jsAssignRe, varRe: jsVarRe, cleanRe: jsCleanRe, sanitizers: jsSanitizers},
	"java": {prefix: "JAVA", srcRe: javaSrcRe, sinks: javaSinks, assignRe: javaAssignRe, varRe: javaVarRe, cleanRe: javaCleanRe, sanitizers: javaSanitizers},
	"go":   {prefix: "GO", srcRe: goSrcRe, sinks: goSinks, assignRe: goAssignRe, varRe: goVarRe, cleanRe: goCleanRe, sanitizers: goSanitizers},
}

type langTaintState struct {
	line     int
	channels map[string]bool // sink.name -> 仍对该 sink 保持污点
}

// langTaintFile 对单个文件做行级分通道污点追踪（ext 取规格）。
func langTaintFile(filePath string, lines []string, ext string) []Finding {
	spec, ok := langTaintSpecs[ext]
	if !ok {
		return nil
	}
	var out []Finding
	tainted := map[string]langTaintState{}
	for ln, line := range lines {
		code := strings.TrimSpace(line)
		if code == "" || strings.HasPrefix(code, "//") || strings.HasPrefix(code, "*") ||
			strings.HasPrefix(code, "/*") {
			continue
		}
		lineNo := ln + 1

		isAssign := false
		var assignNames []string
		var assignRHS string
		if m := spec.assignRe.FindStringSubmatch(code); m != nil && !strings.HasPrefix(m[3], "=") {
			isAssign = true
			for _, part := range strings.Split(m[1], ",") {
				assignNames = append(assignNames, strings.TrimSpace(part))
			}
			assignRHS = m[3]
		}

		// 1) sink 调用检测：放在更新本行赋值目标之前，使带返回值赋值语句
		// （如 `const rows = db.query(sql)`、`ResultSet rs = stmt.executeQuery(sql)`）
		// 同样触发污点报告，不再被赋值分支提前 continue 跳过。
		checkExpr := code
		if isAssign {
			checkExpr = assignRHS
		}
		var sink string
		for _, s := range spec.sinks {
			if s.re.MatchString(checkExpr) {
				sink = s.name
				break
			}
		}
		if sink != "" {
			scan := stripSanitizersForChannel(checkExpr, spec.sanitizers, sink)
			reported := map[string]bool{}
			for _, w := range taintedVarsForSink(scan, spec.varRe, sink, tainted) {
				if reported[w] {
					continue
				}
				reported[w] = true
				defLine := tainted[w].line
				out = append(out, Finding{
					Rule:     spec.prefix + "-TAINT-" + sink,
					Severity: "high",
					Title:    "污点数据流入危险函数 " + sink,
					File:     filePath,
					Line:     lineNo,
					Snippet:  truncateStr(code, 160),
					Match:    w,
					Advice: "变量 " + w + "（第 " + strconv.Itoa(defLine) +
						" 行）来自不可信输入；先做白名单校验或类型转换再进入 " + sink,
					OWASP: owaspTaint(sink),
				})
			}
			// source 直接流入 sink（如 `const v = eval(req.query.x)`）
			if len(reported) == 0 && spec.srcRe.MatchString(scan) {
				out = append(out, Finding{
					Rule:     spec.prefix + "-TAINT-" + sink,
					Severity: "high",
					Title:    "污点数据流入危险函数 " + sink,
					File:     filePath,
					Line:     lineNo,
					Snippet:  truncateStr(code, 160),
					Match:    "<direct>",
					Advice:   "不可信输入直接流入危险函数 " + sink + "；先做白名单校验或参数化/对应通道转义",
					OWASP:    owaspTaint(sink),
				})
			}
		}

		// 2) 赋值污点更新：按 sink 通道逐一剥离有效净化器，避免局部净化或跨通道净化
		// （如 encodeURIComponent 进 eval）错误清空整条表达式污点。
		if isAssign {
			rhsParts := splitTopLevelCommas(assignRHS)
			for idx, name := range assignNames {
				if name == "" || name == "_" {
					continue
				}
				var expr string
				switch {
				case len(rhsParts) == len(assignNames):
					expr = rhsParts[idx]
				case idx == 0:
					// 单调用多返回值（如 `body, err := io.ReadAll(r.Body)`）：主返回值承接污点，err 清污点
					expr = assignRHS
				default:
					delete(tainted, name)
					continue
				}
				newCh := map[string]bool{}
				for _, s := range spec.sinks {
					cleanRHS := stripSanitizersForChannel(expr, spec.sanitizers, s.name)
					if spec.srcRe.MatchString(cleanRHS) || len(taintedVarsForSink(cleanRHS, spec.varRe, s.name, tainted)) > 0 {
						newCh[s.name] = true
					}
				}
				if len(newCh) > 0 {
					tainted[name] = langTaintState{line: lineNo, channels: newCh}
				} else {
					delete(tainted, name)
				}
			}
		}
	}
	return out
}

// taintedVarsForSink 文本里对指定 sink 仍带污点的变量（按出现顺序去重）。
func taintedVarsForSink(text string, varRe *regexp.Regexp, sink string, tainted map[string]langTaintState) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range varRe.FindAllString(text, -1) {
		st, ok := tainted[w]
		if !ok || !st.channels[sink] || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// taintedVars 文本里出现的污点变量（按出现顺序去重）。
func taintedVars(text string, varRe *regexp.Regexp, tainted map[string]int) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range varRe.FindAllString(text, -1) {
		if _, ok := tainted[w]; !ok || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// stripSanitizersForChannel 仅剥离作用于指定 sink 通道的净化调用。
func stripSanitizersForChannel(code string, sanitizers []langSanitizer, sink string) string {
	out := code
	for _, s := range sanitizers {
		if !s.channels[sink] {
			continue
		}
		out = stripCleanCalls(out, s.re)
	}
	return out
}

// stripCleanCalls 把「净化函数调用整体」抹掉（括号配平扫描），
// 使表达式里被净化包裹的变量不算污点流入。
// 兼容 cleanRe 尾部含或不含 `(` 的两种写法：若已含 `(` 从 loc[1]-1 起配平，
// 否则仅跳过紧随空白后要求立刻见到 `(`，不再越过其他 token 误吞后续无关调用。
func stripCleanCalls(code string, cleanRe *regexp.Regexp) string {
	if cleanRe == nil || code == "" {
		return code
	}
	locs := cleanRe.FindAllStringIndex(code, -1)
	if len(locs) == 0 {
		return code
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		start := loc[0]
		if start < last {
			continue
		}
		var openIdx int
		if loc[1] > loc[0] && code[loc[1]-1] == '(' {
			openIdx = loc[1] - 1
		} else {
			j := loc[1]
			for j < len(code) && (code[j] == ' ' || code[j] == '\t') {
				j++
			}
			// 兼容 ESAPI.encoder().encodeForHTML(...) 等链式方法调用：仅接受紧随 `(`
			if j >= len(code) || code[j] != '(' {
				continue
			}
			openIdx = j
		}
		end := matchBalancedParen(code, openIdx)
		if end < 0 {
			continue // 括号未配平：不替换
		}
		// 若为 `ESAPI.encoder().encodeForHTML(x)` 这类链式调用，顺带吸收紧随的 `.method(...)`
		for end < len(code) && code[end] == '.' {
			k := end + 1
			for k < len(code) && ((code[k] >= 'a' && code[k] <= 'z') || (code[k] >= 'A' && code[k] <= 'Z') ||
				(code[k] >= '0' && code[k] <= '9') || code[k] == '_') {
				k++
			}
			if k == end+1 {
				break
			}
			for k < len(code) && (code[k] == ' ' || code[k] == '\t') {
				k++
			}
			if k >= len(code) || code[k] != '(' {
				break
			}
			nextEnd := matchBalancedParen(code, k)
			if nextEnd < 0 {
				break
			}
			end = nextEnd
		}
		b.WriteString(code[last:start])
		b.WriteString("__sanitized__")
		last = end
	}
	b.WriteString(code[last:])
	return b.String()
}

// splitTopLevelCommas 按顶层逗号（括号与引号外）拆分 Go 多重赋值右值。
func splitTopLevelCommas(s string) []string {
	var parts []string
	depth := 0
	var quote byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts
}

// tailLangExt 扩展名归一（jsx/tsx 归到 js/ts 规格）。
func tailLangExt(ext string) string {
	switch ext {
	case "jsx":
		return "js"
	case "tsx":
		return "ts"
	}
	return ext
}
