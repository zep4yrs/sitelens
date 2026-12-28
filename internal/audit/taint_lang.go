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

// taintSpec 单语言污点规格。
type taintSpec struct {
	prefix   string         // 规则名前缀（规则 ID = prefix + "-TAINT-" + sink）
	srcRe    *regexp.Regexp // 污点源
	sinks    []taintSink    // 危险终点
	assignRe *regexp.Regexp // 赋值：子匹配 1 = 变量名，2 = 操作符，3 = 右值
	varRe    *regexp.Regexp // 变量引用（用于 sink 行匹配）
	cleanRe  *regexp.Regexp // 净化函数包裹（豁免），nil = 不判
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
	// 净化：encodeURIComponent / parseInt / Number / escapeHtml / DOMPurify。
	jsCleanRe = regexp.MustCompile(`\b(?:encodeURIComponent|encodeURI|parseInt|parseFloat|Number|escape|escapeHtml|DOMPurify\.sanitize)\s*\(`)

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
	javaCleanRe = regexp.MustCompile(`\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|UUID\.fromString|ESAPI\.encoder|StringEscapeUtils)\b`)

	// Go 污点源：net/http 请求参数/头/路径、Gin 上下文、body 读取。
	goSrcRe = regexp.MustCompile(`\b(?:r|req|request)\.(?:URL\.Query\s*\(\s*\)\.Get|FormValue|PostFormValue|Header\.Get|URL\.Path|PathValue)\s*\(` +
		`|\b(?:c|ctx)\.(?:Query|Param|DefaultQuery|PostForm)\s*\(` +
		`|io\.ReadAll\s*\(\s*(?:r|req|request)\.Body`)
	goAssignRe = regexp.MustCompile(`^\s*([A-Za-z_][\w]*)\s*(:=|=)\s*(.+)$`)
	goVarRe    = regexp.MustCompile(`\b[A-Za-z_][\w]*\b`)
	goSinks    = []taintSink{
		{"cmd", regexp.MustCompile(`\bexec\.Command\s*\(`)},
		{"sql", regexp.MustCompile(`\.(?:Query|QueryRow|Exec)\s*\(`)},
		{"xss", regexp.MustCompile(`\b(?:template\.HTML|template\.JS|template\.URL)\s*\(|\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b`)},
		{"path", regexp.MustCompile(`\b(?:os\.Open|os\.ReadFile|os\.Remove|ioutil\.ReadFile|http\.Get)\s*\(`)},
	}
	goCleanRe = regexp.MustCompile(`\b(?:strconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)|filepath\.Base|url\.QueryEscape|html\.EscapeString)\b`)
)

// langTaintSpecs 各语言污点规格（文件后缀 → 规格）。
var langTaintSpecs = map[string]taintSpec{
	"js":   {prefix: "JS", srcRe: jsSrcRe, sinks: jsSinks, assignRe: jsAssignRe, varRe: jsVarRe, cleanRe: jsCleanRe},
	"ts":   {prefix: "TS", srcRe: jsSrcRe, sinks: jsSinks, assignRe: jsAssignRe, varRe: jsVarRe, cleanRe: jsCleanRe},
	"java": {prefix: "JAVA", srcRe: javaSrcRe, sinks: javaSinks, assignRe: javaAssignRe, varRe: javaVarRe, cleanRe: javaCleanRe},
	"go":   {prefix: "GO", srcRe: goSrcRe, sinks: goSinks, assignRe: goAssignRe, varRe: goVarRe, cleanRe: goCleanRe},
}

// langTaintFile 对单个文件做行级污点追踪（ext 取规格）。
func langTaintFile(filePath string, lines []string, ext string) []Finding {
	spec, ok := langTaintSpecs[ext]
	if !ok {
		return nil
	}
	var out []Finding
	tainted := map[string]int{} // 变量名 → 赋值行号（1 起）
	for ln, line := range lines {
		code := strings.TrimSpace(line)
		if code == "" || strings.HasPrefix(code, "//") || strings.HasPrefix(code, "*") ||
			strings.HasPrefix(code, "/*") {
			continue
		}
		lineNo := ln + 1

		// 赋值：变量 ← 污点表达式 / 污点变量传播
		if m := spec.assignRe.FindStringSubmatch(code); m != nil {
			name, rhs := m[1], m[3]
			if strings.HasPrefix(rhs, "=") {
				continue // `a == b` 比较：不是赋值
			}
			if spec.cleanRe != nil && spec.cleanRe.MatchString(rhs) {
				delete(tainted, name) // 净化过的右值不再标污点
				continue
			}
			if spec.srcRe.MatchString(rhs) {
				tainted[name] = lineNo
				continue
			}
			if len(taintedVars(rhs, spec.varRe, tainted)) > 0 {
				tainted[name] = lineNo
				continue
			}
			delete(tainted, name) // 赋了常量/未知值：清旧污点
			continue
		}

		// sink 调用：行内出现任一污点变量
		var sink string
		for _, s := range spec.sinks {
			if s.re.MatchString(code) {
				sink = s.name
				break
			}
		}
		if sink == "" {
			continue
		}
		scan := code
		if spec.cleanRe != nil {
			scan = stripCleanCalls(code, spec.cleanRe)
		}
		reported := map[string]bool{}
		for _, w := range taintedVars(scan, spec.varRe, tainted) {
			if reported[w] {
				continue
			}
			reported[w] = true
			defLine := tainted[w]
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

// stripCleanCalls 把「净化函数调用整体」抹掉（括号配平扫描），
// 使 sink 行里被净化包裹的变量不算污点流入。括号未配平时不做替换
// （宁可不净化，也不误删半行）。
func stripCleanCalls(code string, cleanRe *regexp.Regexp) string {
	locs := cleanRe.FindAllStringIndex(code, -1)
	if len(locs) == 0 {
		return code
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		// 定位到调用后的左括号，再配平找右括号
		open := strings.IndexByte(code[loc[1]:], '(')
		if open < 0 {
			continue
		}
		start := loc[0]
		depth := 0
		end := -1
		for i := loc[1] + open; i < len(code); i++ {
			switch code[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			continue // 括号未配平：不替换
		}
		if start < last {
			continue
		}
		b.WriteString(code[last:start])
		b.WriteString("__sanitized__")
		last = end
	}
	b.WriteString(code[last:])
	return b.String()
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
