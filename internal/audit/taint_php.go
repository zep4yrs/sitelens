// TAINT-lite（PHP）：PHP 源码污点数据的行级近似追踪。
//
// 与 taint.go（Python）同一套思路，源码/sink 表换成 PHP 形态：
//
//	source：$_GET / $_POST / $_REQUEST / $_COOKIE / $_FILES / $_SERVER /
//	        php://input
//	sink  ：system / exec / shell_exec / passthru / popen / proc_open /
//	        eval / assert / unserialize / include|require /
//	        mysql_query|mysqli_query|pg_query / ->query|->exec /
//	        file_get_contents|readfile|fopen|unlink / header
//
// 规则：变量在某行被赋值为污点表达式（或含污点变量的拼接）后，出现在后续
// 行的 sink 调用参数中即报「污点数据流入危险函数」。行级近似（无函数作用域
// /流敏感分析），宁少报不误报——每条仍只是辅助人工复查的线索。
//
// 与 AST 通道（astx phpgram）的分工：AST 提供真实作用域与 flow 步骤，
// 这里的行级近似是兜底（非 CGO 构建、AST 未开启、AST 漏判形态时仍在）。
package audit

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	// phpSrcRe PHP 污点源（含 php://input 直接读取）。
	phpSrcRe = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input`)
	// phpAssignRe PHP 赋值语句：`$var = <expr>;`（含 `.=` 追加）。
	// 捕获组 1 = 变量名，2 = 操作符（`=` 或 `.=`），3 = 右值。
	// `==` 比较由下面 rhs 首字符判断排除（RE2 不支持负向断言）。
	phpAssignRe = regexp.MustCompile(`^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*(\.=|=)\s*(.+)$`)
	// phpVarRe 变量引用（取不含 `_GET` 这类超全局的普通变量名）。
	phpVarRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	// phpWordRe 标识符（含 `$` 前缀，用于 sink 参数里的变量匹配）。
	phpWordRe = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
)

// phpSink PHP 危险终点（按声明顺序取首个命中者报告）。
var phpSinks = []struct {
	name    string
	channel string // 对应 sanitizer 通道；空 = 仅强数值转换可消毒
	re      *regexp.Regexp
}{
	// sql 必须排在 system 之前：`->exec(` 也会被 `\bexec\s*\(` 命中，
	// 先归类成 SQL 通道（PDO::exec），避免报成命令执行。
	// 注意 `->query`/`->exec` 前不加 `\b`，以兼容 `getDB()->query(...)` / `$dbs[0]->exec(...)`。
	{"sql", chSQL, regexp.MustCompile(`\b(?:mysql_query|mysqli_query|mysqli_multi_query|pg_query)\s*\(|->(?:query|exec)\s*\(`)},
	{"system", chCommand, regexp.MustCompile(`\b(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec|dl)\s*\(`)},
	{"eval", "", regexp.MustCompile(`\b(?:eval|assert|create_function)\s*\(`)},
	{"include", chPath, regexp.MustCompile(`\b(?:include|include_once|require|require_once)\s*[\s(]`)},
	{"deserialize", "", regexp.MustCompile(`\bunserialize\s*\(`)},
	{"file", chPath, regexp.MustCompile(`\b(?:file_get_contents|file_put_contents|readfile|fopen|unlink|copy|rename)\s*\(`)},
	{"redirect", chRedirect, regexp.MustCompile(`\bheader\s*\(`)},
}

// phpTaintState 单个变量在各 sink 通道上的污点状态。
type phpTaintState struct {
	line     int
	channels map[string]bool // sink.name -> 仍对该 sink 保持污点
}

// phpTaintFile 对单个 php 文件做行级分通道污点追踪。filePath 用于发现定位。
func phpTaintFile(filePath string, lines []string) []Finding {
	var out []Finding
	tainted := map[string]phpTaintState{}
	for ln, line := range lines {
		code := strings.TrimSpace(line)
		if code == "" || strings.HasPrefix(code, "//") ||
			strings.HasPrefix(code, "/*") || strings.HasPrefix(code, "*") ||
			strings.HasPrefix(code, "#") {
			continue
		}
		lineNo := ln + 1

		isAssign := false
		var assignVar, assignOp, assignRHS string
		if m := phpAssignRe.FindStringSubmatch(code); m != nil && !strings.HasPrefix(m[3], "=") {
			isAssign = true
			assignVar = "$" + m[1]
			assignOp = m[2]
			assignRHS = m[3]
		}

		// 1) sink 检测（在更新本行赋值目标前进行，确保 `$res = mysqli_query($c, $sql)`
		// 或 `$x = system($x)` 这类带返回值的危险调用不被赋值分支提前跳过）。
		checkExpr := code
		if isAssign {
			checkExpr = assignRHS
		}
		var hitSink string
		var hitChannel string
		for _, s := range phpSinks {
			if s.re.MatchString(checkExpr) {
				hitSink = s.name
				hitChannel = s.channel
				break
			}
		}
		if hitSink != "" {
			scanCode := stripPHPTaintSanitizers(checkExpr, hitChannel)
			reported := map[string]bool{}
			for _, w := range phpWordRe.FindAllString(scanCode, -1) {
				st, ok := tainted[w]
				if !ok || !st.channels[hitSink] || st.line >= lineNo || reported[w] {
					continue
				}
				reported[w] = true
				out = append(out, Finding{
					Rule: "PHP-TAINT-" + hitSink, Severity: "high",
					Title:   "污点数据流入危险函数 " + hitSink,
					File:    filePath,
					Line:    lineNo,
					Snippet: truncateStr(code, 160),
					Match:   w,
					Advice: "变量 " + w + "（第 " + strconv.Itoa(st.line) +
						" 行）来自不可信输入；先做白名单校验或类型转换再进入 " + hitSink,
					OWASP: owaspTaint(hitSink),
				})
			}
			// 直接将超全局写入 sink（例如 `$res = mysqli_query($c, $_GET['q'])`）
			if len(reported) == 0 && phpSrcRe.MatchString(scanCode) {
				out = append(out, Finding{
					Rule: "PHP-TAINT-" + hitSink, Severity: "high",
					Title:   "污点数据流入危险函数 " + hitSink,
					File:    filePath,
					Line:    lineNo,
					Snippet: truncateStr(code, 160),
					Match:   "<direct>",
					Advice:  "不可信输入直接流入危险函数 " + hitSink + "；先做白名单校验或参数化/对应通道转义",
					OWASP:   owaspTaint(hitSink),
				})
			}
		}

		// 2) 按通道更新赋值污点：跨通道净化（如 htmlspecialchars）只清除对应通道，
		// 保留对 system/sql/include 等其他通道的污点；局部净化不掩盖同表达式其余污点。
		if isAssign {
			newCh := map[string]bool{}
			if assignOp == ".=" {
				if prev, ok := tainted[assignVar]; ok {
					for k := range prev.channels {
						newCh[k] = true
					}
				}
			}
			for _, s := range phpSinks {
				cleanRHS := stripPHPTaintSanitizers(assignRHS, s.channel)
				if phpSrcRe.MatchString(cleanRHS) || phpHasTaintedVarFor(cleanRHS, s.name, tainted) {
					newCh[s.name] = true
				}
			}
			if len(newCh) > 0 {
				tainted[assignVar] = phpTaintState{line: lineNo, channels: newCh}
			} else {
				delete(tainted, assignVar)
			}
		}
	}
	return out
}

// stripPHPTaintSanitizers 按 sink 通道剥离有效净化调用；无通道（eval/deserialize）
// 时仅剥离强数值转换（intval/floatval/abs/(int)）。
func stripPHPTaintSanitizers(expr, channel string) string {
	if channel != "" {
		return stripSanitizedCallsForChannel(expr, channel)
	}
	// 无专用字符串净化器的通道仅认可标量数值强转
	out := phpNumericCastRe.ReplaceAllString(expr, "sanitized()")
	for _, fn := range []string{"intval", "floatval", "abs"} {
		re := sanitizerFnRes[fn]
		if re == nil {
			continue
		}
		searchFrom := 0
		for searchFrom < len(out) {
			rel := re.FindStringIndex(out[searchFrom:])
			if rel == nil {
				break
			}
			start := searchFrom + rel[0]
			openRel := strings.IndexByte(out[start:], '(')
			if openRel < 0 {
				break
			}
			openIdx := start + openRel
			end := matchBalancedParen(out, openIdx)
			if end < 0 {
				searchFrom = openIdx + 1
				continue
			}
			out = out[:start] + "sanitized()" + out[end:]
			searchFrom = start + len("sanitized()")
		}
	}
	return out
}

// phpHasTaintedVarFor 右值中是否存在对指定 sink 通道仍带污点的变量。
func phpHasTaintedVarFor(rhs, sinkName string, tainted map[string]phpTaintState) bool {
	for _, w := range phpWordRe.FindAllString(rhs, -1) {
		if st, ok := tainted[w]; ok && st.channels[sinkName] {
			return true
		}
	}
	return false
}

// phpTaintedVars 右值里出现的污点变量（按出现顺序去重）。
func phpTaintedVars(rhs string, tainted map[string]int) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range phpWordRe.FindAllString(rhs, -1) {
		if _, ok := tainted[w]; !ok || seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	return out
}

// owaspTaint 污点 sink 分类 → OWASP Top 10:2021 分类（覆盖 PHP/JS/TS/Java/Go/Python）。
func owaspTaint(sink string) string {
	switch sink {
	case "system", "cmd", "eval", "exec", "os.system", "os.popen",
		"subprocess.call", "subprocess.run", "subprocess.Popen",
		"sql", "xss", "include", "redirect":
		return owaspInjection
	case "deserialize", "pickle.loads", "yaml.load":
		return owaspIntegrity
	case "file", "path":
		return owaspAccess
	}
	return ""
}
