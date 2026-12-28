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
	// 赋值语句：`$v = <expr>` / `$v .= <expr>`。`==` 比较由下面 rhs 首字符判断排除
	// （RE2 不支持负向断言，不能在正则里写 `(?!=)`）。
	phpAssignRe = regexp.MustCompile(`^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*(?:\.=|=)\s*(.+)$`)
	// phpVarRe 变量引用（取不含 `_GET` 这类超全局的普通变量名）。
	phpVarRe = regexp.MustCompile(`\$([A-Za-z_][A-Za-z0-9_]*)`)
	// phpWordRe 标识符（含 `$` 前缀，用于 sink 参数里的变量匹配）。
	phpWordRe = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*`)
)

// phpSink PHP 危险终点（按声明顺序取首个命中者报告）。
var phpSinks = []struct {
	name string
	re   *regexp.Regexp
}{
	// sql 必须排在 system 之前：`->exec(` 也会被 `\bexec\s*\(` 命中，
	// 先归类成 SQL 通道（PDO::exec），避免报成命令执行。
	{"sql", regexp.MustCompile(`\b(?:mysql_query|mysqli_query|mysqli_multi_query|pg_query|->query|->exec)\s*\(`)},
	{"system", regexp.MustCompile(`\b(?:system|shell_exec|passthru|popen|proc_open|pcntl_exec|exec|dl)\s*\(`)},
	{"eval", regexp.MustCompile(`\b(?:eval|assert|create_function)\s*\(`)},
	{"include", regexp.MustCompile(`\b(?:include|include_once|require|require_once)\s*[\s(]`)},
	{"deserialize", regexp.MustCompile(`\bunserialize\s*\(`)},
	{"file", regexp.MustCompile(`\b(?:file_get_contents|file_put_contents|readfile|fopen|unlink|copy|rename)\s*\(`)},
	{"redirect", regexp.MustCompile(`\bheader\s*\(`)},
}

// phpTaintFile 对单个 php 文件做行级污点追踪。filePath 用于发现定位。
func phpTaintFile(filePath string, lines []string) []Finding {
	var out []Finding
	tainted := map[string]int{} // 变量名（带 $_ 前缀形态）→ 赋值行号
	for ln, line := range lines {
		code := strings.TrimSpace(line)
		if code == "" || strings.HasPrefix(code, "//") ||
			strings.HasPrefix(code, "/*") || strings.HasPrefix(code, "*") ||
			strings.HasPrefix(code, "#") {
			continue
		}
		lineNo := ln + 1

		// 赋值：变量 ← 污点表达式 / 污点变量的拼接
		if m := phpAssignRe.FindStringSubmatch(code); m != nil {
			rhs := m[2]
			if strings.HasPrefix(rhs, "=") {
				continue // `$a == $b` 比较语句：不是赋值
			}
			varName := "$" + m[1]
			// 净化器优先（白盒纵深第一道降噪）：`$id = intval($_GET['id'])`
			// `$x = htmlspecialchars($_GET['x'])` 的右值已被消毒，不再标污点。
			if sanitizedAny(rhs) {
				delete(tainted, varName)
				continue
			}
			if phpSrcRe.MatchString(rhs) {
				tainted[varName] = lineNo
				continue
			}
			if vs := phpTaintedVars(rhs, tainted); len(vs) > 0 {
				// 污点传播：$y = $x / $y = "cmd " . $x
				tainted[varName] = lineNo
				continue
			}
			// 赋了常量/净化值：清掉旧污点（避免 $x = "const" 后仍被当污点报）
			delete(tainted, varName)
		}

		// sink 调用：行内出现任一污点变量
		var sink string
		for _, s := range phpSinks {
			if s.re.MatchString(code) {
				sink = s.name
				break
			}
		}
		if sink == "" {
			continue
		}
		// 行内净化器包裹的参数不算污点流入：`system("ls " . escapeshellarg($x))`
		// 里 $x 已消毒，抹掉净化调用后再看还剩哪些污点变量。
		scanCode := stripSanitizedCalls(code)
		reported := map[string]bool{}
		for _, w := range phpWordRe.FindAllString(scanCode, -1) {
			defLine, ok := tainted[w]
			if !ok || defLine >= lineNo || reported[w] {
				continue
			}
			reported[w] = true
			out = append(out, Finding{
				Rule: "PHP-TAINT-" + sink, Severity: "high",
				Title:   "污点数据流入危险函数 " + sink,
				File:    filePath,
				Line:    lineNo,
				Snippet: truncateStr(code, 160),
				Match:   w,
				Advice: "变量 " + w + "（第 " + strconv.Itoa(defLine) +
					" 行）来自不可信输入；先做白名单校验或类型转换再进入 " + sink,
				OWASP: owaspTaint(sink),
			})
		}
	}
	return out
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

// owaspTaint PHP 污点 sink 分类 → OWASP Top 10:2021 分类。
func owaspTaint(sink string) string {
	switch sink {
	case "system", "eval", "sql", "include", "redirect":
		return owaspInjection
	case "deserialize":
		return owaspIntegrity
	case "file":
		return owaspAccess
	}
	return ""
}
