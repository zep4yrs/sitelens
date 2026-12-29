// 净化器（sanitizer）表：白盒纵深的第一道降噪。
//
// 现状问题：行级正则与 TAINT-lite 都不看上下文——`echo htmlspecialchars($_GET['name'])`
// 照样命中 PHP-XSS、`(int)$_GET['id']` 照样命中路径/注入类，误报压不下来，
// 规则再多也只是噪声。
//
// 本文件给出按 sink 通道分类的净化器与「净化调用剥离」：
//   - 找出表达式里最外层的净化调用，把其参数当**已净化**处理；
//   - TAINT-lite / PHP 污点赋值时，右值若被净化包裹则视为已消毒（不传播污点）；
//   - 行级规则判定前先把净化调用整体替换为占位符，命中不再落到被净化的参数上。
//
// 口径：宁可少净化、不可过度净化。净化器只认白名单函数名，逐通道限定
// （htmlspecialchars 只净化 XSS，不净化 SQL/命令），不认识的函数一律不净化。
package audit

import (
	"regexp"
	"strings"
)

// sanitizerChannels 一条净化器作用的 sink 通道。
const (
	chXSS      = "xss"
	chSQL      = "sql"
	chCommand  = "command"
	chPath     = "path"
	chRedirect = "redirect"
	chSSRF     = "ssrf"
)

// sanitizerRule 一个净化函数：命中函数名即其**参数**按本通道消毒。
type sanitizerRule struct {
	fn      string   // 函数名（小写，PHP 风格）
	channel []string // 作用通道
}

// phpSanitizers PHP 净化器白名单（按通道）。只列公认净化语义明确的函数。
var phpSanitizers = []sanitizerRule{
	{"htmlspecialchars", []string{chXSS}},
	{"htmlentities", []string{chXSS}},
	{"strip_tags", []string{chXSS}},
	{"urlencode", []string{chXSS, chRedirect}},
	{"rawurlencode", []string{chXSS, chRedirect}},
	{"json_encode", []string{chXSS}},
	{"intval", []string{chSQL, chPath, chSSRF, chRedirect, chCommand, chXSS}},
	{"floatval", []string{chSQL, chPath, chCommand, chXSS}},
	{"abs", []string{chSQL, chPath, chCommand, chXSS}},
	{"basename", []string{chPath}},
	{"escapeshellarg", []string{chCommand}},
	{"escapeshellcmd", []string{chCommand}},
	{"realpath", []string{chPath}},
	{"mysqli_real_escape_string", []string{chSQL}},
	{"pg_escape_string", []string{chSQL}},
	{"addslashes", []string{chSQL}},
}

// phpRuleChannels PHP 行级规则 ID → 对应的净化通道（未映射表示无安全字符串净化器）。
var phpRuleChannels = map[string]string{
	"PHP-XSS":      chXSS,
	"PHP-CMD":      chCommand,
	"PHP-SQLI":     chSQL,
	"PHP-SQLWRAP":  chSQL,
	"PHP-PATH":     chPath,
	"PHP-INCLUDE":  chPath,
	"PHP-REDIRECT": chRedirect,
	"PHP-SSRF":     chSSRF,
}

// phpRuleChannel 返回 PHP 规则对应的净化通道；空串表示不可被常规字符串净化器豁免。
func phpRuleChannel(ruleID string) string {
	return phpRuleChannels[ruleID]
}

// sanitizerFnRe 净化函数名是否出现在表达式中（参数形态：`fn(`）。
var sanitizerFnRes = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, s := range phpSanitizers {
		out[s.fn] = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(s.fn) + `\s*\(`)
	}
	return out
}()

// phpNumericCastRe PHP 标量强转（如 `(int)$_GET['id']`），把输入约束为纯数字/布尔。
var phpNumericCastRe = regexp.MustCompile(`(?i)\(\s*(?:int|integer|float|double|real|bool|boolean)\s*\)\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\s*\[[^\]]*\]|\$[A-Za-z_][A-Za-z0-9_]*)`)

func sanitizerCoversChannel(s sanitizerRule, channel string) bool {
	if channel == "" {
		return true
	}
	for _, ch := range s.channel {
		if ch == channel {
			return true
		}
	}
	return false
}

// sanitizedByChannel 判断表达式是否被某通道的净化器包裹过。
func sanitizedByChannel(expr, channel string) bool {
	low := strings.ToLower(expr)
	for _, s := range phpSanitizers {
		if !sanitizerCoversChannel(s, channel) {
			continue
		}
		if re := sanitizerFnRes[s.fn]; re != nil && re.MatchString(low) {
			return true
		}
	}
	return false
}

// sanitizedAny 表达式是否被任一通道的净化器包裹。
func sanitizedAny(expr string) bool {
	return sanitizedByChannel(expr, "")
}

// phpRequestParamRe 行内出现的请求参数形态（净化豁免的作用域判据）。
var phpRequestParamRe = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input`)

// phpSanitizedLine 行级规则判定前的净化豁免（全通道兼容入口）。
func phpSanitizedLine(line string) (string, bool) {
	stripped := stripSanitizedCalls(line)
	if stripped != line && phpRequestParamRe.MatchString(line) &&
		!phpRequestParamRe.MatchString(stripped) {
		return stripped, true
	}
	return stripped, false
}

// phpSanitizedLineForRule 按规则对应的 sink 通道剥离净化调用：
//   - 跨通道净化（如 `system("ls " . htmlspecialchars($_GET['d']))`）不剥离、不豁免；
//   - 无净化通道的规则（如 PHP-EVAL / PHP-DESER）直接返回原行；
//   - 仅当规则本身匹配裸函数名（PHP-CMD）且该行所有输入均已被对应通道净化
//     （剥离后不含请求参数也不含其他未净化变量）时才返回 done=true 跳过整行。
func phpSanitizedLineForRule(line, ruleID string) (string, bool) {
	ch := phpRuleChannel(ruleID)
	if ch == "" {
		return line, false
	}
	stripped := stripSanitizedCallsForChannel(line, ch)
	if ruleID == "PHP-CMD" && stripped != line &&
		phpRequestParamRe.MatchString(line) &&
		!phpRequestParamRe.MatchString(stripped) &&
		!phpWordRe.MatchString(stripped) {
		return stripped, true
	}
	return stripped, false
}

// stripSanitizedCalls 把「已被任一净化器包裹的调用」整体从表达式中抹掉（带嵌套括号配平）。
func stripSanitizedCalls(expr string) string {
	return stripSanitizedCallsForChannel(expr, "")
}

// stripSanitizedCallsForChannel 仅剥离作用于指定通道的净化调用（channel=="" 表示全部）。
// 使用括号嵌套深度配平扫描（而非遇到首个 `)` 即收口），正确处理
// `htmlspecialchars(trim($a) . $_GET['x'])` 等嵌套调用；未配平时不动。
func stripSanitizedCallsForChannel(expr, channel string) string {
	if expr == "" {
		return expr
	}
	out := expr
	if channel != "" {
		out = phpNumericCastRe.ReplaceAllString(out, "sanitized()")
	}
	if !strings.Contains(out, "(") {
		return out
	}
	for _, s := range phpSanitizers {
		if !sanitizerCoversChannel(s, channel) {
			continue
		}
		re := sanitizerFnRes[s.fn]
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
				// 括号未配平：跳过此起点，避免死循环也不误删整行
				searchFrom = openIdx + 1
				continue
			}
			out = out[:start] + "sanitized()" + out[end:]
			searchFrom = start + len("sanitized()")
		}
	}
	return out
}

// matchBalancedParen 从 s[openIdx]=='(' 起做括号配平（跳过简单引号字面量内的括号），
// 返回闭合 ')' 之后的下标；未配平返回 -1。
func matchBalancedParen(s string, openIdx int) int {
	if openIdx < 0 || openIdx >= len(s) || s[openIdx] != '(' {
		return -1
	}
	depth := 0
	var quote byte
	for i := openIdx; i < len(s); i++ {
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
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}
