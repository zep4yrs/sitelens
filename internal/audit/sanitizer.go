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
	{"urlencode", []string{chXSS}},
	{"rawurlencode", []string{chXSS}},
	{"json_encode", []string{chXSS}},
	{"intval", []string{chSQL, chPath, chSSRF, chRedirect}},
	{"floatval", []string{chSQL, chPath}},
	{"abs", []string{chSQL, chPath}},
	{"basename", []string{chPath}},
	{"escapeshellarg", []string{chCommand}},
	{"escapeshellcmd", []string{chCommand}},
	{"realpath", []string{chPath}},
	{"mysqli_real_escape_string", []string{chSQL}},
	{"pg_escape_string", []string{chSQL}},
	{"addslashes", []string{chSQL}},
}

// sanitizerFnRe 净化函数名是否出现在表达式中（参数形态：`fn(`）。
var sanitizerFnRes = func() map[string]*regexp.Regexp {
	out := map[string]*regexp.Regexp{}
	for _, s := range phpSanitizers {
		out[s.fn] = regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(s.fn) + `\s*\(`)
	}
	return out
}()

// sanitizedByChannel 判断表达式是否被某通道的净化器包裹过。
// 只看「函数名出现 + 调用括号」——不解析嵌套（行级近似，宁可少净化）。
func sanitizedByChannel(expr, channel string) bool {
	low := strings.ToLower(expr)
	for _, s := range phpSanitizers {
		channelHit := false
		for _, ch := range s.channel {
			if ch == channel {
				channelHit = true
				break
			}
		}
		if !channelHit {
			continue
		}
		if re := sanitizerFnRes[s.fn]; re != nil && re.MatchString(low) {
			return true
		}
	}
	return false
}

// sanitizedAny 表达式是否被任一通道的净化器包裹（污点传播用）。
func sanitizedAny(expr string) bool {
	low := strings.ToLower(expr)
	for _, s := range phpSanitizers {
		if re := sanitizerFnRes[s.fn]; re != nil && re.MatchString(low) {
			return true
		}
	}
	return false
}

// phpRequestParamRe 行内出现的请求参数形态（净化豁免的作用域判据）。
var phpRequestParamRe = regexp.MustCompile(`\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input`)

// phpSanitizedLine 行级规则判定前的净化豁免：
//  1. 抹掉「净化器调用整体」（形参被净化了）后的行不再命中 → 视为已净化，不报；
//  2. 原行含请求参数、抹掉后不含任何请求参数 → 参数已被该通道净化器包裹，
//     不报（典型：`system("ls " . escapeshellarg($_GET['d']))` —— 裸函数名
//     规则只看 system( 仍在，但进来的参数已消毒）。
//
// 返回 (判定用行, 是否已净化豁免)。
func phpSanitizedLine(line string) (string, bool) {
	stripped := stripSanitizedCalls(line)
	if stripped != line && phpRequestParamRe.MatchString(line) &&
		!phpRequestParamRe.MatchString(stripped) {
		return stripped, true
	}
	return stripped, false
}

// stripSanitizedCalls 把「已被净化器包裹的调用」整体从表达式中抹掉（行级规则用）。
// 例：`echo htmlspecialchars($_GET['name'])` → `echo …`
//
//	`system("ls " . escapeshellarg($_GET['d']))` → `system("ls " . …)`
//
// 口径保守：只抹「净呼名 + 括号内内容」，括号配平按首个 `)` 收（不解析嵌套括号）。
// 未配平（缺少 `)`）不出手，宁可漏净化也不误删整行。
func stripSanitizedCalls(expr string) string {
	if expr == "" || !strings.Contains(expr, "(") {
		return expr
	}
	out := expr
	for _, s := range phpSanitizers {
		re := sanitizerFnRes[s.fn]
		if re == nil {
			continue
		}
		loc := re.FindStringIndex(out)
		for loc != nil {
			open := strings.Index(out[loc[0]:], "(")
			if open < 0 {
				break
			}
			close := strings.Index(out[loc[0]+open:], ")")
			if close < 0 {
				break // 未配平：不动
			}
			start := loc[0]
			end := loc[0] + open + close + 1
			// 调用名 + 实参整体替换为占位符（保留长度无关，规则不再命中）
			out = out[:start] + "sanitized()" + out[end:]
			loc = re.FindStringIndex(out)
		}
	}
	return out
}
