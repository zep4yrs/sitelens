// TAINT-lite：Python 源码污点数据的行级近似追踪。
//
// 与 python 分支基于 AST 的污点分析不同（Go 侧无维护良好的纯 Go
// Python 解析器，为守住零依赖原则不做完整移植），本实现按行追踪：
//
//	source：input() / request.args|form|values|cookies|data|json /
//	        files|headers / sys.argv
//	sink  ：eval / exec / os.system / os.popen / pickle.loads /
//	        yaml.load / subprocess.call|run|Popen
//
// 规则：变量在某行被赋值为污点表达式后，出现在后续行的 sink 调用
// 参数中即报「污点数据流入危险函数」。
// 定位是行级近似（无函数作用域/流敏感分析），宁少报不误报——
// 每条发现仍只是辅助人工复查的线索。
package audit

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	srcRe = regexp.MustCompile(`input\s*\(|request\.(args|form|values|cookies|data|json|files|headers)|sys\.argv`)
	// sink 按声明顺序取首个命中者报告
	sinkRes = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"eval", regexp.MustCompile(`\beval\s*\(`)},
		{"exec", regexp.MustCompile(`\bexec\s*\(`)},
		{"os.system", regexp.MustCompile(`\bos\.system\s*\(`)},
		{"os.popen", regexp.MustCompile(`\bos\.popen\s*\(`)},
		{"pickle.loads", regexp.MustCompile(`\bpickle\.loads?\s*\(`)},
		{"yaml.load", regexp.MustCompile(`\byaml\.load\s*\(`)},
		{"subprocess.call", regexp.MustCompile(`\bsubprocess\.call\s*\(`)},
		{"subprocess.run", regexp.MustCompile(`\bsubprocess\.run\s*\(`)},
		{"subprocess.Popen", regexp.MustCompile(`\bsubprocess\.Popen\s*\(`)},
	}
	assignRe = regexp.MustCompile(`^\s*(\w+)\s*=\s*(.+)$`)
	wordRe   = regexp.MustCompile(`\w+`)
)

// taintFile 对单个 py 文件做行级污点追踪（含变量间传播与带返回值 sink 赋值）。filePath 用于发现定位。
func taintFile(filePath string, lines []string) []Finding {
	var out []Finding
	tainted := map[string]int{} // 变量名 → 赋值行号（1 起）
	for ln, line := range lines {
		code := strings.TrimSpace(line)
		if code == "" || strings.HasPrefix(code, "#") {
			continue
		}
		lineNo := ln + 1

		isAssign := false
		var assignVar, assignRHS string
		if m := assignRe.FindStringSubmatch(code); m != nil && !strings.HasPrefix(m[2], "=") {
			isAssign = true
			assignVar = m[1]
			assignRHS = m[2]
		}

		// 1) sink 调用：在更新本行赋值目标前检查，避免 `y = eval(input())` /
		// `y = eval(x)` 被赋值分支跳过。
		checkExpr := code
		if isAssign {
			checkExpr = assignRHS
		}
		var sink string
		for _, s := range sinkRes {
			if s.re.MatchString(checkExpr) {
				sink = s.name
				break
			}
		}
		if sink != "" {
			reported := map[string]bool{}
			for _, w := range wordRe.FindAllString(checkExpr, -1) {
				defLine, ok := tainted[w]
				if !ok || defLine >= lineNo || reported[w] {
					continue
				}
				reported[w] = true
				out = append(out, Finding{
					Rule: "TAINT-" + sink, Severity: "high",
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
			// source 直接写入 sink（例如 `y = eval(input())`）
			if len(reported) == 0 && srcRe.MatchString(checkExpr) {
				out = append(out, Finding{
					Rule: "TAINT-" + sink, Severity: "high",
					Title:   "污点数据流入危险函数 " + sink,
					File:    filePath,
					Line:    lineNo,
					Snippet: truncateStr(code, 160),
					Match:   "<direct>",
					Advice:  "不可信输入直接流入危险函数 " + sink + "；先做白名单校验或类型转换",
					OWASP:   owaspTaint(sink),
				})
			}
		}

		// 2) 赋值污点更新：支持 source 赋值、变量间传播（y = x / y = "cmd " + x）
		// 与重赋常量清污点。
		if isAssign {
			if srcRe.MatchString(assignRHS) {
				tainted[assignVar] = lineNo
			} else {
				prop := false
				for _, w := range wordRe.FindAllString(assignRHS, -1) {
					if _, ok := tainted[w]; ok {
						prop = true
						break
					}
				}
				if prop {
					tainted[assignVar] = lineNo
				} else {
					delete(tainted, assignVar)
				}
			}
		}
	}
	return out
}

// truncateStr 按字节上限截断，回退到 UTF-8 字符边界（源码多为中文注释，
// 直接切字节会产生非法 UTF-8 → JSON 里变 U+FFFD，源码预览标注错位）。
func truncateStr(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
