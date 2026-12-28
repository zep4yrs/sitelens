// PHP 语义类黑盒（纵深补充）：模板注入 / 反序列化入口。
//
// 与 php-lfi（php://filter 读源码）互补：那些只看「文件包含」，
// 这两类看的是 PHP 站点的**语义层**——
//
//	php-ssti      Twig / Blade / Smarty 模板表达式求值（算术乘积回显）
//	php-deser     PHP 对象注入 / phar:// 反序列化入口（序列化形态被接受）
//
// 裸 XML 体的 XXE 通道由通用 xxeProbe 覆盖（同一 POST XML 形态，不重复造）。
//
// 判定一律「先求差、后确认」：响应特征必须在基线里没有、且不是探针自身的
// 字面量回显。全部只读、无害探针：只让引擎求值一个算术表达式 / 传一段
// 不含 gadget 的序列化标记 / 引用本地文件特征，不做任何命令执行、写入或外带。
package dast

import (
	"strings"
)

// PHP 模板族探针（乘积与通用 SSTI 不同：Twig/Blade 的语法与 Jinja 不同，
// 且 Blade 的 {{ }} 在服务端是 PHP 表达式求值）。
const phpSSTIExpr = "7393*8453"
const phpSSTIResult = "62500029"

var phpSSTIProbes = []string{
	"{{" + phpSSTIExpr + "}}",                // Twig / Blade / Smarty { } 同族
	"{!!" + phpSSTIExpr + "!!}",              // Blade 非转义输出
	"{{=" + phpSSTIExpr + "}}",               // Smarty {= 表达式 }
	"{% set x = " + phpSSTIExpr + " %}{{x}}", // Twig set 语句
	"@php echo " + phpSSTIExpr + "; @endphp", // Blade 内联 PHP
}

// phpDeserProbes PHP 序列化/反序列化入口探针：只含**标记串**的对象形态，
// 不含任何 gadget 链（无法构成利用，只用于观察服务端是否把输入送进
// unserialize / phar 解析）。
var phpDeserProbes = []string{
	`O:8:"stdClass":1:{s:6:"sitelens";s:12:"sl_deser_mark";}`,
	`a:1:{s:6:"sitelens";s:12:"sl_deser_mark";}`,
	`phar://./sitelens_nonexistent.phar`,
}

// phpDeserMarkers PHP 反序列化处理链的报错/特征（出现即说明走了这条路径）。
// 只认异常类名与 unserialize 报错文本，不认探针自身字面量。
var phpDeserMarkers = []string{
	"unserialize(): error", "unserialize(): offset",
	"notice: unserialize", "warning: unserialize",
	"phar://", "pharexception", "phar error",
	"__php_incomplete_class", "incomplete_class",
}

// judgePHPSSTI PHP 模板注入判定：响应回显求值乘积且基线没有。
func judgePHPSSTI(resp *Resp, baseline string, payload ...string) *Finding {
	if resp == nil || resp.Body == "" {
		return nil
	}
	for _, pl := range payload {
		if pl != "" && strings.Contains(resp.Body, pl) {
			return nil // 原样回显探针串 → 没有求值，不算命中
		}
	}
	if !strings.Contains(resp.Body, phpSSTIResult) || strings.Contains(baseline, phpSSTIResult) {
		return nil
	}
	return &Finding{
		Check:    "php-ssti",
		Title:    "PHP 模板注入（Twig/Blade 表达式求值回显）",
		Severity: "high",
		Evidence: "参数注入模板表达式后回显算术乘积 " + phpSSTIResult +
			"（算式 " + phpSSTIExpr + " 本身不含该结果，排除原样回显）",
		Advice: "模板变量与用户输入隔离；禁止把请求参数直接拼进模板源码求值（Blade @php / Twig set 一律禁用）",
	}
}

// judgePHPDeser PHP 反序列化入口判定：响应出现 unserialize/phar 处理链特征，
// 且基线里没有、也不是探针字面量本身。
func judgePHPDeser(resp *Resp, baseline string, payload ...string) *Finding {
	if resp == nil || resp.Body == "" {
		return nil
	}
	low := strings.ToLower(resp.Body)
	baseLow := strings.ToLower(baseline)
	for _, mk := range phpDeserMarkers {
		if !strings.Contains(low, mk) || strings.Contains(baseLow, mk) {
			continue
		}
		// 探针自身字面量（phar://）被原样回显不算命中
		reflected := false
		for _, pl := range payload {
			if pl != "" && strings.Contains(strings.ToLower(pl), mk) &&
				strings.Contains(low, strings.ToLower(pl)) {
				reflected = true
				break
			}
		}
		if reflected {
			continue
		}
		return &Finding{
			Check:    "php-deser",
			Title:    "PHP 反序列化入口（unserialize/phar 处理链特征）",
			Severity: "high",
			Evidence: "参数注入序列化形态后响应出现处理链特征「" + mk + "」",
			Advice:   "禁止对请求参数调用 unserialize；需要序列化时改 JSON 并校验结构（phar 包装器同样要拦）",
		}
	}
	return nil
}

// judgePHPSemantic judgeDeep 的 PHP 语义类分支体。
func judgePHPSemantic(kind string, resp *Resp, baseline string, payload ...string) *Finding {
	switch kind {
	case "php-ssti":
		return judgePHPSSTI(resp, baseline, payload...)
	case "php-deser":
		return judgePHPDeser(resp, baseline, payload...)
	}
	return nil
}
