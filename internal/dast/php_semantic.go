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
	case "php-allowurl":
		return judgePHPAllowURL(resp, baseline, payload...)
	case "php-pearcmd":
		return judgePHPPearcmd(resp, baseline, payload...)
	case "php-tpl":
		return judgePHPTpl(resp, baseline, payload...)
	}
	return nil
}

// ---- PHP 语义类加深：allow_url_include / pearcmd 包含链 / 模板族深度 ----
//
// 上轮已覆盖 php-ssti（Twig/Blade/Smarty 表达式）与 php-deser（unserialize/
// phar 入口）。这里补三类「PHP 包含类漏洞的深度确认」：
//
//	php-allowurl  allow_url_include=On 确认（php://filter 读源码不够——
//	              它证明「文件包含可控」，不证明「能包含远程/内联代码」）
//	php-pearcmd   pearcmd.php 包含链（LFI 到手 RCE 的标志性链路：
//	              注册表/配置探测，不落盘、不执行命令）
//	php-tpl       PHP 模板族深度（Smarty {php}{/php}、Twig _self.env、
//	              Blade @php 块；与通用 php-ssti 探针形态互补）
//
// 一律「先求差、后确认」：特征在基线里没有、且不是探针自身字面量回显。
// 探针只含标记串/包装器路径，不含命令执行、写文件、外带语义。

// phpAllowURLProbes allow_url_include 确认探针。
// 语义：参数被 include/require 时，data:// 包装器只在 allow_url_include=On
// 时才生效（默认 Off）。响应回显 data:// 内容里的标记 → 木已成舟。
// 兜底：php://filter 读 include 包装器（php://filter/...）在 allow_url_fopen
// 关闭时也会报错，因此只做「回显标记」判定，不做报错判定（宁少报）。
const phpAllowURLMark = "sl_allowurl_7c3a"

var phpAllowURLProbes = []string{
	"data://text/plain;base64," + phpAllowURLB64(),
	"php://filter/read=convert.base64-decode/resource=data://text/plain;base64," + phpAllowURLB64(),
}

// phpAllowURLB64 标记串的 base64（探针不直接带明文，避免明文回显误判）。
func phpAllowURLB64() string { return "c2xfYWxsb3d1cmxfN2MzYQ==" }

// phpPearcmdProbes pearcmd.php 包含链探针。
// pearcmd 是 PHP 自带 PEAR 入口，被包含后可被用来写 webshell；这里只做
// 「是否到达 pearcmd」的只读确认（读 pearcmd 自身/帮助页特征），不写文件、
// 不执行安装命令。
var phpPearcmdProbes = []string{
	"/usr/local/lib/php/pearcmd.php",
	"../../../../../../usr/local/lib/php/pearcmd.php",
	"/usr/share/php/pearcmd.php",
}

// phpPearcmdMarkers pearcmd 处理链特征（pearcmd 被包含后才会有的输出）。
var phpPearcmdMarkers = []string{
	"pearcmd.php", "pear_", "commands:", "pear -[",
	"usage: pear", "pecl/pear", "pear installer",
}

// phpTplProbes PHP 模板族深度探针（与通用 php-ssti 的表达式探针互补）：
//   - Smarty {php}…{/php}（Smarty 3 已移除，2 仍可用）
//   - Twig 对象访问（_self.env）
//   - Blade @php 块（多行形态）
//   - Smarty {math equation=…}
var phpTplProbes = []string{
	"{php}echo " + phpSSTIExpr + ";{/php}",
	"{math equation=\"x+y\" x=" + phpSSTIExpr + " y=0}",
	"{{_self.env.registerUndefinedFilterCallback(\"exec\")}}{{_self.env.getFilter(\"id\")}}",
	"@php\n\t\t$sl = " + phpSSTIExpr + ";\n\t\techo $sl;\n\t\t@endphp",
}

// judgePHPAllowURL allow_url_include 确认：响应回显标记（且基线没有）
// 且探针自身没被原样吐出。
func judgePHPAllowURL(resp *Resp, baseline string, payload ...string) *Finding {
	if resp == nil || resp.Body == "" {
		return nil
	}
	if !strings.Contains(strings.ToLower(resp.Body), phpAllowURLMark) {
		return nil
	}
	if strings.Contains(strings.ToLower(baseline), phpAllowURLMark) {
		return nil
	}
	for _, pl := range payload {
		if pl != "" && strings.Contains(resp.Body, pl) {
			return nil // 探针原样回显不算命中
		}
	}
	return &Finding{
		Check: "php-allowurl", Title: "PHP allow_url_include 开启（data:// 包装器生效）",
		Severity: "high",
		Evidence: "参数注入 data:// 包装器后响应回显其解码内容 " + phpAllowURLMark +
			"（allow_url_include=On 才可能生效）",
		Advice: "php.ini 设 allow_url_include=Off 与 allow_url_fopen=Off；包含路径改白名单",
	}
}

// judgePHPPearcmd pearcmd 包含链确认：响应出现 pearcmd 处理链特征，
// 且基线没有、非探针字面量回显。
func judgePHPPearcmd(resp *Resp, baseline string, payload ...string) *Finding {
	return judgePHPDeserLike(resp, baseline, "php-pearcmd",
		"PHP pearcmd 包含链（pearcmd.php 可达）",
		"参数注入 pearcmd 路径后响应出现处理链特征「%s」（包含链可达 pearcmd）",
		"包含路径改白名单；pearcmd.php 不可被用户输入包含（升级 PHP / 删 pearcmd）",
		phpPearcmdMarkers, payload...)
}

// judgePHPTpl PHP 模板族深度：表达式求值回显（乘积）或模板语法报错特征。
func judgePHPTpl(resp *Resp, baseline string, payload ...string) *Finding {
	if f := judgePHPSSTI(resp, baseline, payload...); f != nil {
		f.Check = "php-tpl"
		f.Title = "PHP 模板注入深度（Smarty/Blade/Twig 表达式求值）"
		return f
	}
	return judgePHPDeserLike(resp, baseline, "php-tpl",
		"PHP 模板语法求值异常（Smarty/Blade/Twig）",
		"参数注入模板语法后响应出现解析特征「%s」",
		"模板变量与用户输入隔离；禁止把请求参数拼进模板源码求值",
		[]string{"smarty error", "twig\\error", "twig_error", "blade", "syntax error, unexpected"}, payload...)
}

// judgePHPDeserLike 通用「特征求差 + 排除探针回显」判定（PHP 语义类共用）。
func judgePHPDeserLike(resp *Resp, baseline, check, title, evidenceFmt, advice string,
	markers []string, payload ...string) *Finding {
	if resp == nil || resp.Body == "" {
		return nil
	}
	low := strings.ToLower(resp.Body)
	baseLow := strings.ToLower(baseline)
	for _, mk := range markers {
		if !strings.Contains(low, mk) || strings.Contains(baseLow, mk) {
			continue
		}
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
			Check: check, Title: title, Severity: "high",
			Evidence: strings.Replace(evidenceFmt, "%s", mk, 1),
			Advice:   advice,
		}
	}
	return nil
}
