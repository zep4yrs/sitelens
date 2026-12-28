// PHP 纵深探测面（黑盒）：php://filter 包装器读源码（LFI 确认通道）。
//
// 与 traversal 家族（读 /etc/passwd 等系统文件）互补：PHP 站点的文件包含
// 漏洞经常做了后缀拼接（`include($_GET['p'] . '.php')`），`../` 读系统
// 文件被扩展名拼死，但 `php://filter/convert.base64-encode/resource=...`
// 会按 PHP 包装器语义直接编码目标文件内容——响应里是 base64 文本。
//
// 判定（两段式，宁少报不误报）：
//  1. 从响应正文里取候选 base64 片段（长度 ≥16，字符集合法、长度 4 的倍数）；
//  2. 解码后命中 PHP 源码特征（`<?php`）或系统文件特征（passwd/win.ini）
//     且该特征在基线响应里没有 → 命中。
//
// 风险：只读、单发、无写入；探针里不含任何命令执行/上传/删除语义。
package dast

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
)

// phpFilterProbes php://filter 探针序列（按优先级）。
// 只覆盖最常见的两种目标：站点源码（index/config）与系统文件（passwd）。
var phpFilterProbes = []string{
	"php://filter/convert.base64-encode/resource=index.php",
	"php://filter/convert.base64-encode/resource=config.php",
	"php://filter/convert.base64-encode/resource=/etc/passwd",
	"php://filter/convert.base64-encode/resource=../index.php",
}

// phpB64Re 候选 base64 片段（连续合法字符，长度 ≥16）。
var phpB64Re = regexp.MustCompile(`[A-Za-z0-9+/]{16,}={0,2}`)

// phpDecodeMarks 解码后的命中特征（PHP 源码 / 系统文件），全小写比对。
var phpDecodeMarks = []string{
	"<?php", "root:x:0:0:", "[fonts]", "<?=",
}

// phpFilterFinding 判定 php://filter 探测响应：base64 解码后命中特征即确认。
// baseline 为基线响应正文（小写），baseBody 里的特征视为「页面固有」不算。
func phpFilterFinding(resp *Resp, baseline, payload string) *Finding {
	if resp == nil || resp.Body == "" {
		return nil
	}
	base := strings.ToLower(baseline)
	// 响应自身若已含 base64 片段（正常页面极常见），必须先解码再看，不比对原文。
	for _, cand := range phpB64Re.FindAllString(resp.Body, -1) {
		if len(cand) < 16 || len(cand)%4 != 0 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(cand)
		if err != nil {
			continue
		}
		low := strings.ToLower(string(raw))
		for _, mk := range phpDecodeMarks {
			if strings.Contains(low, mk) && !strings.Contains(base, mk) {
				return &Finding{
					Check:    "php-filter-lfi",
					Title:    "PHP 包装器文件包含（php://filter 读取源码）",
					Severity: "high",
					Evidence: "参数注入 php://filter 包装器后，响应 base64 解码含 " + mk +
						"（长度 " + strconv.Itoa(len(raw)) + " 字节）",
					Advice: "包含路径改白名单（文件名映射表），禁用 php:// 等包装器（allow_url_include=Off）",
				}
			}
		}
	}
	_ = payload
	return nil
}

// judgePHPFilter judgeDeep 的 php-lfi 分支体。
func judgePHPFilter(resp *Resp, baseline, payload string) *Finding {
	if f := phpFilterFinding(resp, baseline, payload); f != nil {
		return f
	}
	return nil
}
