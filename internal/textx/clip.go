// Package textx 文本处理的 UTF-8 安全小工具。
//
// 背景：Go 字符串按字节切片（s[:n]）会把多字节字符切成半个，产出非法
// UTF-8 —— 写进 JSON 变 U+FFFD、写进 HTTP 头被替换、当作凭据/标记参与
// 比对时值已被改掉。凡「按长度上限截断展示/记录文本」的地方都应走这里。
package textx

import "unicode/utf8"

// Clip 按字节上限截断，并回退到 UTF-8 字符边界（不会切出半个字符）。
// n <= 0 返回空串；未超限原样返回。
func Clip(s string, n int) string {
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

// ClipEllipsis 同 Clip，截断时追加省略号后缀（未截断不加）。
func ClipEllipsis(s string, n int, suffix string) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	return Clip(s, n) + suffix
}
