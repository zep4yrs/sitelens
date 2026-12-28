// AU-04 豁免（配置级 + 源码内联）回归：命中即移出 findings 但留痕，
// 不静默吞告警；模式匹配（通配/文件 glob/Count 上限）逐项验证。
package audit

import (
	"os"
	"path/filepath"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// TestWaiverConfigByRule 配置级豁免：按规则 ID 与文件 glob 过滤，报告留痕。
func TestWaiverConfigByRule(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "view.go", "package view\nimport \"crypto/tls\"\n"+
		"var cfg = &tls.Config{InsecureSkipVerify: true}\n")
	writeAuditFile(t, dir, "other.go", "package v\nimport \"crypto/tls\"\n"+
		"var c = tls.Config{InsecureSkipVerify: true}\n")

	cfg := config.AuditConfig{Waivers: []config.WaiverConfig{
		{Rule: "GO-TLS", File: "view.go", Reason: "扫描器语义：需观测自签证书站点"},
	}}
	rep, err := Run(dir, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Waived == nil || rep.Waived.Count != 1 {
		t.Fatalf("应豁免 1 条，实际 %+v", rep.Waived)
	}
	if rep.Waived.Items[0].Source != "config" || rep.Waived.Items[0].Reason == "" {
		t.Fatalf("豁免留痕缺来源/理由: %+v", rep.Waived.Items[0])
	}
	for _, f := range rep.Findings {
		if f.Rule == "GO-TLS" && f.File == "view.go" {
			t.Fatalf("view.go 的 GO-TLS 应被豁免: %+v", f)
		}
	}
	// 同规则但不在 glob 内的文件照报（豁免不能扩大化）
	foundOther := false
	for _, f := range rep.Findings {
		if f.Rule == "GO-TLS" && f.File == "other.go" {
			foundOther = true
		}
	}
	if !foundOther {
		t.Fatalf("other.go 的 GO-TLS 不应被豁免: %+v", rep.Findings)
	}
	// by_severity 按豁免后重算
	if rep.BySeverity["high"] != len(rep.Findings) {
		t.Fatalf("by_severity 未按豁免后重算: %+v vs %d", rep.BySeverity, len(rep.Findings))
	}
}

// TestWaiverInlineDirective 内联指令：同行 + 下一行生效，且可限定规则。
func TestWaiverInlineDirective(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "a.go", `package a
import "crypto/tls"
var cfg = &tls.Config{InsecureSkipVerify: true} // sitelens:ignore GO-TLS
// sitelens:ignore-next-line GO-TLS
var c2 = tls.Config{InsecureSkipVerify: true}
var c3 = tls.Config{InsecureSkipVerify: true}
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Waived == nil || rep.Waived.Count != 2 {
		t.Fatalf("应豁免 2 条（同行 + 下一行），实际 %+v", rep.Waived)
	}
	for _, it := range rep.Waived.Items {
		if it.Source != "inline" {
			t.Fatalf("来源应为 inline: %+v", it)
		}
	}
	left := 0
	for _, f := range rep.Findings {
		if f.Rule == "GO-TLS" {
			left++
		}
	}
	if left != 1 {
		t.Fatalf("应剩 1 条 GO-TLS（c3），实际 %d: %+v", left, rep.Findings)
	}
}

// TestWaiverInlineRuleSpecific 内联指令限定规则时不影响其它规则。
func TestWaiverInlineRuleSpecific(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "b.go", `package b
import (
	"crypto/md5"
	"crypto/tls"
)
func f(s string) {
	h := md5.New() // sitelens:ignore GO-TLS
	_ = h
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = s
}
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Waived != nil {
		t.Fatalf("指令只写 GO-TLS，对 GO-HASH 行应无效: %+v", rep.Waived)
	}
	got := hitRules(rep)
	if !got["GO-HASH"] || !got["GO-TLS"] {
		t.Fatalf("两条规则都应照报: %+v", rep.Findings)
	}
}

// TestWaiverWildcardAndPrefix 通配：`*` 全规则、`GO-*` 前缀、空 file = 任意文件。
func TestWaiverWildcardAndPrefix(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "c.go", "package c\nimport \"crypto/tls\"\n"+
		"var x = tls.Config{InsecureSkipVerify: true}\nvar y = md5.New()\n")
	if err := os.MkdirAll(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, filepath.Join(dir, "d"), "c.go", "package c\nfunc g() { md5.New() }\n")

	rep, _ := Run(dir, config.AuditConfig{Waivers: []config.WaiverConfig{
		{Rule: "GO-*", Reason: "全仓 Go 规则接受"},
	}}, nil)
	if rep.Waived == nil || rep.Waived.Count != 3 {
		t.Fatalf("GO-* 应豁免 3 条 Go 规则（c.go 两条 + d/c.go 一条）: %+v", rep.Waived)
	}
	for _, f := range rep.Findings {
		if f.Rule == "GO-TLS" || f.Rule == "GO-HASH" {
			t.Fatalf("GO-* 豁免后不应残留: %+v", f)
		}
	}

	// `*` 全规则 + 空 file：全部豁免
	rep2, _ := Run(dir, config.AuditConfig{Waivers: []config.WaiverConfig{{Rule: "*"}}}, nil)
	if len(rep2.Findings) != 0 || rep2.Waived == nil || rep2.Waived.Count == 0 {
		t.Fatalf("`*` 应豁免全部发现: findings=%d waived=%+v", len(rep2.Findings), rep2.Waived)
	}
}

// TestWaiverCountCap Count 上限：额度用尽后剩余发现照报（防一条配置清空整类规则）。
func TestWaiverCountCap(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "e.go", `package e
import "crypto/tls"
var a = tls.Config{InsecureSkipVerify: true}
var b = tls.Config{InsecureSkipVerify: true}
var c = tls.Config{InsecureSkipVerify: true}
`)
	rep, _ := Run(dir, config.AuditConfig{Waivers: []config.WaiverConfig{
		{Rule: "GO-TLS", File: "e.go", Count: 2, Reason: "只接受前两处"},
	}}, nil)
	if rep.Waived == nil || rep.Waived.Count != 2 {
		t.Fatalf("Count=2 应只豁免 2 条，实际 %+v", rep.Waived)
	}
	left := 0
	for _, f := range rep.Findings {
		if f.Rule == "GO-TLS" {
			left++
		}
	}
	if left != 1 {
		t.Fatalf("应剩 1 条 GO-TLS 照报，实际 %d", left)
	}
}

// TestWaiverNoMatchNoField 无豁免命中时 Report.Waived 省略（additive：老输出不变）。
func TestWaiverNoMatchNoField(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "f.py", "eval(x)\n")
	rep, _ := Run(dir, config.AuditConfig{Waivers: []config.WaiverConfig{
		{Rule: "GO-TLS", Reason: "不关 PY 的事"},
	}}, nil)
	if rep.Waived != nil {
		t.Fatalf("无命中时不应出现 waived 字段: %+v", rep.Waived)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("PY-EVAL 应照报")
	}
}

// TestWaiverBadRuleTokenIgnored 非法规则 token（含空格/中文/路径）不入模式表。
func TestWaiverBadRuleTokenIgnored(t *testing.T) {
	lines := []string{"eval(x) // sitelens:ignore ../etc/passwd"}
	w := collectInlineWaivers(lines)
	// 非法 token 被丢弃后回落为「不限规则」——保证指令仍然生效而不是静默失效。
	got := w[1]
	if len(got) == 0 {
		t.Fatalf("指令应至少下沉为不限规则: %+v", w)
	}
	for _, pat := range got {
		if pat != "*" && !validWaiverRuleToken(pat) {
			t.Fatalf("非法模式进入了豁免表: %q", pat)
		}
	}
	if !waiverRuleMatch("*", "PY-EVAL") {
		t.Fatal("`*` 应匹配任意规则")
	}
}

// TestWaiverEmptyRuleIgnored 配置里写漏 rule（空串）不得变成「豁免全站」。
func TestWaiverEmptyRuleIgnored(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "g.go", "package g\nimport \"crypto/tls\"\n"+
		"var c = tls.Config{InsecureSkipVerify: true}\n")
	rep, _ := Run(dir, config.AuditConfig{Waivers: []config.WaiverConfig{
		{Rule: "", Reason: "写漏了 rule"},
	}}, nil)
	if rep.Waived != nil && rep.Waived.Count > 0 {
		t.Fatalf("空 rule 不应豁免任何发现: %+v", rep.Waived)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("发现应照报")
	}
	if waiverRuleMatch("", "GO-TLS") {
		t.Fatal("空规则模式不应匹配")
	}
}
