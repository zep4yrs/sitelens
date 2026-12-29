// Package versioncmp 版本比较与区间判定（移植自 scanner/version_cmp.py）。
//
// 区间语法：
//
//	">=8.3,<8.3.7"         多条件逗号分隔，全部满足才命中
//	">=2.0-beta9,<2.15.0"  支持 SemVer / PEP440 预发布与 Go 伪版本边界
//	"<=2.4.1" / ">1.0" / "=3.2" / "!=1.9"
//	"*"                    任意版本
package versioncmp

import (
	"math"
	"regexp"
	"strings"
)

// 预发布/后发布标签优先级：数值越小越早，0 表示正式版。
const (
	prePseudo    = -6 // Go 伪版本（v0.0.0-YYYYMMDDHHMMSS-hash / vX.Y.Z-0.YYYYMMDDHHMMSS-hash）
	preDev       = -5 // dev
	preAlpha     = -4 // alpha / a
	preBeta      = -3 // beta / b
	preMilestone = -2 // m / milestone / pre / preview / snapshot / canary / nightly
	preRC        = -1 // rc / cr
	preNone      = 0  // 正式版（或非预发布平台后缀如 7-jre）
	prePost      = 1  // PEP440 post
)

type preInfo struct {
	kind     int
	nums     []int
	pseudoTS string
	valid    bool // 是否识别为合法预发布/伪版本标签
}

type parsedVersion struct {
	core  []int
	pre   preInfo
	valid bool // 是否为合法可比版本形态（versionLike 依据）
}

var (
	goPseudoRe = regexp.MustCompile(`^(?:(?:[a-z0-9.]+\.)?0\.)?(\d{14})-[0-9a-f]{12,}$`)
	preTagRe   = regexp.MustCompile(`^(dev|alpha|a|beta|b|milestone|m|preview|pre|snapshot|canary|nightly|rc|cr|post)(?:[._-]?(\d+(?:\.\d+)*))?$`)
)

// Parse 版本字符串 → 数字核心段切片（不含预发布/构建后缀）。
//
// 段数不设上限（BUG-007）：Windows 补丁号 10.0.19041.1234、Java/Oracle
// 方案号等是 4 段版本，旧实现只取前 3 段会把「4 段补丁号」与「3 段基版本」
// 判为相等，进而把不在受影响区间的目标误报成 confirmed。
func Parse(v string) []int {
	pv := parseFull(v)
	return pv.core
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parsePreTag(suffix string, sep byte, hasDotInCore bool) preInfo {
	if suffix == "" {
		return preInfo{}
	}
	if sep == '-' {
		if m := goPseudoRe.FindStringSubmatch(suffix); m != nil {
			return preInfo{kind: prePseudo, pseudoTS: m[1], valid: true}
		}
	}
	m := preTagRe.FindStringSubmatch(suffix)
	if m == nil {
		return preInfo{}
	}
	tag := m[1]
	// 无分隔符的单字母缩写（如 1a2）要求核心至少含点号（如 1.2a1），
	// 防止短 commit hash 被误认成 PEP440 预发布版本。
	if sep == 0 && len(tag) == 1 && !hasDotInCore {
		return preInfo{}
	}
	var kind int
	switch tag {
	case "dev":
		kind = preDev
	case "alpha", "a":
		kind = preAlpha
	case "beta", "b":
		kind = preBeta
	case "milestone", "m", "preview", "pre", "snapshot", "canary", "nightly":
		kind = preMilestone
	case "rc", "cr":
		kind = preRC
	case "post":
		kind = prePost
	default:
		return preInfo{}
	}
	var nums []int
	if m[2] != "" {
		for _, seg := range strings.Split(m[2], ".") {
			nums = append(nums, parseSeg(seg))
		}
	}
	return preInfo{kind: kind, nums: nums, valid: true}
}

// parseFull 解析版本核心数字段 + 可选预发布/伪版本信息，并判定是否满足
// 可比较版本形态（versionLike）。
func parseFull(v string) parsedVersion {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i] // SemVer build metadata（含 Go +incompatible）不影响版本序
	}
	if s == "" {
		return parsedVersion{core: []int{0}, valid: false}
	}

	var coreStr, suffix string
	var sep byte
	if i := strings.IndexAny(s, "-_"); i >= 0 {
		coreStr = s[:i]
		sep = s[i]
		suffix = s[i+1:]
	} else {
		segs := strings.Split(s, ".")
		splitAt := -1
		for idx, seg := range segs {
			if !isAllDigits(seg) {
				splitAt = idx
				break
			}
		}
		if splitAt < 0 {
			coreStr = s
		} else {
			seg := segs[splitAt]
			d := 0
			for d < len(seg) && seg[d] >= '0' && seg[d] <= '9' {
				d++
			}
			if d > 0 {
				// PEP440 紧凑形态（如 2.0.0rc1 / 1.2.3a1）：段内前导数字归核心，尾部归后缀
				coreParts := append(append([]string(nil), segs[:splitAt]...), seg[:d])
				coreStr = strings.Join(coreParts, ".")
				tail := seg[d:]
				if splitAt+1 < len(segs) {
					tail += "." + strings.Join(segs[splitAt+1:], ".")
				}
				suffix = tail
			} else {
				// 点号分隔后缀（如 1.2.3.dev0 / 1.2.3.post1 / 8.2.5.release）
				coreStr = strings.Join(segs[:splitAt], ".")
				sep = '.'
				suffix = strings.Join(segs[splitAt:], ".")
			}
		}
	}

	if coreStr == "" {
		segs := strings.Split(s, ".")
		core := make([]int, len(segs))
		for i, seg := range segs {
			core[i] = parseSeg(seg)
		}
		return parsedVersion{core: core, valid: false}
	}

	coreSegs := strings.Split(coreStr, ".")
	core := make([]int, len(coreSegs))
	coreValid := true
	for i, seg := range coreSegs {
		if !isAllDigits(seg) {
			coreValid = false
		}
		core[i] = parseSeg(seg)
	}
	if suffix == "" {
		return parsedVersion{core: core, valid: coreValid}
	}
	pre := parsePreTag(suffix, sep, len(coreSegs) > 1)
	return parsedVersion{
		core:  core,
		pre:   pre,
		valid: coreValid && pre.valid,
	}
}

// parseSeg 取段内前导数字并转 int。
//
// C-15：溢出保护。原实现无长度上限，段 >19 位时 n*10 会回绕成负数或
// 意外小值，Cmp 给出与语义相反的结论（实测 "1.9223372036854775808" 被
// 解析成负值 → 判为 < 1.9）。这里在溢出方向**饱和到 math.MaxInt**：
// 超长数字段一律视为"非常大"，保持比较方向正确（仍不做零补齐）。
func parseSeg(seg string) int {
	n := 0
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c < '0' || c > '9' {
			break
		}
		d := int(c - '0')
		if n > (math.MaxInt-d)/10 {
			return math.MaxInt // 溢出：饱和（方向正确优先于精确值）
		}
		n = n*10 + d
	}
	return n
}

// Cmp a<b 返回 -1，相等 0，a>b 返回 1（逐段比较，与 Python 元组比较一致：
// 公共前缀相等时短者为小，即 4.17.3.0 > 4.17.3、1.2.3.4 > 1.2.3；
// 核心段相等时按预发布顺序 alpha < beta < rc < 正式版 < post 比较，
// Go 伪版本按 14 位时间戳比较）。
//
// 不做零补齐——这是 BUG-007 验收表的直接要求（docs/bug清单-5.1.0.md
// BUG-007）：`1.2.3.4 <=1.2.3`、`10.0.19041.1234 <=10.0.19041`、
// `4.17.3.0 <=4.17.3` 期望均 false（不误报 confirmed）；若改成零补齐，
// 4.17.3.0 会与 4.17.3 判等 → `<=` 成立 → 与验收表相反。前缀语义下
// 多出的段一律视为「更晚」，宁可漏报受影响（少报）也不误报 confirmed。
func Cmp(a, b string) int {
	pa, pb := parseFull(a), parseFull(b)
	for i := 0; i < len(pa.core) && i < len(pb.core); i++ {
		if pa.core[i] < pb.core[i] {
			return -1
		}
		if pa.core[i] > pb.core[i] {
			return 1
		}
	}
	switch {
	case len(pa.core) < len(pb.core):
		return -1
	case len(pa.core) > len(pb.core):
		return 1
	}
	return cmpPre(pa.pre, pb.pre)
}

func cmpPre(a, b preInfo) int {
	if a.kind < b.kind {
		return -1
	}
	if a.kind > b.kind {
		return 1
	}
	if a.kind == prePseudo {
		return strings.Compare(a.pseudoTS, b.pseudoTS)
	}
	if a.kind == preNone {
		return 0
	}
	for i := 0; i < len(a.nums) && i < len(b.nums); i++ {
		if a.nums[i] < b.nums[i] {
			return -1
		}
		if a.nums[i] > b.nums[i] {
			return 1
		}
	}
	switch {
	case len(a.nums) < len(b.nums):
		return -1
	case len(a.nums) > len(b.nums):
		return 1
	}
	return 0
}

// versionLike 判断区间值是否为可比较的版本号形态：纯数字核心段，可选合法
// SemVer/PEP440 预发布后缀或 Go 伪版本。commit hash（如 14c49408…）或
// 任意非预发布字母段（如 8.2.5.RELEASE）仍判不可比（宁少报）。
func versionLike(val string) bool {
	val = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(val)), "v")
	if val == "" {
		return false
	}
	return parseFull(val).valid
}

// VersionIn version 是否命中 affected 区间串；空区间 = 不判定（false）。
func VersionIn(version, affected string) bool {
	if version == "" || affected == "" {
		return false
	}
	if strings.TrimSpace(affected) == "*" {
		return true
	}
	version = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(version)), "v")
	for _, cond := range strings.Split(affected, ",") {
		cond = strings.TrimSpace(cond)
		if cond == "" || cond == "*" {
			continue
		}
		op, val := "=", cond
		for _, cand := range []string{">=", "<=", "!=", ">", "<", "="} {
			if strings.HasPrefix(cond, cand) {
				op, val = cand, strings.TrimPrefix(cond, cand)
				break
			}
		}
		val = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(val)), "v")
		if !versionLike(val) {
			return false // hash/非版本段：不可比即不命中（宁少报）
		}
		c := Cmp(version, val)
		ok := map[string]bool{
			"=": c == 0, "!=": c != 0, ">=": c >= 0,
			"<=": c <= 0, ">": c > 0, "<": c < 0,
		}[op]
		if !ok {
			return false
		}
	}
	return true
}

var yearRe = regexp.MustCompile(`^(19|20)\d{2}$`)

// ExtractVersion 从包含 keyword 的文本行提取版本号（首个可信版本或空）。
// 纯 4 位年份（如 2026）视为行号/日期误判跳过。
func ExtractVersion(text, keyword string) string {
	if text == "" || keyword == "" {
		return ""
	}
	kw := strings.ToLower(keyword)
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(strings.ToLower(line), kw) {
			continue
		}
		for _, loc := range verRe.FindAllStringIndex(line, -1) {
			v := line[loc[0]:loc[1]]
			pre := strings.SplitN(strings.SplitN(v, "+", 2)[0], "-", 2)[0]
			head := strings.Split(pre, ".")[0]
			// 纯年份（2026）与无点长数字（20260401/工单号）都是误判样式
			if yearRe.MatchString(head) && !strings.Contains(pre, ".") {
				continue
			}
			if !strings.Contains(pre, ".") && len(pre) > 5 {
				continue
			}
			return v
		}
	}
	return ""
}

var verRe = regexp.MustCompile(`\d{1,5}(?:\.\d{1,5}){1,3}`)

// 注：CVSS 分数的一位小数取整按 CVSS 3.1 规范是 Roundup（向上取整），
// 实现见 intel.roundup1（internal/intel/cvss.go）。本包曾导出一个用
// math.Round 的 Round1（语义错误且全仓无调用方），BUG-026 已删除；
// 需要 CVSS 取整的消费方请走 intel 的规范实现，勿在本包重新引入。
