package versioncmp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCmp(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"6.4.2", "6.4.2", 0},
		{"6.4.2", "6.4.3", -1},
		{"6.4.3", "6.4.2", 1},
		{"8.3", "8.3.7", -1}, // 短版本：公共前缀下短者为小（8.3 < 8.3.7）
		{"14.2.25", "14.1.1", 1},
		{"10", "9.5", 1},
		{"7-jre", "7", 0}, // 后缀忽略
	}
	for _, c := range cases {
		if got := Cmp(c.a, c.b); got != c.want {
			t.Errorf("Cmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVersionIn(t *testing.T) {
	cases := []struct {
		version, affected string
		want              bool
	}{
		{"6.4.2", "<14.2.25", true},
		{"15.1", "<14.2.25", false},
		{"8.3.6", ">=8.3,<8.3.7", true},
		{"8.3.8", ">=8.3,<8.3.7", false},
		{"6.4.2", "*", true},
		{"6.4.2", "", false},
		{"2.4.1", "<=2.4.1", true},
		{"1.9.2", "!=1.9", true}, // 不等于 1.9 即在范围内
	}
	for _, c := range cases {
		if got := VersionIn(c.version, c.affected); got != c.want {
			t.Errorf("VersionIn(%q, %q) = %v, want %v", c.version, c.affected, got, c.want)
		}
	}
}

func TestExtractVersion(t *testing.T) {
	cases := []struct {
		text, keyword, want string
	}{
		{"WordPress 6.4.2 Version 6.4.2", "version", "6.4.2"},
		{"generator content=Hexo 4.2.0", "hexo", "4.2.0"},
		{"Powered by xxCMS 管理后台", "xxcms", ""},
		{"release 2026.04 notes", "release", "2026.04"}, // 带点是合法版本
		{"build 20260401", "build", ""},                 // 无点长数字 = 工单号跳过
		{"", "version", ""},
	}
	for _, c := range cases {
		if got := ExtractVersion(c.text, c.keyword); got != c.want {
			t.Errorf("ExtractVersion(%q, %q) = %q, want %q", c.text, c.keyword, got, c.want)
		}
	}
}

// B8 回归断言：commit hash 段不可比，不得产生虚假 confirmed。
func TestVersionInHashSegmentNotComparable(t *testing.T) {
	cases := []struct {
		version, affected string
		want              bool
	}{
		{"8.2.5", "<=14c494085e9259d7f186814cc04b28f5d2487359", false},
		{"8.2.5", ">=8.2.0,<8.2.7", true},
		{"8.2.5", "<=8.2.7", true},
		{"8.2.5", "<=8.2.5.RELEASE", false}, // 含字母段：宁少报
		{"8.2.5", ">=c798c0e", false},
	}
	for _, c := range cases {
		if got := VersionIn(c.version, c.affected); got != c.want {
			t.Errorf("VersionIn(%q, %q) = %v; want %v", c.version, c.affected, got, c.want)
		}
	}
}

// TestCmpSegmentCount BUG-007 回归：4 段版本号不得被截断成 3 段后判等。
// 逐段比较、公共前缀相等时短者为小（Python 元组语义）。
func TestCmpSegmentCount(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.3.4", "1.2.3", 1},
		{"1.2.3", "1.2.3.4", -1},
		{"1.2.3.0", "1.2.3", 1}, // 不零补齐：多一段即更晚
		{"10.0.19041.1234", "10.0.19041", 1},
		{"4.17.3.0", "4.17.3", 1},
		{"v10.0.19041.1234", "10.0.19041.1234", 0},
		{"6.4.2", "6.4.2", 0},
		{"8.3", "8.3.7", -1},
	}
	for _, c := range cases {
		if got := Cmp(c.a, c.b); got != c.want {
			t.Errorf("Cmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestVersionInFourSegment BUG-007 验收：4 段补丁号在「受影响区间」判定中
// 不得再被误判为受影响（误报 confirmed 是产品最忌讳的错误类型）。
func TestVersionInFourSegment(t *testing.T) {
	cases := []struct {
		version, affected string
		want              bool
	}{
		{"1.2.3.4", "<=1.2.3", false},
		{"10.0.19041.1234", "<=10.0.19041", false},
		{"4.17.3.0", "<=4.17.3", false},
		{"10.0.19041.1234", ">=10.0.19041", true},
		{"1.2.3.4", ">=1.2.3", true},
		{"1.2.3.4", ">1.2.3", true},
		// 4 段基版本 + 4 段区间：正常逐段比较
		{"10.0.19041.1234", ">=10.0.19041.1000,<10.0.19041.2000", true},
		{"10.0.19041.987", ">=10.0.19041.1000,<10.0.19041.2000", false},
		{"10.0.19041", ">=10.0.19041.1000,<10.0.19041.2000", false}, // 3 段短于 4 段下界
		// 短版本 vs 长短不一的上界：公共前缀下短者更小
		{"8.3", ">=8.3,<8.3.7", true},
	}
	for _, c := range cases {
		if got := VersionIn(c.version, c.affected); got != c.want {
			t.Errorf("VersionIn(%q, %q) = %v; want %v", c.version, c.affected, got, c.want)
		}
	}
}

// TestParseOverflowSaturates C-15 回归：超长数字段不得因 int 溢出回绕成负值、
// 给出与语义相反的 Cmp 结论（intel 的 affected 数据来自远程情报，无长度约束）。
func TestParseOverflowSaturates(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// 20 位段在旧实现里回绕成负数 → 被误判为小于 1.9
		{"1.9223372036854775808", "1.9", 1},
		{"1.99999999999999999999", "1.2", 1},
		{"3.18446744073709551616", "3.0", 1},
		{"1.18446744073709551616", "1.2", 1},
		// 长 0 段不溢出为垃圾值（段值仍为 0；按既有"多一段即更晚"语义 1.0… > 1）
		{"1.000000000000000000000000000000", "1", 1},
	}
	for _, c := range cases {
		if got := Cmp(c.a, c.b); got != c.want {
			t.Errorf("Cmp(%q, %q) = %d, want %d（段溢出应朝更大饱和）", c.a, c.b, got, c.want)
		}
	}
	// 长 0 段必须解析为 0（而不是溢出回绕的随机数）
	if segs := Parse("1.000000000000000000000000000000"); len(segs) != 2 || segs[1] != 0 {
		t.Fatalf("长 0 段应解析为 0: %v", segs)
	}
	// 超长段不得解析出负值
	for _, seg := range Parse("1.9223372036854775808") {
		if seg < 0 {
			t.Fatalf("Parse 出现负段（整数溢出）: %v", Parse("1.9223372036854775808"))
		}
	}
	// 区间判定：受影响上界为 1.9 时，超长段版本不应被判受影响
	if VersionIn("1.9223372036854775808", "<=1.9") {
		t.Error("超长段版本不应 <=1.9（溢出回绕会导致虚假 confirmed）")
	}
}

// TestPrereleaseAndPseudoVersions SemVer/PEP440 预发布排序、Go 伪版本时间戳、
// 以及带 v 前缀/空格的区间边界回归。
func TestPrereleaseAndPseudoVersions(t *testing.T) {
	cmpCases := []struct {
		a, b string
		want int
	}{
		{"1.2.3-alpha.1", "1.2.3-beta.1", -1},
		{"1.2.3-beta.1", "1.2.3-rc.1", -1},
		{"1.2.3-rc.1", "1.2.3", -1},
		{"1.2.3", "1.2.3-rc.1", 1},
		{"2.0-beta8", "2.0-beta9", -1},
		{"2.0-beta10", "2.0-beta9", 1},
		{"2.0-beta9", "2.14.1", -1},
		{"2.0.0a1", "2.0.0b1", -1},
		{"2.0.0b1", "2.0.0rc1", -1},
		{"2.0.0rc1", "2.0.0", -1},
		{"2.0.0", "2.0.0.post1", -1},
		{"2.0.0.dev0", "2.0.0a1", -1},
		{"v0.0.0-20230101120000-abcdef123456", "v0.0.0-20240101120000-123456abcdef", -1},
		{"v0.0.0-20260101120000-abcdef123456", "v0.0.0-20240101120000-123456abcdef", 1},
		{"v1.2.4-0.20230101120000-abcdef123456", "v1.2.4", -1},
		{"v1.2.4-0.20230101120000-abcdef123456", "v1.2.3", 1},
		{"1.2.3+incompatible", "1.2.3", 0},
	}
	for _, c := range cmpCases {
		if got := Cmp(c.a, c.b); got != c.want {
			t.Errorf("Cmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}

	inCases := []struct {
		version, affected string
		want              bool
	}{
		{"1.2.3-rc.1", "<1.2.3", true},
		{"1.2.3-alpha.1", ">=1.2.3-alpha,<1.2.3", true},
		{"1.2.3", ">=1.2.3-alpha,<1.2.3", false},
		{"2.14.1", ">=2.0-beta9,<2.15.0", true},
		{"2.0-beta9", ">=2.0-beta9,<2.15.0", true},
		{"2.0-beta8", ">=2.0-beta9,<2.15.0", false},
		{"2.15.0", ">=2.0-beta9,<2.15.0", false},
		{"1.2.0", ">= v1.0.0, < v1.5.0", true},
		{"v0.0.0-20230601000000-abcdef123456", "<0.0.0-20240101000000-000000000000", true},
		{"v0.0.0-20260101000000-abcdef123456", "<0.0.0-20240101000000-000000000000", false},
		// 仍拒绝短 hex 误判
		{"1.2.0", "<=1a2", false},
	}
	for _, c := range inCases {
		if got := VersionIn(c.version, c.affected); got != c.want {
			t.Errorf("VersionIn(%q, %q) = %v, want %v", c.version, c.affected, got, c.want)
		}
	}
}

// TestAffectedRangesJSONAllValid 遍历仓库 data/affected_ranges.json 全部记录，
// 确认每条 affected 边界均可被 versionLike 解析，并验证 Log4j 2.14.1 命中
// CVE-2021-44228、2.15.0 不命中。
func TestAffectedRangesJSONAllValid(t *testing.T) {
	p := filepath.Join("..", "..", "data", "affected_ranges.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("affected_ranges.json 不可用: %v", err)
	}
	var ranges map[string][]struct {
		CVE      string `json:"cve"`
		Affected string `json:"affected"`
		Title    string `json:"title"`
	}
	if err := json.Unmarshal(raw, &ranges); err != nil {
		t.Fatalf("解析 affected_ranges.json 失败: %v", err)
	}
	var log4jRange string
	for tech, entries := range ranges {
		for _, r := range entries {
			if r.Affected == "" {
				t.Errorf("%s %s affected 为空", tech, r.CVE)
				continue
			}
			for _, cond := range strings.Split(r.Affected, ",") {
				cond = strings.TrimSpace(cond)
				if cond == "" || cond == "*" {
					continue
				}
				val := cond
				for _, op := range []string{">=", "<=", "!=", ">", "<", "="} {
					if strings.HasPrefix(cond, op) {
						val = strings.TrimPrefix(cond, op)
						break
					}
				}
				if !versionLike(val) {
					t.Errorf("%s %s 区间条件 %q 不满足 versionLike（会导致永久失明）", tech, r.CVE, cond)
				}
			}
			if tech == "log4j" && r.CVE == "CVE-2021-44228" {
				log4jRange = r.Affected
			}
		}
	}
	if log4jRange == "" {
		t.Fatal("data/affected_ranges.json 缺少 log4j CVE-2021-44228")
	}
	if !VersionIn("2.14.1", log4jRange) {
		t.Errorf("Log4j 2.14.1 应命中 CVE-2021-44228 (%q)", log4jRange)
	}
	if VersionIn("2.15.0", log4jRange) {
		t.Errorf("Log4j 2.15.0 不应命中 CVE-2021-44228 (%q)", log4jRange)
	}
}

// TestTechCPEJSONSanity 校验 data/go/tech_cpe.json：count 与条目数一致，
// 且不得再出现 "AWS Certificate Manager" 错配为 awstats 等明显污染映射。
func TestTechCPEJSONSanity(t *testing.T) {
	p := filepath.Join("..", "..", "data", "go", "tech_cpe.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Skipf("tech_cpe.json 不可用: %v", err)
	}
	var doc struct {
		Count int               `json:"count"`
		CPE   map[string]string `json:"cpe"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("解析 tech_cpe.json 失败: %v", err)
	}
	if doc.Count != len(doc.CPE) {
		t.Errorf("tech_cpe.json count=%d 与实际条目数 %d 不一致", doc.Count, len(doc.CPE))
	}
	if cpe, ok := doc.CPE["AWS Certificate Manager"]; ok {
		t.Errorf("AWS Certificate Manager 不应存在错误 CPE 映射: %s", cpe)
	}
	for tech, cpe := range doc.CPE {
		parts := strings.Split(cpe, ":")
		if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" {
			t.Errorf("tech %q 的 CPE 格式非法: %q", tech, cpe)
		}
		lowTech := strings.ToLower(tech)
		if strings.Contains(lowTech, "aws") && !strings.Contains(lowTech, "awstats") && strings.Contains(strings.ToLower(cpe), "awstats") {
			t.Errorf("检测到 AWS→AWStats 前缀错配: %q => %q", tech, cpe)
		}
	}
}
