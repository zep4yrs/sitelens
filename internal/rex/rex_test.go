package rex

import (
	"strings"
	"testing"
	"time"
)

// must 建立用例公共入口：编译失败即测试失败。
func must(t *testing.T, expr string) *Regexp {
	t.Helper()
	re, err := Compile(expr)
	if err != nil {
		t.Fatalf("Compile(%q): %v", expr, err)
	}
	return re
}

func TestLiteralsAndClasses(t *testing.T) {
	cases := []struct {
		expr, s string
		want    bool
	}{
		{`abc`, "xxabcyy", true},
		{`abc`, "ab", false},
		{`^abc$`, "abc", true},
		{`^abc$`, "xabc", false},
		{`a\.c`, "a.c", true},
		{`a\.c`, "abc", false},
		{`a.c`, "abc", true},
		{`a.c`, "a\nc", false}, // 默认点号不匹配换行
		{`(?s)a.c`, "a\nc", true},
		{`[a-z]+`, "ABC123def", true},
		{`^[a-z]+$`, "ABC", false},
		{`[^a-z]`, "abc", false},
		{`[^a-z]`, "abc1", true},
		{`[\d]{2,4}`, "a1234", true},
		{`^\D+$`, "abc", true},
		{`^\D+$`, "abc1", false},
		{`[\w.,_-]+\*`, "ab.c,d_*", true},
		{`\x41B`, "AB", true},
		{`\x{41}B`, "AB", true},
		{`[\x20-\x7e]+`, "abc def", true},
		{`a\sb`, "a\tb", true},
		{`^[\x00-\x04]\x00\x00`, "\x01\x00\x00x", true},
		{`a|b|c`, "zzb", true},
		{`^(a|b)+$`, "abab", true},
		{`^(a|b)+$`, "abc", false},
		{`(foo|bar)baz`, "xxbarbaz", true},
		{`x{3}`, "xx", false},
		{`x{3}`, "xxx", true},
		{`a{2,}b`, "aaaab", true},
		{`a{2,3}`, "aaaa", true},
		{`^a{899,1536}$`, strings.Repeat("a", 1000), true},
		{`^a{899,1536}$`, strings.Repeat("a", 100), false},
		{`a+?b`, "aaab", true},
		{`<.+?>`, "<a><b>", true},
		{`a{`, "a{", true}, // 非法 {} 按字面量
		{`\bword\b`, "a word here", true},
		{`\bword\b`, "sword", false},
		{`(?i)ABC`, "abc", true},
		// C2-07 修复：分组 flag 只作用于组内（PCRE/RE2 语义）。原断言把
		// 「(?i:…) 的 i 外泄到组后」当成了正确行为，修复后组后的 x 区分
		// 大小写，故 abcX / ABCX 不再命中；组内命中见下一行。
		{`(?i:[A-Z]+)x`, "abcX", false},
		{`(?i:ABC)x`, "ABCX", false},
		{`(?i:ABC)x`, "ABCx", true},
		{`(?i)AB(?-i)CD`, "abcd", false},
		{`(?i)AB(?-i)CD`, "abCD", true},
		{`(?m)^line$`, "x\nline\ny", true},
		{`^line$`, "x\nline\ny", false}, // 非 multiline：文本锚点
		{`\Z`, "abc", true},
		{`abc\Z`, "abc", true},
		{`[\]]`, "]", true},
		{`[a-]`, "-", true},
		{`[]a]`, "]", true}, // PCRE/RE2 规则：首位 ']' 为字面量
		{`[]a]`, "a", true},
		{`[^]]`, "a", true},
		{`[^]]`, "]", false},
		{`[][\w._ ]+`, "][ab ", true},
	}
	for _, c := range cases {
		re, err := Compile(c.expr)
		if err != nil {
			t.Errorf("Compile(%q): %v", c.expr, err)
			continue
		}
		if got := re.MatchString(c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.expr, c.s, got, c.want)
		}
	}
}

func TestLookaround(t *testing.T) {
	cases := []struct {
		expr, s string
		want    bool
	}{
		// 前向否定环视（数据主力：671 条）
		{`220-(?!FileZilla).*`, "220-Welcome", true},
		{`220-(?!FileZilla).*`, "220-FileZilla", false},
		{`foo(?!bar)`, "foobar", false},
		{`foo(?!bar)`, "foobaz", true},
		{`Version (?!9\.)`, "Version 8.1", true},
		// 前向肯定环视
		{`foo(?=bar)`, "foobar", true},
		{`foo(?=bar)`, "foobaz", false},
		{`\d+(?=px)`, "12px", true},
		// 后向环视（数据中 2 条）
		{`(?<=.)IOS`, "CIOS", true},
		{`(?<=.)IOS`, "IOS", false},
		{`(?<=ab)c`, "abc", true},
		{`(?<!a)b`, "cb", true},
		{`(?<!a)b`, "ab", false},
	}
	for _, c := range cases {
		re := must(t, c.expr)
		if got := re.MatchString(c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.expr, c.s, got, c.want)
		}
	}
}

func TestBackref(t *testing.T) {
	re := must(t, `(..)\x00\x00\1`)
	if !re.MatchString("AB\x00\x00AB\n") {
		t.Fatalf("backref 基本匹配失败")
	}
	if re.MatchString("AB\x00\x00XY") {
		t.Fatalf("backref 不应匹配不同内容")
	}
	re2 := must(t, `(\w+) \1`)
	if !re2.MatchString("hello hello") {
		t.Fatalf("词重复 backref 失败")
	}
	if re2.MatchString("hello world") {
		t.Fatalf("词重复 backref 误报")
	}
	// 未参与匹配的组按空串
	re3 := must(t, `(x)?y\1z`)
	if !re3.MatchString("yz") {
		t.Fatalf("未捕获组 backref 应按空串")
	}
	// 大小写折叠
	re4 := must(t, `(?i)(ab)\1`)
	if !re4.MatchString("abAB") {
		t.Fatalf("fold backref 失败")
	}
	// 前向引用拒绝
	if _, err := Compile(`\1(x)`); err == nil {
		t.Fatalf("前向引用应报错")
	}
}

func TestSubmatch(t *testing.T) {
	re := must(t, `SSH-([\d.]+)-OpenSSH`)
	m := re.FindStringSubmatch("SSH-2.0-OpenSSH_8.9")
	if m == nil || m[1] != "2.0" {
		t.Fatalf("submatch = %v, want [SSH-2.0 2.0]", m)
	}
	re2 := must(t, `(a)(b)?c`)
	m2 := re2.FindStringSubmatch("ac")
	if m2 == nil || m2[1] != "a" || m2[2] != "" {
		t.Fatalf("未参与组应为空串: %v", m2)
	}
	if got := must(t, `\d+`).FindString("ab123cd"); got != "123" {
		t.Fatalf("FindString = %q", got)
	}
	// 左最先
	if got := must(t, `a`).FindString("xxaxa"); got != "a" {
		t.Fatalf("左最先失败")
	}
}

// TestBudgetSharedAcrossStarts BUG-027 回归：步数预算按一次匹配调用
// 共享，不再按每个起始位置重置。默认预算下同一输入照常命中（正常
// 路径零回归）；预算收紧到 100 后，累计步数在命中起点之前耗尽，
// 必须整体放弃——这正是「总开销 ≤ Budget」的实现语义（旧实现每起点
// 重置预算，会在第 12 个起点命中；共享预算会发生在这一位置之前）。
func TestBudgetSharedAcrossStarts(t *testing.T) {
	const pattern = `a{5,8}b`
	s := strings.Repeat("a", 20) + "b"

	// 默认预算：晚起点命中不受影响（正常路径不得回归）
	re := must(t, pattern)
	if re.Budget != defaultBudget {
		t.Fatalf("默认预算 = %d, 期望 %d", re.Budget, defaultBudget)
	}
	if !re.MatchString(s) {
		t.Fatal("默认预算下应命中第 12 个起点（正常路径回归）")
	}

	// 收紧预算：逐起点重置的实现（每起点 100 步）仍会在起点 12 命中；
	// 共享预算实现累计超限后整体放弃 → 不命中。断言这是有界放弃而非
	// 误报：MatchString 只给存在性，不得凭空命中。
	re2 := must(t, pattern)
	re2.Budget = 100
	if re2.MatchString(s) {
		t.Fatal("预算共享后累计步数超限应整体放弃（每起点重置的旧实现会命中）")
	}

	// 预算耗尽后仍需能正常匹配「近起点」输入（放弃的是本次查找，
	// 不是把正则标记为失效）。
	if !re2.MatchString("aaaaab") {
		t.Fatal("短输入在预算内应正常命中")
	}
}

func TestBudgetBounded(t *testing.T) {
	// 灾难性回溯形态：预算内必须有界退出，不挂死
	re := must(t, `(a+)+b`)
	re.Budget = 100000
	done := make(chan bool, 1)
	go func() {
		start := time.Now()
		ok := re.MatchString(strings.Repeat("a", 60) + "X")
		if ok {
			t.Error("不应匹配")
		}
		done <- time.Since(start) < 5*time.Second
	}()
	select {
	case ok := <-done:
		if !ok {
			t.Fatal("预算未能有界退出")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("灾难性回溯未受预算约束")
	}
	if !reMatchExhausted(re, strings.Repeat("a", 60)+"X") {
		t.Fatal("预算耗尽应置 exhausted 标记")
	}
}

// TestNegativeLookaroundBudgetExhaustedNoFP 预算耗尽在负向前瞻/后瞻中绝不能
// 反转为匹配成功（违反「预算耗尽只会漏报，绝不产生误报」安全不变量）。
func TestNegativeLookaroundBudgetExhaustedNoFP(t *testing.T) {
	// 末尾负向前瞻内的灾难性回溯触发预算耗尽：必须返回 false 而非 true。
	re := must(t, `^prefix(?!((a+)+b))`)
	re.Budget = 200
	s := "prefix" + strings.Repeat("a", 30) + "X"
	if re.MatchString(s) {
		t.Fatal("负向前瞻内预算耗尽被误判为匹配成功（FP）")
	}
	// 正常预算内（无耗尽）仍应按负向前瞻语义命中。
	re2 := must(t, `^prefix(?!forbidden)`)
	if !re2.MatchString("prefix_ok") {
		t.Fatal("正常负向前瞻应命中")
	}
	if re2.MatchString("prefixforbidden") {
		t.Fatal("正常负向前瞻不应命中被排除后缀")
	}
}

// TestBoundedLazyQuantifiers 有界惰性量词（?? / {n,m}? / {n}?）在达到
// count == n.max 时必须正常尝试收口，不能永远不匹配最大重复次数。
func TestBoundedLazyQuantifiers(t *testing.T) {
	cases := []struct {
		expr, s string
		want    bool
		match   string
	}{
		{`^a??b$`, "b", true, "b"},
		{`^a??b$`, "ab", true, "ab"},
		{`^a??b$`, "aab", false, ""},
		{`^a{2}?$`, "aa", true, "aa"},
		{`^a{2}?$`, "a", false, ""},
		{`^.{1,5}?x$`, "12345x", true, "12345x"},
		{`^.{1,5}?x$`, "1x", true, "1x"},
		{`^.{1,5}?x$`, "123456x", false, ""},
		{`\w{1,3}?$`, "abc", true, "abc"},
	}
	for _, c := range cases {
		re := must(t, c.expr)
		got := re.MatchString(c.s)
		if got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.expr, c.s, got, c.want)
			continue
		}
		if c.want {
			if txt := re.FindString(c.s); txt != c.match {
				t.Errorf("FindString(%q, %q) = %q, want %q", c.expr, c.s, txt, c.match)
			}
		}
	}
}

// TestFoldedNegatedClass (?i) 下的否定字符类 [^a-z] / [^a] 必须先展开大小写
// 再取反，不能把被排除字母重新加回位图导致语义完全反转。
func TestFoldedNegatedClass(t *testing.T) {
	cases := []struct {
		expr, s string
		want    bool
	}{
		{`^(?i)[^a]$`, "a", false},
		{`^(?i)[^a]$`, "A", false},
		{`^(?i)[^a]$`, "b", true},
		{`^(?i)[^a-z]+$`, "123!@#", true},
		{`^(?i)[^a-z]+$`, "abc", false},
		{`^(?i)[^a-z]+$`, "ABC", false},
		{`^(?i)[^A-Z]+$`, "abc", false},
		{`^(?i)[a]$`, "A", true},
	}
	for _, c := range cases {
		re := must(t, c.expr)
		if got := re.MatchString(c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.expr, c.s, got, c.want)
		}
	}
}

// TestCapturingGroupFlagScopeAndAnchored 捕获组内 (?i) 不得外泄到组外；
// 前导标志组 (?i)^ / (?s)^ 仍应识别为 anchored。
func TestCapturingGroupFlagScopeAndAnchored(t *testing.T) {
	re := must(t, `((?i)foo)bar`)
	if !re.MatchString("FOObar") {
		t.Fatal("捕获组内 (?i) 应对 foo 生效")
	}
	if re.MatchString("fooBAR") {
		t.Fatal("捕获组内 (?i) 不得外泄到组外 bar")
	}
	re2 := must(t, `(?i)^hello`)
	if !re2.anchored {
		t.Fatal("(?i)^hello 应设置 anchored=true")
	}
	if !re2.MatchString("HELLO world") || re2.MatchString("xHELLO") {
		t.Fatal("(?i)^hello 锚定语义异常")
	}
}

func reMatchExhausted(re *Regexp, s string) bool {
	m := &matcher{s: s, budget: re.Budget}
	m.caps = make([]int, 2*(re.ncap+1))
	for i := range m.caps {
		m.caps[i] = -1
	}
	m.match(re.root, 0, func(int) bool { return true })
	return m.exhausted
}

func TestEmptyLoopTerminates(t *testing.T) {
	cases := []struct {
		expr, s string
		want    bool
	}{
		{`(a|)*b`, "aaab", true},
		{`(a|)*b`, "b", true},
		{`(a?)*b`, "aaab", true},
		{`(?:x?){3}y`, "y", true},
		{`(a|){4,}`, "", true},   // 空迭代补足下限
		{`(a|){4,}`, "a", true},  // 一次实迭代+空迭代
		{`(a|){4,}b`, "b", true}, // 空迭代补足下限后收口
		{`(|a)*b`, "b", true},
		{`(|a)*b`, "aab", true},
	}
	for _, c := range cases {
		re := must(t, c.expr)
		re.Budget = 50000
		if got := re.MatchString(c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.expr, c.s, got, c.want)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	bad := []string{
		`(`,           // 未闭合组
		`)`,           // 多余右括号
		`[`,           // 未闭合类
		`[]`,          // 空类
		`a**`,         // 嵌套量词
		`a*+`,         // 占有量词
		`(?>a)b`,      // 原子组
		`(?P<n>a)`,    // 命名组
		`(?!`,         // 未闭合环视
		`a\q`,         // 未知转义
		`\x4`,         // 半个十六进制
		`[\d-z]`,      // 类别缩写作范围端点
		`[[:alpha:]]`, // POSIX 类
		`a{200000}`,   // 超上界
		`a{3,2}`,      // 逆序
		`*a`,          // 量词缺原子
	}
	for _, expr := range bad {
		if _, err := Compile(expr); err == nil {
			t.Errorf("Compile(%q) 应报错", expr)
		}
	}
}

// TestRE2Agreement 抽样比对：RE2 可编译的服务指纹模式在 rex 与标准库
// 下结论一致（基座语法语义对齐的规模化验证）。
func TestRE2Agreement(t *testing.T) {
	rows := loadDumpPatterns(t)
	if len(rows) == 0 {
		t.Fatal("dump 数据为空")
	}
	// 隔 50 取 1 抽样，覆盖全库且测试耗时可控
	corpus := []string{
		"220 Welcome to FileZilla Server 1.2.3\r\n220 ready",
		"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
		"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n",
		"+OK Dovecot ready.",
		"Microsoft Windows [Version 10.0.19045.3086]",
		"530 Please login with USER and PASS.",
		"\x00\x00\x00\x04\x00\x00ABCD\x00\x00",
		"GET / HTTP/1.0\r\n\r\n",
		"abcdefghijklmnopqrstuvwxyz0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		"",
	}
	sampled := 0
	for i, p := range rows {
		if i%50 != 0 || p == "" {
			continue
		}
		re2, err := compileStd(p)
		if err != nil {
			continue // RE2 拒收的由环视/反向引用专项与 golden 向量覆盖
		}
		rx, err := Compile(p)
		if err != nil {
			t.Errorf("RE2 可编译模式 rex 失败: %q: %v", p, err)
			continue
		}
		sampled++
		for _, s := range corpus {
			want := re2.FindStringSubmatch(s)
			got := rx.FindStringSubmatch(s)
			if !sameSubmatch(want, got) {
				t.Errorf("不一致 %q on %q:\n  re2 = %q\n  rex = %q", p, s, want, got)
			}
		}
	}
	t.Logf("RE2 一致性抽样 %d 条模式", sampled)
	if sampled < 100 {
		t.Fatalf("抽样过少: %d", sampled)
	}
}

func sameSubmatch(a, b []string) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
