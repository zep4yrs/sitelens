package audit

import (
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// TestSanitizedPHPRulesNoFalsePositive 净化器包裹后的写法不再命中对应规则
// （此前 `echo htmlspecialchars($_GET['name'])` 照样报 PHP-XSS，是最刺眼的误报）。
func TestSanitizedPHPRulesNoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "clean.php", `<?php
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo htmlentities($_POST['bio']);
echo strip_tags($_GET['html']);
system("ls " . escapeshellarg($_GET['d']));
readfile('/data/' . basename($_GET['f']));
header('Location: /u/' . urlencode($_GET['u']));
echo json_encode(['k' => $_GET['k']]);
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		switch f.Rule {
		case "PHP-XSS", "PHP-CMD", "PHP-PATH", "PHP-REDIRECT":
			t.Errorf("净化后的写法仍被误报 %s: %+v", f.Rule, f)
		}
	}
}

// TestUnsanitizedPHPRulesStillHit 未净化的写法必须照旧命中（净化不能吃掉真问题）。
func TestUnsanitizedPHPRulesStillHit(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "bad.php", `<?php
echo $_GET['raw'];
system($_GET['cmd']);
readfile($_GET['f']);
header('Location: ' . $_GET['next']);
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range rep.Findings {
		got[f.Rule] = true
	}
	for _, want := range []string{"PHP-XSS", "PHP-CMD", "PHP-PATH", "PHP-REDIRECT"} {
		if !got[want] {
			t.Errorf("未净化写法应命中 %s，实得 %v", want, ruleIDsOf(rep))
		}
	}
}

// TestSanitizerChannelScoped 净化器只作用于自己那条通道：
// escapeshellarg 不净化 XSS、htmlspecialchars 不净化命令。
func TestSanitizerChannelScoped(t *testing.T) {
	if !sanitizedByChannel(`escapeshellarg($_GET['d'])`, chCommand) {
		t.Fatal("escapeshellarg 应净化 command 通道")
	}
	if sanitizedByChannel(`escapeshellarg($_GET['d'])`, chXSS) {
		t.Fatal("escapeshellarg 不该净化 xss 通道")
	}
	if sanitizedByChannel(`htmlspecialchars($_GET['x'])`, chCommand) {
		t.Fatal("htmlspecialchars 不该净化 command 通道")
	}
	if sanitizedByChannel(`unknown_fn($_GET['x'])`, chXSS) {
		t.Fatal("白名单外的函数不算净化器")
	}
}

// TestStripSanitizedCallsUnbalanced 括号未配平时不出手（宁可漏净化也不误删整行）。
func TestStripSanitizedCallsUnbalanced(t *testing.T) {
	line := `system(escapeshellarg($_GET['d'] . "x"))` // 最后一个 ) 属于 system
	got := stripSanitizedCalls(line)
	if strings.Contains(got, "escapeshellarg") {
		// 内层有配平括号 → 应当被抹掉
		t.Fatalf("内层配平的净化调用应被抹掉: %q", got)
	}
	tail := `echo htmlspecialchars($_GET['x'`
	if stripSanitizedCalls(tail) != tail {
		t.Fatalf("未配平不应改动: %q", stripSanitizedCalls(tail))
	}
}

// TestPHPTaintSanitizedBreaksTaint 同通道净化阻断污点，跨通道净化（如
// htmlspecialchars 进 system）不得错误清掉命令注入污点。
func TestPHPTaintSanitizedBreaksTaint(t *testing.T) {
	src := `<?php
$id = intval($_GET['id']);
mysql_query("SELECT * FROM u WHERE id=" . $id);
$safeCmd = escapeshellarg($_GET['ok']);
system("ls " . $safeCmd);
$x = htmlspecialchars($_GET['x']);
system($x);
$raw = $_GET['raw'];
system($raw);
`
	fs := phpTaintFile("f.php", strings.Split(src, "\n"))
	gotVars := map[string]bool{}
	for _, f := range fs {
		if f.Match == "$id" || f.Match == "$safeCmd" {
			t.Errorf("同通道净化后的变量不应带污点: %+v", f)
		}
		if f.Rule == "PHP-TAINT-system" {
			gotVars[f.Match] = true
		}
	}
	if !gotVars["$x"] || !gotVars["$raw"] || len(fs) != 2 {
		t.Fatalf("跨通道 htmlspecialchars($x) 与未净化 $raw 均应命中 PHP-TAINT-system: %+v", fs)
	}
}

// TestCrossChannelSanitizerNotBypassed 验证 PHP 行级规则按通道净化与括号嵌套深度配平：
// 跨通道净化/同行剩余未净化变量/无净化通道规则不得被误豁免，嵌套括号调用可正常剥离。
func TestCrossChannelSanitizerNotBypassed(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "cross.php", `<?php
system("ls " . htmlspecialchars($_GET['d']));
mysqli_query($conn, "SELECT * FROM u WHERE id=" . intval($_GET['id']) . " AND t=" . $rawTable);
eval($code . htmlspecialchars($_GET['extra']));
eval(htmlspecialchars($_GET['code']));
echo htmlspecialchars(trim($a) . $_GET['nested']);
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := hitRules(rep)
	for _, want := range []string{"PHP-CMD", "PHP-SQLI", "PHP-EVAL", "PHP-TAINT-eval"} {
		if !rules[want] {
			t.Errorf("跨通道或局部净化不应压制 %s（实得 %v）", want, ruleIDsOf(rep))
		}
	}
	if rules["PHP-XSS"] {
		t.Errorf("嵌套括号 htmlspecialchars(trim($a) . $_GET['nested']) 应被正确剥离，不应误报 PHP-XSS: %+v", rep.Findings)
	}
}
