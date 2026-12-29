// PHP 白盒纵深回归：新增行级规则、PHP 行级污点追踪、composer.lock SCA。
package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// TestPHPRulesCoverage 规则表里 PHP 规则数达到纵深水位，且每条都有 OWASP/CWE。
func TestPHPRulesCoverage(t *testing.T) {
	n := 0
	for _, r := range auditRules {
		if r.Lang != "php" {
			continue
		}
		n++
		if r.OWASP == "" {
			t.Errorf("PHP 规则 %s 缺 OWASP 映射", r.ID)
		}
		if ruleCWE(r.ID) == "" {
			t.Errorf("PHP 规则 %s 缺 CWE 映射", r.ID)
		}
	}
	if n < 12 {
		t.Fatalf("PHP 规则数 %d，纵深要求 ≥12（既有 4 + 新增 9）", n)
	}
}

// TestPHPRulesHit PHP 纵深规则逐条命中。
func TestPHPRulesHit(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "vuln.php", `<?php
$cmd = $_GET['cmd'];
system($cmd);
eval($_POST['code']);
echo $_GET['name'];
$f = $_GET['file'];
file_get_contents($f);
readfile($_GET['path']);
move_uploaded_file($_FILES['f']['tmp_name'], $_FILES['f']['name']);
$h = md5($password);
$out = preg_replace('/(.*)/e', 'strtoupper("\\1")', $in);
extract($_REQUEST);
parse_str($_SERVER['QUERY_STRING']);
curl_setopt($ch, CURLOPT_URL, $_GET['url']);
header("Location: " . $_GET['next']);
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := hitRules(rep)
	for _, want := range []string{
		"PHP-CMD", "PHP-EVAL", "PHP-XSS", "PHP-PATH", "PHP-UPLOAD",
		"PHP-HASH", "PHP-PREG-E", "PHP-EXTRACT", "PHP-SSRF", "PHP-REDIRECT",
	} {
		if !rules[want] {
			t.Errorf("PHP 规则 %s 未命中（findings=%v）", want, ruleIDsOf(rep))
		}
	}
}

// ruleIDsOf 把发现里的规则 ID 去重列出（失败信息用）。
func ruleIDsOf(rep *Report) []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range rep.Findings {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			out = append(out, f.Rule)
		}
	}
	return out
}

// TestPHPRulesNoFalsePositive 常规 PHP 写法不得误报（净化后再用）。
func TestPHPRulesNoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "clean.php", `<?php
$id = (int)$_GET['id'];
$stmt = $pdo->prepare("SELECT * FROM u WHERE id = ?");
$stmt->execute([$id]);
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
$path = '/var/www/data/' . basename($_GET['file']);
readfile($path);
$hash = password_hash($password, PASSWORD_DEFAULT);
$out = preg_replace_callback('/(.*)/', fn($m) => strtoupper($m[1]), $in);
header('Location: /dashboard');
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		switch f.Rule {
		case "PHP-PATH", "PHP-HASH", "PHP-PREG-E", "PHP-REDIRECT", "PHP-XSS":
			// htmlspecialchars 包裹的 echo 命中 PHP-XSS 属可接受（行级正则不看净化），
			// 其余规则不应命中净化后的写法。
			if f.Rule != "PHP-XSS" {
				t.Errorf("净化写法误报 %s: %+v", f.Rule, f)
			}
		}
	}
	if strings.Contains(strings.Join(ruleIDsOf(rep), ","), "PHP-SSRF") {
		t.Errorf("无请求参数进 curl 不应报 PHP-SSRF: %v", ruleIDsOf(rep))
	}
}

// TestPHPTaintTracesFlow PHP 行级污点：source 赋值 → sink 调用命中；
// 常量赋值不命中。
func TestPHPTaintTracesFlow(t *testing.T) {
	src := `<?php
$cmd = $_GET['cmd'];
system($cmd);
$safe = "ls -l";
system($safe);
$id = $_POST['id'];
$q = "SELECT * FROM u WHERE id=" . $id;
mysql_query($q);
$path = trim($_REQUEST['p']);
include($path);
`
	lines := strings.Split(src, "\n")
	fs := phpTaintFile("f.php", lines)
	if len(fs) < 3 {
		t.Fatalf("应至少 3 条污点发现（system/mysql_query/include）: %+v", fs)
	}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.Rule] = true
		if f.OWASP == "" {
			t.Errorf("污点发现缺 OWASP: %+v", f)
		}
		if strings.Contains(f.Match, "$safe") {
			t.Fatalf("常量不应被当污点: %+v", f)
		}
	}
	for _, want := range []string{"PHP-TAINT-system", "PHP-TAINT-sql", "PHP-TAINT-include"} {
		if !got[want] {
			t.Errorf("污点规则 %s 未命中，实得 %v", want, fs)
		}
	}
}

// TestPHPTaintNoSourceNoFinding 无污点源（只有常量）不产生污点发现。
func TestPHPTaintNoSourceNoFinding(t *testing.T) {
	src := `<?php
$cmd = "/usr/bin/convert " . $file;
system($cmd);
$p = "SELECT 1";
mysqli_query($conn, $p);
`
	fs := phpTaintFile("f.php", strings.Split(src, "\n"))
	if len(fs) != 0 {
		t.Fatalf("无污点源不应命中: %+v", fs)
	}
}

// TestPHPTaintReassignedSafe 赋成常量后污点应清除（避免假阳性）。
func TestPHPTaintReassignedSafe(t *testing.T) {
	src := `<?php
$v = $_GET['v'];
$v = "constant";
system($v);
`
	fs := phpTaintFile("f.php", strings.Split(src, "\n"))
	for _, f := range fs {
		if f.Rule == "PHP-TAINT-system" {
			t.Fatalf("重新赋常量后不应报污点: %+v", f)
		}
	}
}

// TestPHPTaintIntegratedInRun 主流程（Run）里 PHP 污点生效且路径为相对路径。
func TestPHPTaintIntegratedInRun(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "flow.php", "<?php\n$c = $_GET['c'];\nexec($c);\n")
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range rep.Findings {
		if f.Rule == "PHP-TAINT-system" {
			found = true
			if strings.Contains(f.File, "\\") || filepath.IsAbs(f.File) {
				t.Errorf("污点发现路径应为相对斜杠路径: %q", f.File)
			}
		}
	}
	if !found {
		t.Fatalf("主流程应产出 PHP-TAINT-system: %v", ruleIDsOf(rep))
	}
}

// TestSCAComposerLock composer.lock → Packagist 依赖（packages / packages-dev）。
// 显式指向不存在的 OSV 库，锁住「无库 → unknown」分支（内嵌库存在时也要可测）。
func TestSCAComposerLock(t *testing.T) {
	t.Setenv(scaOSVDBEnv, filepath.Join(t.TempDir(), "no-osv.json"))
	dir := t.TempDir()
	writeAuditFile(t, dir, "composer.lock", `{
  "content-hash": "abc",
  "packages": [
    {"name": "monolog/monolog", "version": "2.9.1"},
    {"name": "guzzlehttp/guzzle", "version": "7.8.1"}
  ],
  "packages-dev": [
    {"name": "phpunit/phpunit", "version": "9.6.13"},
    {"name": "no-version/pkg", "version": ""}
  ]
}`)
	rep := ScanDependencies(dir)
	if rep.Total != 3 {
		t.Fatalf("应解析 3 条 composer 依赖（空版本跳过），实际 %d: %+v", rep.Total, rep.Dependencies)
	}
	if rep.ByEcosystem["Packagist"] != 3 {
		t.Fatalf("ByEcosystem 统计异常: %+v", rep.ByEcosystem)
	}
	var monolog, phpunit *SCADependency
	for i := range rep.Dependencies {
		switch rep.Dependencies[i].Name {
		case "monolog/monolog":
			monolog = &rep.Dependencies[i]
		case "phpunit/phpunit":
			phpunit = &rep.Dependencies[i]
		}
	}
	if monolog == nil || monolog.Version != "2.9.1" || !monolog.Direct {
		t.Fatalf("packages 条解析异常: %+v", monolog)
	}
	if phpunit == nil || phpunit.Version != "9.6.13" || phpunit.Direct {
		t.Fatalf("packages-dev 应标 Direct=false: %+v", phpunit)
	}
	if rep.Status != "unknown" {
		t.Fatalf("无本地 OSV 库 status 应为 unknown: %+v", rep.Status)
	}
}

// TestSCAComposerLockMalformed 坏 JSON：记 Note 不崩、不产出依赖。
func TestSCAComposerLockMalformed(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "composer.lock", "{not json")
	rep := ScanDependencies(dir)
	if rep.Total != 0 {
		t.Fatalf("坏清单不应产出依赖: %+v", rep.Dependencies)
	}
	if !strings.Contains(rep.Note, "composer.lock") {
		t.Fatalf("Note 应说明 composer.lock 解析失败: %q", rep.Note)
	}
}

// TestComposerLockWithOSVDB 本地 OSV 库命中 Packagist 包（生态/包名/区间）。
func TestComposerLockWithOSVDB(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "composer.lock", `{"packages":[{"name":"guzzlehttp/guzzle","version":"7.8.1"}]}`)
	dbPath := filepath.Join(t.TempDir(), "osv_db.json")
	db := `{"vulns":[{"id":"GHSA-php","summary":"请求走私","severity":"high",
	  "ecosystem":"Packagist","package":"guzzlehttp/guzzle","affected":"<7.8.2"}]}`
	if err := os.WriteFile(dbPath, []byte(db), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(scaOSVDBEnv, dbPath)
	rep := ScanDependencies(dir)
	if rep.Status != "queried" || rep.Vulnerable != 1 {
		t.Fatalf("应命中 1 条 Packagist 漏洞: %+v", rep)
	}
	if rep.Dependencies[0].Vulns[0].ID != "GHSA-php" {
		t.Fatalf("漏洞 ID 异常: %+v", rep.Dependencies[0].Vulns)
	}
}

// TestPHPDeepStmtCoverage 语句级纵深：跨行 SQL 拼接 + 自定义 SQL 包装函数 +
// 硬编码凭据 + 明文口令落库 + 角色未校验 + 备份文件。
func TestPHPDeepStmtCoverage(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "inc"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, dir, "inc/db.php", `<?php
define('DB_PASS', 'Weak@123');
function raw_query($sql) {
    $conn = db_connect();
    return $conn->multi_query($sql);
}
`)
	writeAuditFile(t, dir, "login.php", `<?php
require_once __DIR__ . '/inc/db.php';
$username = $_POST['username'];
$sql = "SELECT * FROM sys_user
        WHERE username = '$username'";
$result = raw_query($sql);
`)
	writeAuditFile(t, dir, "admin.php", `<?php
$my_role = $_SESSION['role_id'] ?? 0;
$sql = "INSERT INTO sys_user (username, password) VALUES ('$u', '$p')";
raw_query($sql);
echo htmlspecialchars($row['password']);
`)
	writeAuditFile(t, dir, "inc/db.php.bak", `<?php
define('DB_PASS', 'Weak@123');
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := hitRules(rep)
	for _, want := range []string{
		"PHP-CRED", "PHP-SQLWRAP", "PHP-PLAINPWD-STORE", "PHP-AUTHZ", "PHP-PLAINPWD",
	} {
		if !got[want] {
			t.Errorf("规则 %s 未命中，实得 %v", want, ruleIDsOf(rep))
		}
	}
	// 备份文件里的凭据同样要被扫到（文件相对路径带 .bak）。
	backupHit := false
	for _, f := range rep.Findings {
		if strings.HasSuffix(f.File, "db.php.bak") && f.Rule == "PHP-CRED" {
			backupHit = true
		}
	}
	if !backupHit {
		t.Errorf("备份文件 db.php.bak 的硬编码凭据未命中: %+v", rep.Findings)
	}
}

// TestPHPDeepNoFalsePositive 净化写法与参数化绑定不应误报。
func TestPHPDeepNoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "safe.php", `<?php
function run_prepared($pdo, $name) {
    $stmt = $pdo->prepare("SELECT * FROM u WHERE name = ?");
    $stmt->execute([$name]);
    return $stmt;
}
$who = htmlspecialchars($_GET['who'], ENT_QUOTES);
echo $who;
$id = intval($_GET['id']);
$sql = "SELECT * FROM t WHERE id = " . $id;
echo $sql;
`)
	rep, err := Run(dir, config.AuditConfig{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := hitRules(rep)
	for _, bad := range []string{"PHP-SQLWRAP", "PHP-PLAINPWD-STORE", "PHP-AUTHZ", "PHP-CRED", "PHP-XSS"} {
		if got[bad] {
			t.Errorf("安全写法不应命中 %s: %v", bad, ruleIDsOf(rep))
		}
	}
}

// TestPHPTaintAssignedSinkAndExprReceiver 验证 PHP 带返回值赋值 sink
// （`$res = mysqli_query(...)`）及表达式接收者（`getDB()->query($q)` / `$dbs[0]->exec($q)`）
// 正常归类为 PHP-TAINT-sql（不再漏报或误报为 PHP-TAINT-system）。
func TestPHPTaintAssignedSinkAndExprReceiver(t *testing.T) {
	src := `<?php
$id = $_GET['id'];
$res = mysqli_query($conn, "SELECT * FROM u WHERE id=" . $id);
$q = $_POST['q'];
$r1 = getDB()->query($q);
$r2 = $dbs[0]->exec($q);
`
	fs := phpTaintFile("db.php", strings.Split(src, "\n"))
	byLine := map[int]Finding{}
	for _, f := range fs {
		byLine[f.Line] = f
	}
	for _, ln := range []int{3, 5, 6} {
		if byLine[ln].Rule != "PHP-TAINT-sql" {
			t.Errorf("第 %d 行应命中 PHP-TAINT-sql，实得 %+v（全部 %+v）", ln, byLine[ln], fs)
		}
	}
}

// TestPHPDeepWordBoundaryAndRoleLoop 验证 php_deep 变量词边界匹配（$id 不误配
// $identity）及 roleAssignedUnused 不在首个已用角色变量处提前退出循环。
func TestPHPDeepWordBoundaryAndRoleLoop(t *testing.T) {
	wrappers := map[string]bool{"raw_query": true}
	lines := strings.Split(`<?php
$id = $_GET['id'];
$identity = "fixed_const";
raw_query($identity);
`, "\n")
	if fs := phpWrapperFinding("a.php", lines, wrappers); len(fs) != 0 {
		t.Fatalf("$id 不应通过子串误配 $identity: %+v", fs)
	}

	roleLines := strings.Split(`<?php
$role = $_SESSION['role'];
if ($role !== 'admin') { exit; }
$level = $_SESSION['level'];
$level_name = 'guest';
`, "\n")
	v, ln := roleAssignedUnused(roleLines)
	if v != "$level" || ln != 4 {
		t.Fatalf("应检出第 2 个未使用的角色变量 $level（且 $level_name 不计为使用），实得 (%q, %d)", v, ln)
	}
}
