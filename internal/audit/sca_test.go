// AU-03 回归：SCA 依赖清单解析（go.mod/package-lock.json/requirements.txt）
// + 本地 OSV 库查询（无库时 status=unknown，不臆造漏洞）。
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/versioncmp"
)

// scaFind 在 SCA 结果里按 ecosystem+name 找依赖。
func scaFind(t *testing.T, rep *SCAReport, eco, name string) *SCADependency {
	t.Helper()
	for i := range rep.Dependencies {
		if rep.Dependencies[i].Ecosystem == eco && rep.Dependencies[i].Name == name {
			return &rep.Dependencies[i]
		}
	}
	return nil
}

// TestScanDependenciesParsers 三类清单解析：名称/版本/生态/来源/去重、间接
// 依赖标记、requirements 非精确约束（Version 空、Spec 原文）、vendor 跳过。
func TestScanDependenciesParsers(t *testing.T) {
	// 无本地 OSV 库：强制指向不存在路径，确保走 unknown 分支
	t.Setenv(scaOSVDBEnv, filepath.Join(t.TempDir(), "no-osv.json"))

	dir := t.TempDir()
	writeAuditFile(t, dir, "go.mod", `module example.com/app

go 1.22

require golang.org/x/text v0.3.5

require (
	github.com/pkg/errors v0.9.1
	golang.org/x/net v0.7.0 // indirect
)
`)
	writeAuditFile(t, dir, "package-lock.json", `{
  "name": "app",
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "app"},
    "node_modules/@scope/pkg": {"version": "1.2.3"},
    "node_modules/lodash": {"version": "4.17.21"}
  },
  "dependencies": {
    "old-dep": {"version": "1.0.0"}
  }
}`)
	writeAuditFile(t, dir, "requirements.txt", `# comment
requests==2.31.0
flask>=2.0
-r other.txt
urllib3[secure]==2.0.7
`)
	// vendor 内的清单不得被解析（跳过依赖目录）
	if err := os.MkdirAll(filepath.Join(dir, "vendor", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeAuditFile(t, filepath.Join(dir, "vendor", "x"), "go.mod", "module v\nrequire bad/dep v1.0.0\n")

	rep := ScanDependencies(dir)
	if rep.Status != "unknown" {
		t.Fatalf("无本地 OSV 库应 status=unknown，实际 %q", rep.Status)
	}
	if len(rep.Files) != 3 {
		t.Fatalf("应发现 3 个清单文件，实际 %v", rep.Files)
	}
	if rep.Total != 9 {
		t.Fatalf("依赖总数 = %d，期望 9（Go 3 + npm 3 + PyPI 3）: %+v", rep.Total, rep.Dependencies)
	}
	// Go
	if d := scaFind(t, rep, "Go", "golang.org/x/text"); d == nil || d.Version != "v0.3.5" || !d.Direct {
		t.Fatalf("go.mod 单行 require 解析异常: %+v", d)
	}
	if d := scaFind(t, rep, "Go", "golang.org/x/net"); d == nil || d.Direct || d.Version != "v0.7.0" {
		t.Fatalf("// indirect 标记异常: %+v", d)
	}
	if d := scaFind(t, rep, "Go", "bad/dep"); d != nil {
		t.Fatalf("vendor 内清单不应被解析: %+v", d)
	}
	// npm
	if d := scaFind(t, rep, "npm", "@scope/pkg"); d == nil || d.Version != "1.2.3" {
		t.Fatalf("package-lock packages 解析异常: %+v", d)
	}
	if d := scaFind(t, rep, "npm", "old-dep"); d == nil || d.Version != "1.0.0" {
		t.Fatalf("package-lock dependencies 解析异常: %+v", d)
	}
	// PyPI
	if d := scaFind(t, rep, "PyPI", "requests"); d == nil || d.Version != "2.31.0" {
		t.Fatalf("requirements 精确版本解析异常: %+v", d)
	}
	if d := scaFind(t, rep, "PyPI", "urllib3"); d == nil || d.Version != "2.0.7" {
		t.Fatalf("requirements extras 未剥离: %+v", d)
	}
	if d := scaFind(t, rep, "PyPI", "flask"); d == nil || d.Version != "" || d.Spec != ">=2.0" {
		t.Fatalf("非精确约束应保留 Spec 且 Version 空: %+v", d)
	}
	// 无库：所有依赖漏洞状态 unknown（不臆造）
	for _, d := range rep.Dependencies {
		if d.Status != "unknown" || len(d.Vulns) != 0 {
			t.Fatalf("无 OSV 库时依赖状态应 unknown: %+v", d)
		}
	}
	if rep.Note == "" || rep.ByEcosystem["Go"] != 3 || rep.ByEcosystem["npm"] != 3 {
		t.Fatalf("统计/说明异常: %+v", rep)
	}
}

// TestScanDependenciesWithLocalOSVDB 本地 OSV 库存在时按生态+包名+版本区间
// 查漏洞；无精确版本/区间不匹配的依赖不报。
func TestScanDependenciesWithLocalOSVDB(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "go.mod", "module m\n\nrequire golang.org/x/text v0.3.5\n")
	writeAuditFile(t, dir, "package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {"node_modules/lodash": {"version": "4.17.21"}}
}`)
	writeAuditFile(t, dir, "requirements.txt", "flask>=2.0\n")

	dbPath := filepath.Join(t.TempDir(), "osv_db.json")
	db := map[string]any{"vulns": []map[string]any{
		{"id": "GHSA-hit", "summary": "DoS", "severity": "high",
			"ecosystem": "Go", "package": "golang.org/x/text",
			"affected": ">=0.3.0,<0.3.8"},
		{"id": "GHSA-not-hit", "summary": "旧版本问题", "severity": "high",
			"ecosystem": "Go", "package": "golang.org/x/text",
			"affected": ">=0.9.0"},
		{"id": "GHSA-npm", "summary": "原型污染", "severity": "high",
			"ecosystem": "npm", "package": "lodash", "affected": "*"},
		{"id": "GHSA-empty-aff", "summary": "缺影响区间", "severity": "high",
			"ecosystem": "npm", "package": "lodash", "affected": ""},
	}}
	data, err := json.Marshal(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dbPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(scaOSVDBEnv, dbPath)

	rep := ScanDependencies(dir)
	if rep.Status != "queried" || rep.OSVSource != dbPath {
		t.Fatalf("应使用本地 OSV 库: %+v", rep)
	}
	if rep.Total != 3 || rep.Vulnerable != 2 {
		t.Fatalf("依赖数/漏洞数 = %d/%d，期望 3/2: %+v", rep.Total, rep.Vulnerable, rep.Dependencies)
	}
	textDep := scaFind(t, rep, "Go", "golang.org/x/text")
	if textDep == nil || textDep.Status != "checked" || len(textDep.Vulns) != 1 ||
		textDep.Vulns[0].ID != "GHSA-hit" {
		t.Fatalf("Go 依赖漏洞命中异常: %+v", textDep)
	}
	lodash := scaFind(t, rep, "npm", "lodash")
	if lodash == nil || len(lodash.Vulns) != 1 || lodash.Vulns[0].ID != "GHSA-npm" {
		t.Fatalf("仅显式 affected=* 应命中所有版本，空 affected 不得盲目命中: %+v", lodash)
	}
	flask := scaFind(t, rep, "PyPI", "flask")
	if flask == nil || flask.Status != "unknown" || len(flask.Vulns) != 0 {
		t.Fatalf("无精确版本应 unknown 且不报漏洞: %+v", flask)
	}
}

// TestScanDependenciesNoManifests 无清单：空清单报告（unknown + 说明）。
func TestScanDependenciesNoManifests(t *testing.T) {
	t.Setenv(scaOSVDBEnv, filepath.Join(t.TempDir(), "no-osv.json"))
	rep := ScanDependencies(t.TempDir())
	if rep.Status != "unknown" || rep.Total != 0 {
		t.Fatalf("无清单报告异常: %+v", rep)
	}
	if rep.Note == "" {
		t.Fatal("应说明未发现依赖清单")
	}
}

// TestRunWithOptionsSCA --sca additive 字段：审计报告挂 SCA 清单，主流程
// 发现不受影响。
func TestRunWithOptionsSCA(t *testing.T) {
	t.Setenv(scaOSVDBEnv, filepath.Join(t.TempDir(), "no-osv.json"))
	dir := t.TempDir()
	writeAuditFile(t, dir, "go.mod", "module m\n\nrequire golang.org/x/text v0.3.5\n")
	writeAuditFile(t, dir, "a.py", "eval(x)\n")
	rep, err := RunWithOptions(dir, config.AuditConfig{}, RunOptions{SCA: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.SCA == nil {
		t.Fatal("--sca 应输出 sca 字段")
	}
	if rep.SCA.Status != "unknown" || rep.SCA.Total != 1 {
		t.Fatalf("SCA 结果异常: %+v", rep.SCA)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("SCA 不应影响主审计发现")
	}
}

// TestEmbeddedOSVDBFallback ④ 随包 OSV 库：不设环境变量、工作目录里也没有
// data/osv_db.json 时，仍能查漏洞（内嵌库生效，osv_source 标注 embedded）。
func TestEmbeddedOSVDBFallback(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {"node_modules/lodash": {"version": "4.17.15"}}
}`)
	writeAuditFile(t, dir, "go.mod", "module m\n\nrequire golang.org/x/text v0.3.5\n")
	// 清掉环境变量、chdir 到空目录（data/osv_db.json 候选路径不存在）
	t.Setenv(scaOSVDBEnv, "")
	oldwd, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldwd) }()

	rep := ScanDependencies(dir)
	if rep.Status != "queried" || rep.OSVSource != embeddedOSVSource {
		t.Fatalf("应回退到内嵌 OSV 库：status=%q source=%q", rep.Status, rep.OSVSource)
	}
	if rep.Vulnerable == 0 {
		t.Fatalf("lodash 4.17.15 / x/text 0.3.5 应查出漏洞：%+v", rep.Dependencies)
	}
	lodash := scaFind(t, rep, "npm", "lodash")
	if lodash == nil || len(lodash.Vulns) == 0 {
		t.Fatalf("lodash 应命中内嵌库漏洞：%+v", lodash)
	}
	text := scaFind(t, rep, "Go", "golang.org/x/text")
	if text == nil || len(text.Vulns) == 0 {
		t.Fatalf("golang.org/x/text 应命中内嵌库漏洞：%+v", text)
	}
}

// TestEmbeddedOSVDBNewerVersionClean 内嵌库不得把已修复版本误报成漏洞。
func TestEmbeddedOSVDBNewerVersionClean(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "package-lock.json", `{
  "lockfileVersion": 3,
  "packages": {"node_modules/lodash": {"version": "4.17.99"}}
}`)
	t.Setenv(scaOSVDBEnv, "")
	oldwd, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldwd) }()
	rep := ScanDependencies(dir)
	d := scaFind(t, rep, "npm", "lodash")
	if d == nil {
		t.Fatalf("依赖应被解析：%+v", rep.Dependencies)
	}
	if d.Status != "checked" {
		t.Fatalf("应标 checked：%+v", d)
	}
	for _, v := range d.Vulns {
		if v.Affected != "" && !versioncmp.VersionIn("4.17.99", v.Affected) {
			t.Fatalf("区间不匹配却被报出：%+v", v)
		}
	}
}

// TestSCAParserAndMatcherFixes 回归：PEP 503 包名归一、requirements `===`/续行/`--hash=`、
// go.mod 无空格 `require(` 与 `replace`、package-lock v1 递归依赖与 v2/v3 `name` 别名、
// 以及内嵌 OSV 库空 affected 不误报。
func TestSCAParserAndMatcherFixes(t *testing.T) {
	dir := t.TempDir()
	writeAuditFile(t, dir, "go.mod", `module example.com/app

require(
	golang.org/x/text v0.3.5
	github.com/old/vuln v1.0.0
	github.com/local/mod v0.1.0
)

replace golang.org/x/text v0.3.5 => golang.org/x/text v0.3.8
replace (
	github.com/old/vuln => github.com/patched/fork v2.0.0
	github.com/local/mod => ./localmod
)
`)
	writeAuditFile(t, dir, "package-lock.json", `{
  "lockfileVersion": 2,
  "packages": {
    "": {"name": "app"},
    "node_modules/string-width-cjs": {"name": "string-width", "version": "4.2.0"}
  },
  "dependencies": {
    "top-pkg": {
      "version": "1.0.0",
      "dependencies": {
        "nested-sub": {"version": "0.5.0"}
      }
    }
  }
}`)
	writeAuditFile(t, dir, "requirements.txt", `typing_extensions==4.0.0
ruamel.yaml==0.17.0
requests==2.31.0 \
    --hash=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
foo===2.0.0
`)

	dbPath := filepath.Join(t.TempDir(), "osv.json")
	db := map[string]any{"vulns": []map[string]any{
		{"id": "GO-TEXT", "ecosystem": "Go", "package": "golang.org/x/text", "affected": "<0.3.8"},
		{"id": "GO-OLD", "ecosystem": "Go", "package": "github.com/old/vuln", "affected": "<2.0.0"},
		{"id": "GO-FORK", "ecosystem": "Go", "package": "github.com/patched/fork", "affected": ">=2.0.0,<2.1.0"},
		{"id": "NPM-SW", "ecosystem": "npm", "package": "string-width", "affected": "<4.2.3"},
		{"id": "NPM-NESTED", "ecosystem": "npm", "package": "nested-sub", "affected": "<1.0.0"},
		{"id": "PY-TE", "ecosystem": "PyPI", "package": "typing-extensions", "affected": "<4.1.0"},
		{"id": "PY-RUAMEL", "ecosystem": "PyPI", "package": "ruamel-yaml", "affected": "<0.18.0"},
		{"id": "PY-FOO", "ecosystem": "PyPI", "package": "foo", "affected": "<1.0.0"},
	}}
	raw, _ := json.Marshal(db)
	if err := os.WriteFile(dbPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(scaOSVDBEnv, dbPath)

	rep := ScanDependencies(dir)
	// Go replace：x/text 升级至 v0.3.8 不应再命中 GO-TEXT；old/vuln 替换为 patched/fork v2.0.0 命中 GO-FORK
	if d := scaFind(t, rep, "Go", "golang.org/x/text"); d == nil || d.Version != "v0.3.8" || len(d.Vulns) != 0 {
		t.Fatalf("go.mod replace 升级版本未生效: %+v", d)
	}
	if d := scaFind(t, rep, "Go", "github.com/old/vuln"); d != nil {
		t.Fatalf("被 replace 替换的旧模块不应残留: %+v", d)
	}
	if d := scaFind(t, rep, "Go", "github.com/patched/fork"); d == nil || len(d.Vulns) != 1 || d.Vulns[0].ID != "GO-FORK" {
		t.Fatalf("replace 目标模块未生效: %+v", d)
	}
	if d := scaFind(t, rep, "Go", "github.com/local/mod"); d == nil || d.Version != "" || d.Status != "unknown" {
		t.Fatalf("本地路径 replace 应置 Version 空/status unknown: %+v", d)
	}
	// npm 别名 + v1 嵌套依赖
	if d := scaFind(t, rep, "npm", "string-width"); d == nil || len(d.Vulns) != 1 || d.Vulns[0].ID != "NPM-SW" {
		t.Fatalf("package-lock packages.name 别名未识别: %+v", d)
	}
	if d := scaFind(t, rep, "npm", "nested-sub"); d == nil || len(d.Vulns) != 1 || d.Vulns[0].ID != "NPM-NESTED" {
		t.Fatalf("package-lock v1 嵌套依赖未递归解析: %+v", d)
	}
	// PyPI PEP 503 + 续行 hash 剥离 + === 不误解析为 0.0.0
	if d := scaFind(t, rep, "PyPI", "typing_extensions"); d == nil || len(d.Vulns) != 1 || d.Vulns[0].ID != "PY-TE" {
		t.Fatalf("PyPI PEP 503 下划线/连字符归一未生效: %+v", d)
	}
	if d := scaFind(t, rep, "PyPI", "ruamel.yaml"); d == nil || len(d.Vulns) != 1 || d.Vulns[0].ID != "PY-RUAMEL" {
		t.Fatalf("PyPI PEP 503 点号/连字符归一未生效: %+v", d)
	}
	if d := scaFind(t, rep, "PyPI", "requests"); d == nil || d.Version != "2.31.0" {
		t.Fatalf("requirements 续行与 --hash 应被正确剥离: %+v", d)
	}
	if d := scaFind(t, rep, "PyPI", "foo"); d == nil || d.Version != "" || d.Spec != "===2.0.0" || len(d.Vulns) != 0 {
		t.Fatalf("requirements === 不应误解析为精确版本或命中 <1.0.0: %+v", d)
	}

	// 内嵌 OSV 库中 affected 为空的记录不得对未来已修复版本误报
	dir2 := t.TempDir()
	writeAuditFile(t, dir2, "go.mod", "module m\nrequire github.com/docker/docker v99.0.0\n")
	t.Setenv(scaOSVDBEnv, "")
	oldwd, _ := os.Getwd()
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldwd) }()
	rep2 := ScanDependencies(dir2)
	if d := scaFind(t, rep2, "Go", "github.com/docker/docker"); d == nil || len(d.Vulns) != 0 {
		t.Fatalf("空 affected 记录不得对 docker v99.0.0 误报: %+v", d)
	}
}
