// 行级污点（JS/TS、Java、Go）回归：source → sink 命中、净化豁免、无污点不报。
package audit

import (
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// configAuditConfig 测试用审计配置（单规则上限 20）。
func configAuditConfig() config.AuditConfig {
	return config.AuditConfig{MaxFindingsPerRule: 20}
}

// rulesOf 收集发现里的规则 ID。
func rulesOf(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

// TestLangTaintJSJS 命中：JS 请求参数 → eval / 命令 / innerHTML。
func TestLangTaintJS(t *testing.T) {
	src := []string{
		`const q = req.query.name`,
		`eval(q)`,
		`const cmd = req.body.cmd`,
		`child_process.exec(cmd)`,
		`const html = req.query.h`,
		`el.innerHTML = html`,
	}
	fs := langTaintFile("a.js", src, "js")
	got := strings.Join(rulesOf(fs), ",")
	for _, want := range []string{"JS-TAINT-eval", "JS-TAINT-cmd", "JS-TAINT-xss"} {
		if !strings.Contains(got, want) {
			t.Errorf("应命中 %s，实得 %v", want, got)
		}
	}
}

// TestLangTaintJSClean 净化豁免：encodeURIComponent / parseInt 包过的右值不算污点。
func TestLangTaintJSClean(t *testing.T) {
	src := []string{
		`const id = parseInt(req.query.id)`,
		`db.query("select " + id)`,
		`const name = encodeURIComponent(req.query.n)`,
		`eval(name)`,
	}
	fs := langTaintFile("a.js", src, "js")
	for _, f := range fs {
		if f.Match == "id" || f.Match == "name" {
			t.Fatalf("净化过的变量不应报污点：%+v", f)
		}
	}
}

// TestLangTaintJSNoTaint 无污点链不报（赋常量后清污点）。
func TestLangTaintJSNoTaint(t *testing.T) {
	src := []string{
		`let x = req.query.a`,
		`x = "safe"`,
		`eval(x)`,
	}
	if fs := langTaintFile("a.js", src, "js"); len(fs) != 0 {
		t.Fatalf("重赋常量后不应报污点：%+v", fs)
	}
}

// TestLangTaintJava 命中：getParameter → Runtime.exec / Statement.execute。
func TestLangTaintJava(t *testing.T) {
	src := []string{
		`String cmd = request.getParameter("cmd");`,
		`Runtime.getRuntime().exec(cmd);`,
		`String id = request.getParameter("id");`,
		`stmt.executeQuery("select " + id);`,
	}
	fs := langTaintFile("A.java", src, "java")
	got := strings.Join(rulesOf(fs), ",")
	if !strings.Contains(got, "JAVA-TAINT-cmd") || !strings.Contains(got, "JAVA-TAINT-sql") {
		t.Fatalf("Java 污点应命中 cmd/sql，实得 %v", got)
	}
}

// TestLangTaintGo 命中：r.URL.Query().Get → exec.Command / db.Query。
func TestLangTaintGo(t *testing.T) {
	src := []string{
		`cmd := r.URL.Query().Get("cmd")`,
		`exec.Command(cmd)`,
		`id := r.FormValue("id")`,
		`db.Query("select " + id)`,
	}
	fs := langTaintFile("a.go", src, "go")
	got := strings.Join(rulesOf(fs), ",")
	if !strings.Contains(got, "GO-TAINT-cmd") || !strings.Contains(got, "GO-TAINT-sql") {
		t.Fatalf("Go 污点应命中 cmd/sql，实得 %v", got)
	}
}

// TestLangTaintGoClean 净化豁免：strconv.Atoi 后不再标污点。
func TestLangTaintGoClean(t *testing.T) {
	src := []string{
		`id, _ := strconv.Atoi(r.FormValue("id"))`,
		`db.Query("select " + id)`,
	}
	if fs := langTaintFile("a.go", src, "go"); len(fs) != 0 {
		t.Fatalf("strconv.Atoi 净化后不应报污点：%+v", fs)
	}
}

// TestRunIncludesLangTaint 主流程（audit.Run）应产出四语言行级污点发现。
func TestRunIncludesLangTaint(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.js", "const q = req.query.q\neval(q)\n")
	writeFile(t, dir, "Main.java", "class A {\n  void f() {\n    String c = request.getParameter(\"c\");\n    Runtime.getRuntime().exec(c);\n  }\n}\n")
	writeFile(t, dir, "main.go", "package m\n\nfunc f() {\n\tcmd := r.URL.Query().Get(\"c\")\n\texec.Command(cmd)\n}\n")
	rep, err := Run(dir, configAuditConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rulesOf(rep.Findings), ",")
	for _, want := range []string{"JS-TAINT-eval", "JAVA-TAINT-cmd", "GO-TAINT-cmd"} {
		if !strings.Contains(got, want) {
			t.Errorf("主流程应产出 %s，实得 %v", want, got)
		}
	}
}
