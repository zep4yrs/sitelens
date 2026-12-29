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

// TestLangTaintJSClean 同通道净化豁免（parseInt → sql、encodeURIComponent → xss）；
// 跨通道净化（encodeURIComponent → eval）必须继续报污点。
func TestLangTaintJSClean(t *testing.T) {
	src := []string{
		`const id = parseInt(req.query.id)`,
		`db.query("select " + id)`,
		`const safeHtml = encodeURIComponent(req.query.n)`,
		`el.innerHTML = safeHtml`,
		`const name = encodeURIComponent(req.query.e)`,
		`eval(name)`,
	}
	fs := langTaintFile("a.js", src, "js")
	hitCrossEval := false
	for _, f := range fs {
		if f.Match == "id" || f.Match == "safeHtml" {
			t.Fatalf("同通道净化过的变量不应报污点：%+v", f)
		}
		if f.Rule == "JS-TAINT-eval" && f.Match == "name" {
			hitCrossEval = true
		}
	}
	if !hitCrossEval {
		t.Fatalf("encodeURIComponent 不能净化 eval 通道，应命中 JS-TAINT-eval：%+v", fs)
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

// TestLangTaintAssignedSinksAndMultiLHS 回归：
//  1. 带返回值赋值的 sink 调用（const rows = db.query(...) 等）不被 continue 跳过；
//  2. Go 多返回值赋值（body, err := io.ReadAll(r.Body)）正常标污点；
//  3. stripCleanCalls 在 JS 行内净化（parseInt(id)）及后续调用并存时不发生括号偏移吞参；
//  4. 局部净化不掩盖同行其余未净化输入；
//  5. cmd/xss/path 通道均带 OWASP 映射。
func TestLangTaintAssignedSinksAndMultiLHS(t *testing.T) {
	jsSrc := []string{
		`const uid = req.query.id`,
		`const rows = db.query("SELECT * FROM users WHERE id=" + uid)`,
		`const v = eval(req.query.code)`,
		`const q = "SELECT * FROM users WHERE id=" + parseInt(req.query.a) + " AND name='" + req.query.b + "'"`,
		`const res = db.query(q)`,
		`const safeId = req.query.sid`,
		`db.query("SELECT * FROM users WHERE id=" + parseInt(safeId))`,
		`db.query(parseInt(safeId), run(uid))`,
	}
	jsFs := langTaintFile("app.js", jsSrc, "js")
	hitByLine := map[int]Finding{}
	for _, f := range jsFs {
		hitByLine[f.Line] = f
		if f.OWASP == "" {
			t.Errorf("JS 污点发现缺 OWASP 映射: %+v", f)
		}
	}
	if hitByLine[2].Rule != "JS-TAINT-sql" {
		t.Errorf("第 2 行带返回值赋值 db.query 应命中 JS-TAINT-sql: %+v", jsFs)
	}
	if hitByLine[3].Rule != "JS-TAINT-eval" {
		t.Errorf("第 3 行直接 source 进赋值 eval 应命中 JS-TAINT-eval: %+v", jsFs)
	}
	if hitByLine[5].Rule != "JS-TAINT-sql" {
		t.Errorf("第 5 行局部净化后的混合 SQL 仍应命中 JS-TAINT-sql: %+v", jsFs)
	}
	if _, ok := hitByLine[7]; ok {
		t.Errorf("第 7 行行内 parseInt(safeId) 应被正确剥离，不应误报: %+v", hitByLine[7])
	}
	if hitByLine[8].Rule != "JS-TAINT-sql" || hitByLine[8].Match != "uid" {
		t.Errorf("第 8 行 parseInt(safeId) 后紧跟 run(uid) 不得吞掉 uid: %+v", jsFs)
	}

	javaSrc := []string{
		`String id = request.getParameter("id");`,
		`ResultSet rs = stmt.executeQuery("SELECT * FROM u WHERE id=" + id);`,
	}
	javaFs := langTaintFile("A.java", javaSrc, "java")
	if len(javaFs) != 1 || javaFs[0].Rule != "JAVA-TAINT-sql" || javaFs[0].OWASP == "" {
		t.Fatalf("Java 带返回值赋值 executeQuery 应命中 JAVA-TAINT-sql: %+v", javaFs)
	}

	goSrc := []string{
		`body, err := io.ReadAll(r.Body)`,
		`cmd := exec.Command("sh", "-c", string(body))`,
		`p := r.FormValue("f")`,
		`html := template.HTML(p)`,
		`data, _ := os.ReadFile(p)`,
	}
	goFs := langTaintFile("a.go", goSrc, "go")
	gotGo := map[string]Finding{}
	for _, f := range goFs {
		gotGo[f.Rule] = f
		if f.OWASP == "" {
			t.Errorf("Go 污点发现 %s 缺 OWASP 映射", f.Rule)
		}
	}
	for _, want := range []string{"GO-TAINT-cmd", "GO-TAINT-xss", "GO-TAINT-path"} {
		if _, ok := gotGo[want]; !ok {
			t.Errorf("Go 多值赋值/带返回值 sink 应命中 %s（实得 %+v）", want, goFs)
		}
	}
}

// TestLangTaintGoQueryIsNotSQLSink 回归：`r.URL.Query()` / `u.Query()` 是
// url.Values 的取值方法（零参数），不是 SQL sink。此前 `\.Query\(` 把每个
// 读查询参数的 Go handler 都报成「污点流入 sql」（本仓自扫 41 条误报，
// 全是 `q := r.URL.Query().Get("q")` 这类）。
func TestLangTaintGoQueryIsNotSQLSink(t *testing.T) {
	src := []string{
		`q := strings.TrimSpace(r.URL.Query().Get("q"))`,
		`_ = q`,
		`vals := r.URL.Query()`,
		`if got := u.Query().Get(field); got != value {`,
		`	_ = got`,
		`}`,
		`db.Query("select 1")`,
	}
	if fs := langTaintFile("a.go", src, "go"); len(fs) != 0 {
		t.Fatalf("零参数 Query() 不应被当作 SQL sink：%+v", fs)
	}
	// 真正带参数的 SQL 调用仍必须命中（不能为了压误报把 sink 削没）。
	src2 := []string{
		`id := r.URL.Query().Get("id")`,
		`db.Query("select " + id)`,
	}
	if fs := langTaintFile("a.go", src2, "go"); len(fs) != 1 || fs[0].Rule != "GO-TAINT-sql" {
		t.Fatalf("带参数的 SQL 调用仍应命中 GO-TAINT-sql：%+v", fs)
	}
}
