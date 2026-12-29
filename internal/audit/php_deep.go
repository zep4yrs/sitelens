// PHP 白盒纵深：语句级判定（跨行 SQL 拼接、包装函数污点、凭据与口令落盘）。
//
// 行级规则/污点追踪按「一行一个判断」工作，PHP 站最常见的几类写法恰好
// 跨行：
//
//	$sql = "SELECT * FROM sys_user
//	        WHERE username = '$username'";   // 拼接在第 2 行
//	$res = raw_query($sql);                   // sink 是自己写的包装函数
//
// 本文件把这些语句先按分号拼回整句（跳过字符串内的分号），再做判定；
// 包装函数（函数体内调 SQL sink、参数直传）在全仓库范围先收集一遍。
package audit

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// sqlSinkRe 视为 SQL 执行终点的调用形态（含 PHP 常见的 multi_query）。
// 不含 ->prepare：绑定参数的预处理是安全写法，不把包装函数判成注入点。
var sqlSinkRe = regexp.MustCompile(`(?i)(?:->|::)\s*(?:query|multi_query|exec)\s*\(|\bmysqli?_multi?_?query\s*\(|\bpg_query\s*\(`)

var funcDeclRe = regexp.MustCompile(`(?i)\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)`)

// backupSourceExt 备份文件 → 源语言扩展名（无点）。非备份文件返回 ""。
// 覆盖 `db.php.bak` / `db.php.bak2` / `db.php~` / `db.php.old` / `db.php.orig` /
// `db.php.save` / `db.php.swp` / `db.php.txt`（源码备份常被改成 .txt）。
func backupSourceExt(path string) string {
	name := strings.ToLower(filepath.Base(path))
	exts := []string{"php", "py", "js", "ts", "java", "go", "inc"}
	for _, e := range exts {
		marker := "." + e
		idx := strings.LastIndex(name, marker)
		if idx < 0 {
			continue
		}
		tail := name[idx+len(marker):]
		if tail == "" {
			return "" // 正常源文件
		}
		if isBackupTail(tail) {
			return e
		}
	}
	// `db.bak` / `config.old` 这类不带语言后缀的备份：按文件名里出现过的
	// 语言线索判断不了，直接跳过（不猜语言，宁缺不误）。
	return ""
}

// isBackupTail 后缀尾巴是否备份标记：`.bak` `.bak2` `~` `.old` `.orig` `.save`
// `.swp` `.copy` `.txt` `.1` 等。
func isBackupTail(tail string) bool {
	t := tail
	for _, mark := range []string{".bak", ".old", ".orig", ".save", ".sav", ".swp", ".swo", ".copy", ".tmp", ".temp", ".txt", ".dist"} {
		if strings.HasPrefix(t, mark) {
			return true
		}
	}
	if t == "~" || strings.HasPrefix(t, "~") {
		return true
	}
	// `.1` `.2` 这类数字序号备份
	if len(t) > 1 && t[0] == '.' {
		allDigit := true
		for _, r := range t[1:] {
			if r < '0' || r > '9' {
				allDigit = false
				break
			}
		}
		if allDigit {
			return true
		}
	}
	return false
}

// phpStatements 把 php 源码按语句拼回整句，返回 (语句文本, 起始行号)。
// 行内字符串里的分号不算语句结束——数引号状态即可（不解析 heredoc）。
func phpStatements(lines []string) []phpStmt {
	var out []phpStmt
	var buf []string
	start := 0
	inBlock := false
	for i, raw := range lines {
		trimmed := strings.TrimSpace(stripPHPComment(raw, &inBlock))
		if trimmed == "" && len(buf) == 0 {
			continue
		}
		if len(buf) == 0 {
			start = i + 1
		}
		buf = append(buf, trimmed)
		joined := strings.Join(buf, " ")
		if statementEnds(joined) {
			out = append(out, phpStmt{text: joined, line: start})
			buf = nil
		}
	}
	if len(buf) > 0 {
		out = append(out, phpStmt{text: strings.Join(buf, " "), line: start})
	}
	return out
}

// stripPHPComment 剥掉行内/整行注释（// # 与跨行 /* ... */），字符串内的不动。
// inBlock 记录是否仍在块注释里（跨行传递）。
func stripPHPComment(line string, inBlock *bool) string {
	var b strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if *inBlock {
			if c == '*' && i+1 < len(line) && line[i+1] == '/' {
				*inBlock = false
				i++
			}
			continue
		}
		switch {
		case c == '\\' && (inSingle || inDouble):
			b.WriteByte(c)
			if i+1 < len(line) {
				i++
				b.WriteByte(line[i])
			}
			continue
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		}
		if !inSingle && !inDouble {
			if c == '/' && i+1 < len(line) && line[i+1] == '*' {
				*inBlock = true
				i++
				continue
			}
			if (c == '/' && i+1 < len(line) && line[i+1] == '/') || c == '#' {
				break // 行注释：其后整段丢弃
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

// statementEnds 语句是否在该行结束（引号外出现 ; 或以 { } 结尾）。
func statementEnds(s string) bool {
	inSingle, inDouble := false, false
	last := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && (inSingle || inDouble):
			i++ // 跳过转义字符
			continue
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		}
		if inSingle || inDouble {
			continue
		}
		if c == ';' || c == '{' || c == '}' {
			last = c
		}
		if c != ' ' && c != '\t' {
			if c == ';' {
				return true
			}
		}
	}
	if !inSingle && !inDouble {
		// 块边界（函数/if 头）也视为语句结束，避免把整个函数体拼成一句
		t := strings.TrimRight(s, " \t")
		if strings.HasSuffix(t, "{") || strings.HasSuffix(t, "}") {
			return true
		}
	}
	_ = last
	return false
}

// phpStmt 一条拼好的 PHP 语句 + 起始行号。
type phpStmt struct {
	text string
	line int
}

// collectPHPSQLWrappers 全仓库收集「SQL 包装函数」名：函数体里调 SQL sink、
// 且参数直接进 sink 的自定义函数（如 `function raw_query($sql) { ... ->multi_query($sql) }`）。
// 这类函数的调用点就是注入点，但 sink 名单里没有它的名字。
func collectPHPSQLWrappers(files []string) map[string]bool {
	out := map[string]bool{}
	for _, fp := range files {
		ext := strings.ToLower(filepath.Ext(fp))
		if ext != ".php" && backupSourceExt(fp) != "php" {
			continue
		}
		data, err := os.ReadFile(fp)
		if err != nil {
			continue
		}
		body := string(data)
		for _, m := range funcDeclRe.FindAllStringSubmatchIndex(body, -1) {
			name := body[m[2]:m[3]]
			params := body[m[4]:m[5]]
			brace := strings.Index(body[m[1]:], "{")
			if brace < 0 {
				continue
			}
			block := funcBody(body[m[1]+brace:])
			if !sqlSinkRe.MatchString(block) {
				continue
			}
			for _, p := range strings.Split(params, ",") {
				p = strings.TrimSpace(p)
				if p == "" {
					continue
				}
				pv := p
				if i := strings.IndexAny(p, "= "); i > 0 {
					pv = strings.TrimSpace(p[:i])
				}
				if pv == "" || pv == "..." {
					continue
				}
				if strings.Contains(block, pv) {
					out[strings.ToLower(name)] = true
					break
				}
			}
		}
	}
	return out
}

// funcBody 从 `{` 起按花括号配平截出函数体（不解析字符串里的括号，够用）。
func funcBody(s string) string {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[:i+1]
			}
		}
	}
	return s
}

// phpPlainPwdStore 判定一条 SQL 语句是否把明文口令写进库：
// INSERT INTO ... password ... 且值里是变量插值、又没有 password_hash/md5 等散列。
var (
	insertPwdRe = regexp.MustCompile(`(?is)\b(?:insert\s+into|update)\b[^;]*\b(?:password|passwd|pwd)\b`)
	hashCallRe  = regexp.MustCompile(`(?i)password_hash\s*\(|\bmd5\s*\(|\bsha1\s*\(|\bcrypt\s*\(`)
	interpRe    = regexp.MustCompile(`\$[A-Za-z_][A-Za-z0-9_]*|\{\$`)
)

// phpPlainPwdStores 找出「明文口令落库」的语句语句行。
func phpPlainPwdStores(lines []string) []phpStmt {
	var out []phpStmt
	for _, st := range phpStatements(lines) {
		if !insertPwdRe.MatchString(st.text) {
			continue
		}
		if !interpRe.MatchString(st.text) || hashCallRe.MatchString(st.text) {
			continue
		}
		if !sqlSinkRe.MatchString(st.text) && !strings.Contains(strings.ToLower(st.text), "insert into") &&
			!strings.Contains(strings.ToLower(st.text), "update ") {
			continue
		}
		out = append(out, st)
	}
	return out
}

// phpWrapperFinding 语句级污点 + 包装函数判定。
//
// 覆盖行级规则/TAINT-lite 看不到的形态：SQL 由跨行拼接或变量拼装而成，
// sink 是项目自己写的包装函数（如 raw_query），或内联 SQL 里嵌了污点变量。
func phpWrapperFinding(rel string, lines []string, wrappers map[string]bool) []Finding {
	var out []Finding
	if len(wrappers) == 0 {
		return out
	}
	// 一次编译合并正则：包装函数名并集（每个文件只编译一次）。
	names := make([]string, 0, len(wrappers))
	for w := range wrappers {
		names = append(names, regexp.QuoteMeta(w))
	}
	wrappersRe := regexp.MustCompile(`(?i)\b(?:` + strings.Join(names, "|") + `)\s*\(`)
	tainted := map[string]bool{}
	for _, st := range phpStatements(lines) {
		code := st.text
		// 1) 赋值：右值含污点源，或含已污点变量的插值/拼接（按 SQL 通道剥离净化调用）
		if m := phpAssignRe.FindStringSubmatch(code); m != nil {
			op, rhs := m[2], m[3]
			if !strings.HasPrefix(rhs, "=") {
				name := "$" + m[1]
				cleanRHS := stripSanitizedCallsForChannel(rhs, chSQL)
				if phpSrcRe.MatchString(cleanRHS) || phpInterpolatesTainted(cleanRHS, tainted) {
					tainted[name] = true
				} else if op != ".=" {
					delete(tainted, name)
				}
			}
		}
		// 2) sink：包装函数调用 / SQL 语句内嵌污点变量（仅剥离 SQL 通道净化器）
		scan := stripSanitizedCallsForChannel(code, chSQL)
		if isFuncDeclStmt(scan) {
			continue // 函数定义本身不是调用点
		}
		if !wrappersRe.MatchString(scan) {
			continue
		}
		for v := range tainted {
			if !hasPHPVar(scan, v) {
				continue
			}
			out = append(out, Finding{
				Rule: "PHP-SQLWRAP", Severity: "high",
				Title:   "自定义 SQL 包装函数接收用户输入（SQL 注入）",
				File:    rel,
				Line:    st.line,
				Snippet: truncateStr(code, 160),
				Match:   v,
				Advice:  "包装函数不改变注入风险：改用 PDO/mysqli 预处理绑定参数，或对输入做类型转换/白名单校验",
				OWASP:   owaspInjection,
			})
			break
		}
	}
	return out
}

// isFuncDeclStmt 该语句是否为函数定义（`function foo(...) {`）。
func isFuncDeclStmt(s string) bool {
	return funcDeclRe.MatchString(s) && strings.Contains(strings.ToLower(s), "function")
}

// hasPHPVar 以完整 PHP 变量词边界判断文本中是否引用变量 v（避免 $id 误命中 $identity）。
func hasPHPVar(text, v string) bool {
	for _, w := range phpWordRe.FindAllString(text, -1) {
		if w == v {
			return true
		}
	}
	return false
}

// countPHPVar 统计文本中完整 PHP 变量 v 的出现次数。
func countPHPVar(text, v string) int {
	n := 0
	for _, w := range phpWordRe.FindAllString(text, -1) {
		if w == v {
			n++
		}
	}
	return n
}

// phpInterpolatesTainted 右值是否引用了已污点变量（字符串插值或拼接，按变量词边界判定）。
func phpInterpolatesTainted(rhs string, tainted map[string]bool) bool {
	for _, w := range phpWordRe.FindAllString(rhs, -1) {
		if tainted[w] {
			return true
		}
	}
	return false
}

// roleAssignedUnused 角色变量取了会话角色却整文件再无引用（纵向越权线索）。
// 返回变量名与行号；无此形态返回空。
var roleAssignRe = regexp.MustCompile(`^\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*\$_(?:SESSION|COOKIE)\s*\[\s*['"](?:role_id|role|user_role|is_admin|level)['"]\s*\]`)

func roleAssignedUnused(lines []string) (string, int) {
	for i, line := range lines {
		m := roleAssignRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		v := "$" + m[1]
		uses := 0
		for _, l := range lines {
			uses += countPHPVar(l, v)
		}
		if uses <= 1 { // 只有赋值那一处
			return v, i + 1
		}
	}
	return "", 0
}
