// Package audit 本地源码静态审计（规则驱动 SAST-lite）。
//
// runAudit(目录) 按规则扫描文本源码返回发现列表。规则覆盖：危险函数、
// SQL 拼接、弱哈希、硬编码密钥、反序列化、路径穿越、命令注入、
// XSS、调试残留。跳过 vendor/依赖与二进制文件。
// 定位是「辅助人工复查的线索」而非漏洞判决——每条发现带行号与修复建议。
// 移植自 python 分支 scanner/audit.py（污点分析模块暂未迁移，见对照表）。
package audit

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"cnb.cool/feng-qiao/sitelens/internal/autofix"
	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/model"
)

// rule 审计规则（id, 严重度, 语言, 标题, 正则, 修复建议, OWASP 映射）。
type rule struct {
	ID     string
	Sev    string
	Lang   string // 文件后缀（无点），"*" = 全部
	Title  string
	Re     *regexp.Regexp
	Advice string
	// OWASP OWASP Top 10:2021 映射（如 "A03:2021 Injection"）；空 = 未映射。
	// 由 owaspOf(id) 查表填充，输出到 JSON Finding.owasp 与 SARIF properties。
	OWASP string
	// Raw 命中判定不做 PHP 净化器剥离。默认（false）先抹掉已净化的调用再匹配；
	// 「凭据字面量/明文口令回显/备份文件」这类规则的对象不是请求参数，剥离
	// 只会让 `htmlspecialchars($row['password'])` 漏报。
	Raw bool
	// SourceGate 非 nil 时该规则只对「源码命中此正则」的文件生效。
	// 用于按 import 判定同一函数名的来源（如 Go `rand.` 来自 math/rand 还是
	// crypto/rand：同一行 `rand.Read(b)` 在两种文件里语义相反）。
	SourceGate *regexp.Regexp
}

func mustRule(id, sev, lang, title, pattern, advice string) rule {
	return rule{ID: id, Sev: sev, Lang: lang, Title: title,
		Re: regexp.MustCompile("(?i)" + pattern), Advice: advice, OWASP: owaspOf(id)}
}

// mustCaseRule 同 mustRule，但保留大小写敏感（供云厂商密钥前缀等大小写敏感模式使用）。
func mustCaseRule(id, sev, lang, title, pattern, advice string) rule {
	return rule{ID: id, Sev: sev, Lang: lang, Title: title,
		Re: regexp.MustCompile(pattern), Advice: advice, OWASP: owaspOf(id)}
}

// mustRawRule 同 mustRule，但命中判定跳过 PHP 净化器剥离（见 rule.Raw）。
func mustRawRule(id, sev, lang, title, pattern, advice string) rule {
	r := mustRule(id, sev, lang, title, pattern, advice)
	r.Raw = true
	return r
}

// auditRules = 基础规则（PY/JS/PHP/GEN）+ AU-02 扩展规则（Java/Go/TS/密钥前缀）
// + PHP 纵深规则（rules_php.go）。
var auditRules = append(append(baseAuditRules, au02Rules...), phpRules...)

var baseAuditRules = []rule{
	mustRule("PY-EVAL", "high", "py", "使用 eval 动态执行", `(?:^|[^.\w])eval\s*\(`,
		"改用 ast.literal_eval 或显式解析，eval 可执行任意代码"),
	mustRule("PY-EXEC", "high", "py", "使用 exec 动态执行", `\bexec\s*\(`,
		"避免 exec；确需动态执行时严格白名单校验输入"),
	mustRule("PY-PICKLE", "high", "py", "反序列化 pickle/yaml.load",
		`pickle\.loads?\s*\(|yaml\.load\s*\(`,
		"pickle 只用于可信数据；yaml.load 必须 Loader=yaml.SafeLoader"),
	mustRule("PY-OSPOPEN", "high", "py", "os.system/popen 命令注入", `os\.(system|popen)\s*\(`,
		"改用 subprocess + 参数列表（shell=False），禁止拼接命令"),
	mustRule("PY-SQLFMT", "high", "py", "SQL 字符串拼接/format",
		`execute\s*\(\s*[fF]?['"](SELECT|INSERT|UPDATE|DELETE)[^'"]*['"]\s*%|\bexecute\s*\(\s*[fF]["']`,
		"全部改占位符 %s 参数绑定，禁止 f-string/format 拼 SQL"),
	mustRule("PY-MD5", "medium", "py", "弱哈希 MD5/SHA1（安全用途）", `hashlib\.(md5|sha1)\s*\(`,
		"口令存储改 bcrypt/argon2；完整性校验改 SHA-256"),
	mustRule("PY-SECRET", "high", "py", "疑似硬编码密钥/口令",
		`(password|passwd|secret|api_key|apikey|token)\s*=\s*['"][^'"]{8,}['"]`,
		"凭据移入环境变量或密钥服务，代码不出现字面量"),
	mustRule("PY-DEBUG", "low", "py", "调试残留 debug=True/断点", `debug\s*=\s*True|set_trace\s*\(`,
		"生产关闭 debug；提交前移除断点"),
	mustRule("PY-TEMPFILE", "low", "py", "临时文件可预测（tempfile 名猜用）",
		`tempfile\.(mktemp|NamedTemporaryFile)\s*\(`, "mktemp 有竞态，改 mkstemp"),
	mustRule("PY-RAND", "medium", "py", "安全场景使用随机库 random",
		`\brandom\.(random|randint|choice)\s*\(`, "令牌/密钥类用途改 secrets 模块"),
	mustRule("JS-EVAL", "high", "js", "eval/new Function 动态执行", `\beval\s*\(|new\s+Function\s*\(`,
		"改 JSON.parse 或显式逻辑，eval 是 XSS 注入终点"),
	mustRule("JS-INNERHTML", "medium", "js", "innerHTML 直接赋值（XSS 风险）", `\.innerHTML\s*=`,
		"改 textContent；必须插入 HTML 时先做消毒（DOMPurify）"),
	mustRule("JS-SECRET", "high", "js", "前端疑似硬编码密钥",
		`(apikey|api_key|secret|access_token)\s*[:=]\s*['"][A-Za-z0-9_\-]{16,}['"]`,
		"前端密钥天然泄露，改服务端代理"),
	mustRule("PHP-CMD", "high", "php", "命令执行函数", `\b(system|exec|shell_exec|passthru|popen)\s*\(`,
		"禁用或严格白名单校验后调用"),
	mustRule("PHP-INCLUDE", "medium", "php", "动态包含（文件包含风险）", `(include|require)\s*\(?\s*\$`,
		"包含路径固定化，禁止变量拼接"),
	mustRule("GEN-IP", "low", "*", "源码含内网 IP 地址",
		`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b`,
		"确认是否应暴露内部拓扑信息"),
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "__pycache__": true, ".idea": true,
	"venv": true, ".venv": true, "vendor": true, "dist": true, "build": true,
	"data": true, "reference": true, ".mimosa": true,
}

var textExt = map[string]bool{
	".py": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true,
	".php": true, ".java": true, ".go": true,
	".cs": true, ".csx": true,
	".c": true, ".h": true, ".cc": true, ".cpp": true, ".cxx": true, ".hpp": true,
	".vue": true, ".svelte": true,
	".rb": true, ".html": true, ".htm": true, ".css": true, ".scss": true, ".xml": true,
	".json": true, ".yaml": true,
	".yml": true, ".md": true, ".txt": true, ".sql": true, ".sh": true,
	".env": true, ".ini": true, ".cfg": true,
}

// Finding 一条审计发现（JSON 对齐 Python；AU-02 增 owasp additive 字段）。
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Snippet  string `json:"snippet"`
	Match    string `json:"match"`
	Advice   string `json:"advice"`
	// OWASP OWASP Top 10:2021 映射（AU-02，additive；未映射规则省略）。
	OWASP string `json:"owasp,omitempty"`
}

// Report 审计报告。
type Report struct {
	Findings      []Finding      `json:"findings"`
	Files         int            `json:"files"`
	Lines         int            `json:"lines"`
	BySeverity    map[string]int `json:"by_severity"`
	RuleLanguages []string       `json:"rule_languages,omitempty"`
	// 25A 源码预览（server 侧填充，audit 引擎不感知）：
	// Sources 为文本源码相对路径；Contents 为 UTF-8 文本全量内容（不截断——
	// 用户拍板；单文件上限由上传/解压 8MB 闸门把守，总量可控）。
	// 二进制不回传；内容仅回传发起审计的用户，服务端仍审计后即删。
	Sources  []string          `json:"sources,omitempty"`
	Contents map[string]string `json:"contents,omitempty"`
	// AU-02/03 additive 字段（指针 + omitempty：未启用时输出逐字节不变）。
	BaselineIgnored *int                 `json:"baseline_ignored,omitempty"` // --baseline 过滤条数
	Diff            *DiffResult          `json:"diff,omitempty"`             // --diff 与上次报告对比
	SCA             *SCAReport           `json:"sca,omitempty"`              // --sca 依赖清单
	Waived          *WaiverReport        `json:"waived,omitempty"`           // AU-04 豁免（配置/内联）
	Suggestions     []autofix.Suggestion `json:"suggestions,omitempty"`
	AutoFix         *autofix.Summary     `json:"autofix,omitempty"`
	// Only allow generated edits to reach SARIF, never those read from old JSON.
	sarifFixes bool
}

// CollectSources 遍历审计目录，产出文本源码相对路径列表与内容映射（25A 源码预览）。
// 含 NUL 或非 UTF-8 的二进制不入树不回传；文本文件**全量回传，不截断**
// （用户拍板：拒绝截断——单文件上限由上传/解压 8MB 闸门把守，总量可控）。
func CollectSources(root string) (sources []string, contents map[string]string) {
	contents = map[string]string{}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return nil // 二进制：不入树不回传
		}
		sources = append(sources, rel)
		contents[rel] = string(data)
		return nil
	})
	sort.Strings(sources)
	return sources, contents
}

// Run 审计目录或单文件（既有行为不变；AU-02/03 附加能力见 RunWithOptions）。
func Run(root string, cfg config.AuditConfig, onProgress func(done, total int, msg string)) (*Report, error) {
	return run(root, cfg, RunOptions{}, onProgress, nil)
}

func auditRuleLanguage(ext string) string {
	switch ext {
	case "py":
		return "Python"
	case "js", "ts":
		return "JavaScript / TypeScript"
	case "java":
		return "Java"
	case "go":
		return "Go"
	case "php":
		return "PHP"
	case "cs":
		return "C# / .NET"
	case "cxx":
		return "C / C++"
	default:
		return ""
	}
}

// run 是 Run 的核心实现。wb 非空时（P4）顺带把白盒发现实体化进图；
// opts 为零值时行为与旧实现逐字节一致（AU-02/03 全部关闭）。
func run(root string, cfg config.AuditConfig, opts RunOptions,
	onProgress func(done, total int, msg string), wb *model.ScanGraph) (*Report, error) {
	if cfg.MaxFileKB <= 0 {
		cfg.MaxFileKB = 8192 // 审计读入上限 8MB；CollectSources 预览为全量回传（不截断），总量由上传/解压 8MB 闸门把守
	}
	if cfg.MaxFiles <= 0 {
		cfg.MaxFiles = 5000
	}
	if cfg.MaxFindingsPerRule <= 0 {
		cfg.MaxFindingsPerRule = 500
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}

	var files []string
	if info.IsDir() {
		err = filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return nil // 单项失败不阻塞
			}
			name := d.Name()
			if d.IsDir() {
				if skipDirs[name] && p != root {
					return filepath.SkipDir
				}
				return nil
			}
			if textExt[strings.ToLower(filepath.Ext(name))] || backupSourceExt(name) != "" {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	} else {
		files = []string{root}
	}
	if len(files) > cfg.MaxFiles {
		files = files[:cfg.MaxFiles]
	}

	rep := &Report{Findings: []Finding{}, BySeverity: map[string]int{
		"high": 0, "medium": 0, "low": 0}}
	// PHP 自定义 SQL 包装函数名（全仓库收集一次，供语句级污点判定用）
	phpWrappers := collectPHPSQLWrappers(files)
	ruleHits := map[string]int{}
	ruleLanguages := map[string]bool{}
	inlineWaivers := map[string]map[int][]string{} // 文件（相对路径）→ 行号 → 规则模式
	taintHits := 0
	for i, fp := range files {
		st, serr := os.Stat(fp)
		if serr != nil || st.Size() > int64(cfg.MaxFileKB)*1024 {
			continue
		}
		// 25A：finding 路径写相对斜杠路径（与 sources/contents 同键）——
		// 前端标注/跳转按此对齐；绝对路径+反斜杠曾致标注映射失败。
		// 单文件审计（root==fp）时 Rel 返回 "."，不是可用路径：退化到基名
		// （JSON 的 file 与 SARIF 的 artifactLocation.uri 都依赖它）。
		rel, rerr := filepath.Rel(root, fp)
		if rerr != nil || rel == "." {
			rel = filepath.Base(fp)
		}
		rel = filepath.ToSlash(rel)
		data, rerr := os.ReadFile(fp)
		if rerr != nil {
			continue
		}
		rep.Lines += strings.Count(string(data), "\n") + 1
		ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(fp)), ".")
		// 备份源码（db.php.bak / config.php~ / index.php.old）按源语言跑规则：
		// 这类文件往往带完整凭据且可直接被 Web 下载，是常见泄露面。
		if src := backupSourceExt(fp); src != "" {
			ext = src
		}
		// AU-02：tsx/jsx 归一到 ts/js，使 TS/JS 规则覆盖 React 扩展名。
		ruleExt := ext
		switch ext {
		case "tsx":
			ruleExt = "ts"
		case "jsx":
			ruleExt = "js"
		case "vue", "svelte":
			ruleExt = "js"
		case "htm":
			ruleExt = "html"
		case "scss":
			ruleExt = "css"
		case "csx":
			ruleExt = "cs"
		case "c", "h", "cc", "cpp", "cxx", "hpp":
			ruleExt = "cxx"
		}
		if language := auditRuleLanguage(ruleExt); language != "" {
			ruleLanguages[language] = true
		}
		lines := strings.Split(string(data), "\n")
		// AU-04 内联豁免：注释里的 `sitelens:ignore` 指令（同行/下一行）。
		if strings.Contains(string(data), "sitelens:ignore") {
			if w := collectInlineWaivers(lines); len(w) > 0 {
				inlineWaivers[rel] = w
			}
		}

		// AST 污点分析（4.0 P3，opt-in：config audit.ast_enabled 且 CGO 构建）。
		// 与下方行级规则并存：AST 命中是附加发现（AST-<sink>），
		// 行级正则/TAINT-lite 作为兜底始终运行——既有发现不变。
		if cfg.ASTEnabled {
			astFind, an := astAnalyze(fp, data, cfg.MaxFindingsPerRule)
			for _, f := range astFind {
				// AST 发现此前写绝对路径，与行级规则口径不一致（同一份报告里
				// 两种路径形态会破坏前端标注与 SARIF uri 归一）；统一为相对路径
				f.File = rel
				rep.Findings = append(rep.Findings, f)
			}
			if wb != nil && an != nil {
				emitASTFacts(wb, fp, an)
			}
		}

		// PHP 语句级纵深：跨行 SQL 拼接 + 自定义 SQL 包装函数污点
		if ruleExt == "php" {
			for _, f := range phpWrapperFinding(rel, lines, phpWrappers) {
				if ruleHits[f.Rule] >= cfg.MaxFindingsPerRule {
					break
				}
				ruleHits[f.Rule]++
				rep.Findings = append(rep.Findings, f)
				if wb != nil {
					emitLineFact(wb, fp, f.Rule, f.Severity, f.Title, f.Snippet, f.Line)
				}
			}
			for _, st := range phpPlainPwdStores(lines) {
				if ruleHits["PHP-PLAINPWD-STORE"] >= cfg.MaxFindingsPerRule {
					break
				}
				ruleHits["PHP-PLAINPWD-STORE"]++
				f := Finding{
					Rule: "PHP-PLAINPWD-STORE", Severity: "high",
					Title: "SQL 语句把口令原文写入数据库（未散列）",
					File:  rel, Line: st.line,
					Snippet: truncateStr(st.text, 160), Match: "password",
					Advice: "口令入库前用 password_hash() 散列，校验用 password_verify()",
					OWASP:  owaspOf("PHP-PLAINPWD-STORE"),
				}
				rep.Findings = append(rep.Findings, f)
				if wb != nil {
					emitLineFact(wb, fp, f.Rule, f.Severity, f.Title, f.Snippet, f.Line)
				}
			}
			if v, ln := roleAssignedUnused(lines); v != "" {
				rep.Findings = append(rep.Findings, Finding{
					Rule: "PHP-AUTHZ", Severity: "medium",
					Title: "会话角色赋给了变量却未做任何校验（纵向越权线索）",
					File:  rel, Line: ln,
					Snippet: truncateStr(strings.TrimSpace(lines[ln-1]), 160), Match: v,
					Advice: "权限判定必须在服务端做：按会话角色白名单放行，缺失即 403",
					OWASP:  owaspOf("PHP-AUTHZ"),
				})
			}
		}

		// TAINT-lite：污点数据流追踪（行级近似；py/php/js/ts/java/go）
		if taintHits < cfg.MaxFindingsPerRule {
			var tf []Finding
			switch ext {
			case "php":
				tf = phpTaintFile(fp, lines)
			case "py":
				tf = taintFile(fp, lines)
			case "js", "ts", "jsx", "tsx", "java", "go":
				tf = langTaintFile(fp, lines, tailLangExt(ext))
			}
			for _, f := range tf {
				if taintHits >= cfg.MaxFindingsPerRule {
					break
				}
				f.File = rel // 同上：统一相对路径
				rep.Findings = append(rep.Findings, f)
				taintHits++
			}
		}

		for _, r := range auditRules {
			if r.Lang != "*" && r.Lang != ruleExt {
				continue
			}
			if r.SourceGate != nil && !r.SourceGate.Match(data) {
				continue // 按来源判定适用面（如 Go 弱随机仅在 math/rand 文件里成立）
			}
			for n, line := range lines {
				// 净化器降噪（仅 PHP）：行级正则不看上下文，`echo
				// htmlspecialchars($_GET['x'])` 会照样命中 PHP-XSS。判定前把
				// 「净化器调用整体」抹成占位符；snippet 仍取原行（可读性不变）。
				evalLine := line
				if ruleExt == "php" && !r.Raw {
					var done bool
					evalLine, done = phpSanitizedLineForRule(line, r.ID)
					if done {
						continue
					}
				}
				if m := r.Re.FindString(evalLine); m != "" {
					if ruleHits[r.ID] >= cfg.MaxFindingsPerRule {
						break
					}
					ruleHits[r.ID]++
					snippet := truncateStr(strings.TrimSpace(line), 160)
					mt := truncateStr(m, 60)
					rep.Findings = append(rep.Findings, Finding{
						Rule: r.ID, Severity: r.Sev, Title: r.Title,
						File: rel, Line: n + 1, Snippet: snippet,
						Match: mt, Advice: r.Advice, OWASP: r.OWASP,
					})
					// P4：白盒发现实体化（行级线索 → evidence + vuln_node）。
					if wb != nil {
						emitLineFact(wb, fp, r.ID, r.Sev, r.Title, snippet, n+1)
					}
				}
			}
		}
		// AU-02 密钥扫描增强：高熵字面量动态检测（GEN-ENTROPY）。
		// 只把键名写进 Match/Snippet，密钥值不落报告（避免二次泄露）。
		if ruleHits["GEN-ENTROPY"] < cfg.MaxFindingsPerRule {
			for n, line := range lines {
				if ruleHits["GEN-ENTROPY"] >= cfg.MaxFindingsPerRule {
					break
				}
				key, ok := scanHighEntropySecret(line)
				if !ok {
					continue
				}
				ruleHits["GEN-ENTROPY"]++
				rep.Findings = append(rep.Findings, Finding{
					Rule: "GEN-ENTROPY", Severity: "high",
					Title: "高熵字符串疑似硬编码密钥",
					File:  rel, Line: n + 1,
					Snippet: key + ` = "<高熵值已脱敏>"`,
					Match:   key + "=***",
					Advice:  "确认是否为真实凭据：立即轮换并移入环境变量/密钥服务，不得写入源码",
					OWASP:   owaspOf("GEN-ENTROPY"),
				})
			}
		}
		if onProgress != nil {
			onProgress(i+1, len(files), filepath.Base(fp))
		}
	}

	// AU-04 豁免：配置级 + 内联指令，命中即移出 findings 但留痕（Report.Waived）。
	if kept, waived := waiveFindings(rep.Findings, cfg.Waivers, inlineWaivers); waived != nil {
		rep.Findings = kept
		rep.Waived = waived
	}

	sevRank := map[string]int{"high": 0, "medium": 1, "low": 2}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		fi, fj := rep.Findings[i], rep.Findings[j]
		if sevRank[fi.Severity] != sevRank[fj.Severity] {
			return sevRank[fi.Severity] < sevRank[fj.Severity]
		}
		if fi.File != fj.File {
			return fi.File < fj.File
		}
		return fi.Line < fj.Line
	})
	for _, f := range rep.Findings {
		rep.BySeverity[f.Severity]++
	}
	for language := range ruleLanguages {
		rep.RuleLanguages = append(rep.RuleLanguages, language)
	}
	sort.Strings(rep.RuleLanguages)
	rep.Files = len(files)
	// AU-02/03 附加处理：基线/更新基线/diff/SCA（RunOptions 零值时零副作用）。
	if err := applyRunOptions(rep, root, opts); err != nil {
		return nil, err
	}
	return rep, nil
}
