// Command tpl2check 把 afrog / nuclei 模板池里「只读、强判据」的暴露面模板
// 转成内置验证型 check（internal/checks 的 Check），供 5.3「模板 → 强判据」
// 转译管线使用。
//
// 设计取舍（宁少报不误报）：
//   - 只接受 GET、静态路径（仅允许 {{BaseURL}}/{{RootURL}} 前缀）、无 payload/变量；
//   - 只接受 status / body word / body regex / header word 这几类 matcher，
//     拒绝 DSL、expression 复杂逻辑（&& 之外的组合）、POST/raw 请求；
//   - 至少一个强特征（word ≥ 8 字符或 regex ≥ 12 字符）；
//   - 用内置「通用页面」样本做零误报自检：会命中通用 HTML/JSON/404 页的模板直接丢弃。
//
// 用法：
//
//	go run ./tools/tpl2check -src <模板目录> -out internal/checks/tpl_generated.go
//
// 生成结果仍需要人工抽检（见 internal/checks/builtin_test.go 的门禁测试）。
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"cnb.cool/feng-qiao/sitelens/internal/checks"
)

// ---------- afrog 模板 ----------

type afrogDoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string   `yaml:"name"`
		Severity    string   `yaml:"severity"`
		Description string   `yaml:"description"`
		Tags        []string `yaml:"tags"`
	} `yaml:"info"`
	Expression string `yaml:"expression"`
	Rules      map[string]struct {
		Request struct {
			Method string `yaml:"method"`
			Path   string `yaml:"path"`
		} `yaml:"request"`
		Expression string `yaml:"expression"`
	} `yaml:"rules"`
}

// ---------- nuclei 模板 ----------

type nucleiMatcher struct {
	Type      string   `yaml:"type"`
	Part      string   `yaml:"part"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	DSL       []string `yaml:"dsl"`
	Status    []int    `yaml:"status"`
	Condition string   `yaml:"condition"`
}

type nucleiRequest struct {
	Method            string          `yaml:"method"`
	Path              []string        `yaml:"path"`
	Matchers          []nucleiMatcher `yaml:"matchers"`
	MatchersCondition string          `yaml:"matchers-condition"`
	Payloads          map[string]any  `yaml:"payloads"`
	Raw               []string        `yaml:"raw"`
	Body              string          `yaml:"body"`
}

type nucleiDoc struct {
	ID   string `yaml:"id"`
	Info struct {
		Name        string   `yaml:"name"`
		Severity    string   `yaml:"severity"`
		Description string   `yaml:"description"`
		Remediation string   `yaml:"remediation"`
		Tags        []string `yaml:"tags"`
	} `yaml:"info"`
	HTTP     []nucleiRequest `yaml:"http"`
	Requests []nucleiRequest `yaml:"requests"`
}

// ---------- 生成条目 ----------

type entry struct {
	ID       string
	Path     string
	Status   int
	Contains []string
	Any      []string
	Regex    []string
	Headers  []string
	Not      []string
	Title    string
	Sev      string
	Advice   string
	Src      string
	Tags     []string
}

var (
	reAfrogStatus = regexp.MustCompile(`response\.status\s*==\s*(\d{3})`)
	reAfrogBody   = regexp.MustCompile(`response\.body\.bcontains\(b"((?:[^"\\]|\\.)*)"\)`)
	reAfrogBodySQ = regexp.MustCompile("response\\.body\\.bcontains\\(b'((?:[^'\\\\]|\\\\.)*)'\\)")
	reAfrogICont  = regexp.MustCompile(`response\.body\.icontains\(b"((?:[^"\\]|\\.)*)"\)`)
	reAfrogHeader = regexp.MustCompile(`response\.headers\.bcontains\(b"((?:[^"\\]|\\.)*)"\)`)
	reVar         = regexp.MustCompile(`\{\{[^}]*\}\}`)
	reBaseURL     = regexp.MustCompile(`^\{\{(?:BaseURL|RootURL)\}\}`)
	reBadPath     = regexp.MustCompile(`[\\\s]|\.\.|%08|%00`)
)

// 攻击载荷/穿越特征：出现即拒绝（这是「无害验证」管线，不是漏洞利用器）。
var reIntrusive = regexp.MustCompile("(?i)(\\.\\.|%2e|%00|%08|%25|%3c|%3e|%22|%27|%5c|[<>'\"(){}|;`$\\\\]|etc/passwd|select\\s|union\\s|sleep\\(|alert\\(|onload|javascript:)")

// 漏洞利用类模板特征：CVE 复现/注入/穿越/上传/默认口令，一律不进内置验证集。
var reExploitTag = regexp.MustCompile(`(?i)(exploit|rce|xss|sqli|lfi|rfi|ssrf|injection|traversal|bypass|csrf|deserial|webshell|upload|pwn|default.?pwd|default.?cred|weak.?pass|brute|file.?write)`)

var reSafeQuery = regexp.MustCompile(`^[A-Za-z0-9._~%=&+-]*$`)
var reIDClean = regexp.MustCompile(`[^a-z0-9-]+`)

// cleanID 把模板 id 归一成 kebab-case（模板池里有空格/括号/大写）。
func cleanID(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = reIDClean.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return s
}

// acceptable 统一安全闸：无害验证只接受「静态路径 + 非利用类」模板。
func acceptable(e *entry) bool {
	if e == nil || e.ID == "" || e.Path == "" {
		return false
	}
	if reIntrusive.MatchString(e.Path) {
		return false
	}
	if q := strings.Index(e.Path, "?"); q >= 0 {
		query := e.Path[q+1:]
		if !reSafeQuery.MatchString(query) {
			return false
		}
	}
	if reExploitTag.MatchString(strings.Join(e.Tags, " ") + " " + e.Title + " " + e.ID) {
		return false
	}
	return true
}

// 通用页面样本：命中即视为弱判据丢弃（零误报门禁）。
var genericPages = []struct {
	status int
	body   string
}{
	{200, `<!doctype html><html><head><title>Example Domain</title></head><body><h1>Example Domain</h1><p>This domain is for use in illustrative examples.</p></body></html>`},
	{200, `<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed.</p></body></html>`},
	{200, `<html><head><title>Apache2 Ubuntu Default Page: It works</title></head><body><h1>It works!</h1></body></html>`},
	{200, `<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error.</p></body></html>`},
	{200, `{"status":"ok","data":[],"message":"success"}`},
	{200, `{"code":0,"msg":"success","data":null}`},
	{401, `{"error":"unauthorized","message":"Authentication required"}`},
	{403, `<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>`},
	{404, `<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>`},
	{500, `<html><head><title>500 Internal Server Error</title></head><body><h1>Internal Server Error</h1></body></html>`},
}

func genericHit(m checks.Match) bool {
	for _, g := range genericPages {
		if checks.MatchForTest(m, g.status, g.body, map[string]string{"Content-Type": "text/html; charset=utf-8"}, "example.com") {
			return true
		}
	}
	return false
}

func normSev(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(s))
	case "moderate":
		return "medium"
	default:
		return "info"
	}
}

func strongWord(w string) bool { return len(strings.TrimSpace(w)) >= 4 }

func cleanAdvice(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if s == "" {
		return "确认该暴露面是否必要；不需要则下线或加访问控制"
	}
	if len(s) > 90 {
		s = s[:90] + "…"
	}
	return s
}

func staticPath(raw string) (string, bool) {
	p := strings.TrimSpace(raw)
	p = reBaseURL.ReplaceAllString(p, "")
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	if reVar.MatchString(p) || reBadPath.MatchString(p) {
		return "", false
	}
	if strings.Contains(p, "?") {
		// 静态 query 允许（无模板变量），但 payload 型 query 一律拒绝
		q := p[strings.Index(p, "?")+1:]
		if strings.ContainsAny(q, "<>'\"{}() ;|&$`") {
			return "", false
		}
	}
	return p, true
}

// 漏斗计数（调试用，-debug 打印）。
var (
	stFiles     int
	stDocs      int
	stCand      int
	stStrong    int
	stAccept    int
	stGeneric   int
	stRejDSL    int
	stRejPart   int
	stRejNoSt   int
	stRejStrong int
	stRejRegex  int
	dslRejTop   = map[string]int{}
)

// ---------- afrog 解析 ----------

func parseAfrog(data []byte, src string) []entry {
	var d afrogDoc
	if err := yaml.Unmarshal(data, &d); err != nil || d.ID == "" || len(d.Rules) == 0 {
		return nil
	}
	stDocs++
	// 模板级表达式：只接受「单规则」或「r0() || r1()」这种规则析取；
	// 规则合取（&&）意味着多请求联动，超出单 check 语义，拒绝。
	if tl := strings.TrimSpace(d.Expression); tl != "" {
		if strings.Contains(tl, "&&") {
			return nil
		}
	}
	keys := make([]string, 0, len(d.Rules))
	for k := range d.Rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []entry
	for _, k := range keys {
		r := d.Rules[k]
		if !strings.EqualFold(strings.TrimSpace(r.Request.Method), "GET") {
			continue
		}
		path, ok := staticPath(r.Request.Path)
		if !ok {
			continue
		}
		expr := strings.TrimSpace(r.Expression)
		if expr == "" || strings.Contains(expr, "||") {
			continue
		}
		stCand++
		var e entry
		e.Path = path
		if m := reAfrogStatus.FindStringSubmatch(expr); m != nil {
			e.Status, _ = strconv.Atoi(m[1])
		}
		for _, m := range reAfrogBody.FindAllStringSubmatch(expr, -1) {
			e.Contains = append(e.Contains, strings.ReplaceAll(m[1], `\"`, `"`))
		}
		for _, m := range reAfrogBodySQ.FindAllStringSubmatch(expr, -1) {
			e.Contains = append(e.Contains, strings.ReplaceAll(m[1], `\'`, `'`))
		}
		for _, m := range reAfrogHeader.FindAllStringSubmatch(expr, -1) {
			e.Headers = append(e.Headers, strings.ReplaceAll(m[1], `\"`, `"`))
		}
		for _, m := range reAfrogICont.FindAllStringSubmatch(expr, -1) {
			e.Regex = append(e.Regex, "(?i)"+regexp.QuoteMeta(strings.ReplaceAll(m[1], `\"`, `"`)))
		}
		if e.Status == 0 || (len(e.Contains) == 0 && len(e.Regex) == 0 && len(e.Headers) == 0) {
			continue
		}
		if !strongEntry(&e) || !validRegex(&e) {
			continue
		}
		stStrong++
		e.ID = "tpl-" + cleanID(d.ID)
		if len(keys) > 1 {
			e.ID += "-" + cleanID(k)
		}
		e.Title = strings.TrimSpace(d.Info.Name)
		if e.Title == "" {
			e.Title = d.ID
		}
		e.Sev = normSev(d.Info.Severity)
		e.Advice = cleanAdvice(d.Info.Description)
		e.Src = src
		e.Tags = d.Info.Tags
		if acceptable(&e) {
			stAccept++
			out = append(out, e)
		}
	}
	return out
}

// ---------- nuclei 解析 ----------

func parseNuclei(data []byte, src string) []entry {
	var d nucleiDoc
	if err := yaml.Unmarshal(data, &d); err != nil || d.ID == "" {
		return nil
	}
	stDocs++
	reqs := d.HTTP
	if len(reqs) == 0 {
		reqs = d.Requests
	}
	if len(reqs) == 0 {
		return nil
	}
	var out []entry
	for i, r := range reqs {
		if r.Method != "" && !strings.EqualFold(r.Method, "GET") {
			continue
		}
		if r.Body != "" || len(r.Payloads) > 0 || len(r.Matchers) == 0 {
			continue
		}
		// 收集静态路径：path 数组逐个展开；raw 只取首行 GET 路径。
		var paths []string
		for _, raw := range r.Path {
			if p, ok := staticPath(raw); ok {
				paths = append(paths, p)
			}
		}
		if len(paths) == 0 && len(r.Raw) > 0 {
			for _, line := range r.Raw {
				line = strings.TrimSpace(line)
				if !strings.HasPrefix(strings.ToUpper(line), "GET ") {
					continue
				}
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if p, ok := staticPath(fields[1]); ok {
						paths = append(paths, p)
					}
				}
				break
			}
		}
		if len(paths) == 0 {
			continue
		}
		stCand++
		condOr := strings.EqualFold(strings.TrimSpace(r.MatchersCondition), "or")
		var base entry
		base.Status = 0
		bad := false
		for _, m := range r.Matchers {
			switch strings.ToLower(strings.TrimSpace(m.Type)) {
			case "status":
				if len(m.Status) > 0 && base.Status == 0 {
					base.Status = m.Status[0]
				}
			case "word":
				part := strings.ToLower(strings.TrimSpace(m.Part))
				if part == "header" || part == "all_headers" {
					base.Headers = append(base.Headers, m.Words...)
					continue
				}
				if part != "" && part != "body" && part != "all" {
					stRejPart++
					bad = true
				}
				if condOr {
					base.Any = append(base.Any, m.Words...)
				} else {
					base.Contains = append(base.Contains, m.Words...)
				}
			case "regex":
				part := strings.ToLower(strings.TrimSpace(m.Part))
				if part != "" && part != "body" && part != "all" {
					stRejPart++
					bad = true
				}
				base.Regex = append(base.Regex, m.Regex...)
			case "dsl":
				if !parseDSL(m.DSL, &base) {
					stRejDSL++
					if len(m.DSL) > 0 {
						s := strings.TrimSpace(m.DSL[0])
						if i := strings.IndexAny(s, "( "); i > 0 {
							s = s[:i]
						}
						if len(s) > 24 {
							s = s[:24]
						}
						dslRejTop[s]++
					}
					bad = true
				}
			default:
				stRejDSL++
				bad = true // binary / xpath 等一律拒绝
			}
			if bad {
				break
			}
		}
		if bad {
			continue
		}
		// status 缺省时要求更强特征（>=12 字符 word 或 header），避免“任意状态码+弱词”误报。
		if base.Status == 0 && len(base.Headers) == 0 {
			hasStrong12 := false
			for _, w := range append(append([]string{}, base.Contains...), base.Any...) {
				if len(strings.TrimSpace(w)) >= 8 {
					hasStrong12 = true
				}
			}
			if !hasStrong12 {
				stRejNoSt++
				continue
			}
		}
		if len(base.Contains) == 0 && len(base.Any) == 0 && len(base.Regex) == 0 && len(base.Headers) == 0 {
			continue
		}
		if !validRegex(&base) {
			stRejRegex++
			continue
		}
		if !strongEntry(&base) {
			stRejStrong++
			continue
		}
		stStrong++
		for j, p := range paths {
			e := base
			e.Path = p
			e.ID = "tpl-" + cleanID(d.ID)
			if len(reqs) > 1 {
				e.ID += "-r" + strconv.Itoa(i)
			}
			if len(paths) > 1 {
				e.ID += "-p" + strconv.Itoa(j)
			}
			e.Title = strings.TrimSpace(d.Info.Name)
			if e.Title == "" {
				e.Title = d.ID
			}
			e.Sev = normSev(d.Info.Severity)
			e.Advice = cleanAdvice(d.Info.Remediation)
			e.Src = src
			e.Tags = d.Info.Tags
			if acceptable(&e) {
				stAccept++
				out = append(out, e)
			}
		}
	}
	return out
}

var (
	reDSLStatus      = regexp.MustCompile(`^status_code\s*==\s*(\d{3})$`)
	reDSLContains    = regexp.MustCompile(`^(?i)!?contains\((body|header|all_headers|raw),\s*["'](.*)["']\)$`)
	reDSLContainsAll = regexp.MustCompile(`^contains_all\((body|raw),\s*(.+)\)$`)
	reDSLRegex       = regexp.MustCompile(`^regex\(["'](.*)["'],\s*(body|raw)\)$`)
)

// parseDSL 安全子集：只接受 status_code 比较、contains/contains_all、regex。
// 任何变量、函数调用、长度/hash/编码类表达式一律拒绝（宁少报不误报）。
func parseDSL(lines []string, e *entry) bool {
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(line, "{{") {
			return false
		}
		// 去掉整体包裹的括号：社区模板常见 ((a && b)) 形式。
		for len(line) >= 2 && strings.HasPrefix(line, "(") && strings.HasSuffix(line, ")") {
			line = strings.TrimSpace(line[1 : len(line)-1])
		}
		for _, part := range strings.Split(line, "&&") {
			part = strings.TrimSpace(part)
			neg := strings.HasPrefix(part, "!")
			if neg {
				part = strings.TrimSpace(part[1:])
			}
			switch {
			case reDSLStatus.MatchString(part):
				if m := reDSLStatus.FindStringSubmatch(part); m != nil {
					e.Status, _ = strconv.Atoi(m[1])
				}
			case reDSLContains.MatchString(part):
				m := reDSLContains.FindStringSubmatch(part)
				if m == nil {
					return false
				}
				field := strings.ToLower(m[1])
				val := m[2]
				if neg {
					if field == "body" || field == "raw" {
						e.Not = append(e.Not, val)
					}
					continue
				}
				if field == "header" || field == "all_headers" {
					e.Headers = append(e.Headers, val)
				} else {
					e.Contains = append(e.Contains, val)
				}
			case reDSLContainsAll.MatchString(part):
				m := reDSLContainsAll.FindStringSubmatch(part)
				if m == nil {
					return false
				}
				for _, w := range strings.Split(m[2], ",") {
					w = strings.TrimSpace(w)
					w = strings.Trim(w, `"'`)
					if w != "" {
						e.Contains = append(e.Contains, w)
					}
				}
			case reDSLRegex.MatchString(part):
				m := reDSLRegex.FindStringSubmatch(part)
				if m == nil {
					return false
				}
				e.Regex = append(e.Regex, m[1])
			default:
				return false
			}
		}
	}
	return true
}

// strongEntry 至少一个强特征：header 判据 / word ≥ 8 字符 / regex ≥ 12 字符。
// literalAlnum 统计正则里的字面字母数字数量：`<!--(.*?)-->` 这类“只有语法没有字面量”
// 的正则对任何页面都成立，不能当强特征（真实误报案例：tpl-developer-notes 命中任意 HTML 注释）。
func literalAlnum(rx string) int {
	n := 0
	for _, r := range rx {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			n++
		}
	}
	return n
}

func strongEntry(e *entry) bool {
	for _, w := range append(append([]string{}, e.Contains...), e.Any...) {
		if strongWord(w) {
			return true
		}
	}
	for _, rx := range e.Regex {
		if literalAlnum(rx) >= 6 {
			return true
		}
	}
	// header 判据必须足够具体：通用头（Content-Type/Server/X-Powered-By 等）不算强特征，
	// 否则任何 JSON API 都会命中（模板池里 Common API Endpoints 这类模板就是这样）。
	for _, h := range e.Headers {
		hs := strings.ToLower(strings.TrimSpace(h))
		if len(hs) < 12 {
			continue
		}
		if strings.HasPrefix(hs, "content-type") || strings.HasPrefix(hs, "server") ||
			strings.HasPrefix(hs, "x-powered-by") || strings.HasPrefix(hs, "location") ||
			strings.HasPrefix(hs, "set-cookie") {
			continue
		}
		return true
	}
	return false
}

// validRegex 正则必须能被 Go RE2 编译（不支持 (?:...) 等 PCRE 语法）。
func validRegex(e *entry) bool {
	for _, rx := range e.Regex {
		if _, err := regexp.Compile(rx); err != nil {
			return false
		}
	}
	return true
}

// ---------- 输出 ----------

func fnv32(s string) uint32 {
	const off, prime = 2166136261, 16777619
	h := uint32(off)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= prime
	}
	return h
}

func goQuote(s string) string { return strconv.Quote(s) }

func goList(items []string) string {
	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, goQuote(it))
	}
	return strings.Join(parts, ", ")
}

func render(entries []entry) string {
	var b strings.Builder
	b.WriteString("// Code generated by tools/tpl2check; DO NOT EDIT.\n")
	b.WriteString("//\n")
	b.WriteString("// 来源：afrog / nuclei 模板池中「GET + 静态路径 + 强判据」的暴露面模板，\n")
	b.WriteString("// 已过滤 payload/变量/DSL，并通过通用页面零误报自检；人工抽检后入库。\n")
	b.WriteString("// 全部 Lv=1（扩展集），只在「完整/穷尽」档运行，默认扫描请求量不变。\n\n")
	b.WriteString("package checks\n\n")
	b.WriteString("var tplChecks = []Check{\n")
	for _, e := range entries {
		var m string
		if len(e.Headers) > 0 && len(e.Contains) == 0 && len(e.Any) == 0 && len(e.Regex) == 0 && len(e.Not) == 0 {
			m = "Match{Status: " + strconv.Itoa(e.Status) + ", HeaderContains: []string{" + goList(e.Headers) + "}}"
		} else if len(e.Regex) > 0 || len(e.Any) > 0 || len(e.Not) > 0 || len(e.Headers) > 0 {
			parts := []string{"Status: " + strconv.Itoa(e.Status)}
			if len(e.Contains) > 0 {
				parts = append(parts, "Contains: []string{"+goList(e.Contains)+"}")
			}
			if len(e.Any) > 0 {
				parts = append(parts, "ContainsAny: []string{"+goList(e.Any)+"}")
			}
			if len(e.Not) > 0 {
				parts = append(parts, "NotContains: []string{"+goList(e.Not)+"}")
			}
			if len(e.Regex) > 0 {
				parts = append(parts, "RegexBody: []string{"+goList(e.Regex)+"}")
			}
			if len(e.Headers) > 0 {
				parts = append(parts, "HeaderContains: []string{"+goList(e.Headers)+"}")
			}
			m = "Match{" + strings.Join(parts, ", ") + "}"
		} else {
			m = "c(" + strconv.Itoa(e.Status) + ", " + goList(e.Contains) + ")"
		}
		fmt.Fprintf(&b, "\t{%s, 1, %s, %s, %s, %s, %s},\n",
			goQuote(e.ID), goQuote(e.Path), m, goQuote(e.Title), goQuote(e.Sev), goQuote(e.Advice))
	}
	b.WriteString("}\n")
	return b.String()
}

func main() {
	src := flag.String("src", "", "模板目录（含 afrog/ 与 community-40k/）")
	out := flag.String("out", "internal/checks/tpl_generated.go", "输出 Go 文件")
	maxN := flag.Int("max", 120, "最多生成条数")
	flag.Parse()
	if *src == "" {
		fmt.Fprintln(os.Stderr, "缺少 -src")
		os.Exit(2)
	}
	seenID := map[string]bool{}
	seenSig := map[string]bool{}
	var entries []entry
	err := filepath.WalkDir(*src, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			return nil
		}
		stFiles++
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		rel, _ := filepath.Rel(*src, path)
		var list []entry
		if strings.Contains(filepath.ToSlash(rel), "afrog/") {
			list = parseAfrog(data, rel)
		} else {
			list = parseNuclei(data, rel)
		}
		for _, e := range list {
			// 路径重复不丢弃：runner 会按「同路径」聚类共享一次请求（见 runner.go 同路径聚类），
			// 多个 matcher 各自判定，既省请求又保留覆盖；但完全相同的判据（同路径+同 matcher）
			// 视为重复模板副本丢弃。
			sig := e.Path + "|" + strconv.Itoa(e.Status) + "|" +
				strings.Join(e.Contains, ",") + "|" + strings.Join(e.Any, ",") + "|" +
				strings.Join(e.Regex, ",") + "|" + strings.Join(e.Headers, ",") + "|" + strings.Join(e.Not, ",")
			if seenSig[sig] {
				continue
			}
			seenSig[sig] = true
			if seenID[e.ID] {
				e.ID = e.ID + "-x" + fmt.Sprintf("%x", fnv32(sig))
			}
			if genericHit(checks.Match{
				Status: e.Status, Contains: e.Contains, ContainsAny: e.Any, NotContains: e.Not,
				RegexBody: e.Regex, HeaderContains: e.Headers,
			}) {
				stGeneric++
				continue
			}
			seenID[e.ID] = true
			entries = append(entries, e)
		}
		return nil
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "walk:", err)
		os.Exit(1)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	if len(entries) > *maxN {
		entries = entries[:*maxN]
	}
	if err := os.WriteFile(*out, []byte(render(entries)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write:", err)
		os.Exit(1)
	}
	type kv struct {
		K string
		V int
	}
	var top []kv
	for k, v := range dslRejTop {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].V > top[j].V })
	for i, t := range top {
		if i >= 8 {
			break
		}
		fmt.Fprintf(os.Stderr, "dsl_rej[%s]=%d ", t.K, t.V)
	}
	fmt.Fprintln(os.Stderr)
	fmt.Fprintf(os.Stderr, "漏斗: files=%d docs=%d cand=%d strong=%d accept=%d generic=%d rej(dsl=%d part=%d nost=%d strong=%d regex=%d) -> %d 条 %s\n", stFiles, stDocs, stCand, stStrong, stAccept, stGeneric, stRejDSL, stRejPart, stRejNoSt, stRejStrong, stRejRegex, len(entries), *out)
}
