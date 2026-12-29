// AU-03 SCA（软件成分分析）依赖清单解析。
//
// 解析审计目录内的三类依赖清单：
//   - go.mod                （Go 模块，require 单行/块语法）
//   - package-lock.json     （npm v1 dependencies / v2+ packages）
//   - requirements*.txt     （PyPI，只认 name==version 精确版本）
//   - composer.lock         （Packagist，packages / packages-dev 的 name+version）
//
// 漏洞查询：有 OSV 库才查。库来源按优先级：环境变量 SITLENS_OSV_DB →
// 仓库约定路径 data/osv_db.json / data/state/osv_db.json → **随包内嵌库**
// （internal/audit/osvdb/osv_db.json，go:embed：二进制自带一份高频包漏洞库，
// 任何工作目录都查得到，不再依赖用户自己同步）。三者都没有时才
// status="unknown"，只输出依赖清单并明确标注漏洞状态未知——不联网、不臆造
// 漏洞。本地库格式（最小 JSON）：
//
//	{"vulns":[{"id":"GHSA-xxxx","summary":"...","severity":"high",
//	           "ecosystem":"Go","package":"golang.org/x/text",
//	           "affected":">=0.3.0,<0.3.8"}]}
//
// affected 为 "*" 表示该生态/包的所有版本受影响；为空视为影响范围未知，
// 不盲目命中（防止缺区间记录对所有已修复版本误报）；其余复用
// versioncmp.VersionIn 的区间语法（>=x,<y / <=x / =x 等）。
package audit

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/versioncmp"
)

const (
	scaMaxManifests = 50   // 单次审计最多解析的清单文件数
	scaMaxDeps      = 5000 // 依赖条目上限（防超大锁文件拖垮报告）
	// scaOSVDBEnv 本地 OSV 库路径环境变量（显式指定优先）。
	scaOSVDBEnv = "SITLENS_OSV_DB"
)

// scaOSVDBDefaults 仓库内约定本地 OSV 库候选路径（相对进程 CWD）。
var scaOSVDBDefaults = []string{
	filepath.Join("data", "osv_db.json"),
	filepath.Join("data", "state", "osv_db.json"),
}

// SCAVuln 一条依赖漏洞（来自本地 OSV 库）。
type SCAVuln struct {
	ID       string `json:"id"`
	Summary  string `json:"summary,omitempty"`
	Severity string `json:"severity,omitempty"`
	Affected string `json:"affected,omitempty"`
}

// SCADependency 一条依赖（跨清单去重后）。
type SCADependency struct {
	Ecosystem string    `json:"ecosystem"` // Go | npm | PyPI | Packagist
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"` // 精确版本；空 = 无法比对
	Spec      string    `json:"spec,omitempty"`    // 原始约束（requirements 非 == 时）
	Direct    bool      `json:"direct,omitempty"`  // go.mod 直接依赖（无 // indirect）
	Sources   []string  `json:"sources,omitempty"` // 相对路径清单文件
	Status    string    `json:"status"`            // checked | unknown
	Vulns     []SCAVuln `json:"vulns,omitempty"`
}

// SCAReport SCA 结果（挂到 Report.SCA，additive）。
type SCAReport struct {
	Status       string          `json:"status"` // queried（有本地 OSV 库）| unknown
	Note         string          `json:"note,omitempty"`
	OSVSource    string          `json:"osv_source,omitempty"`
	Files        []string        `json:"files,omitempty"`
	Total        int             `json:"total"`
	Vulnerable   int             `json:"vulnerable,omitempty"`
	ByEcosystem  map[string]int  `json:"by_ecosystem,omitempty"`
	Dependencies []SCADependency `json:"dependencies,omitempty"`
}

// osvDB 本地 OSV 库最小结构。
type osvDB struct {
	Vulns []osvRecord `json:"vulns"`
}

type osvRecord struct {
	ID        string `json:"id"`
	Summary   string `json:"summary"`
	Severity  string `json:"severity"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Affected  string `json:"affected"`
}

// scaRoot 单文件审计时以所在目录为清单发现根（目录审计用根本身）。
func scaRoot(root string) string {
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return filepath.Dir(root)
	}
	return root
}

// ScanDependencies 扫描 root 内依赖清单；有本地 OSV 库时标注漏洞，
// 否则 status=unknown（只输出清单，不产生漏洞结论）。永不返回 error：
// 清单解析失败记入 Note，审计主流程不被 SCA 拖垮。
func ScanDependencies(root string) *SCAReport {
	rep := &SCAReport{ByEcosystem: map[string]int{}}
	manifests := findManifests(root)
	if len(manifests) == 0 {
		rep.Status = "unknown"
		rep.Note = "未发现 go.mod / package-lock.json / requirements*.txt / composer.lock；无依赖可分析"
		return rep
	}
	var deps []SCADependency
	var parseErrs []string
	for _, mf := range manifests {
		data, err := os.ReadFile(mf.abs)
		if err != nil {
			parseErrs = append(parseErrs, mf.rel+": 读取失败")
			continue
		}
		switch mf.kind {
		case "gomod":
			deps = append(deps, parseGoMod(data, mf.rel)...)
		case "npmlock":
			got, perr := parsePackageLock(data, mf.rel)
			if perr != nil {
				parseErrs = append(parseErrs, mf.rel+": "+perr.Error())
				continue
			}
			deps = append(deps, got...)
		case "requirements":
			deps = append(deps, parseRequirements(data, mf.rel)...)
		case "composerlock":
			got, perr := parseComposerLock(data, mf.rel)
			if perr != nil {
				parseErrs = append(parseErrs, mf.rel+": "+perr.Error())
				continue
			}
			deps = append(deps, got...)
		}
		rep.Files = append(rep.Files, mf.rel)
	}
	deps = mergeDeps(deps)
	if len(deps) > scaMaxDeps {
		deps = deps[:scaMaxDeps]
		parseErrs = append(parseErrs, fmt.Sprintf("依赖超过上限 %d，已截断", scaMaxDeps))
	}

	db, dbPath := loadLocalOSVDB()
	if db == nil {
		rep.Status = "unknown"
		rep.Note = "未发现本地 OSV 库（可设 " + scaOSVDBEnv +
			" 指向 JSON 漏洞库）；依赖清单已输出，漏洞状态 unknown"
	} else {
		rep.Status = "queried"
		rep.OSVSource = dbPath
	}
	if len(parseErrs) > 0 {
		if rep.Note != "" {
			rep.Note += "；"
		}
		rep.Note += strings.Join(parseErrs, "；")
	}

	for i := range deps {
		d := &deps[i]
		rep.ByEcosystem[d.Ecosystem]++
		if db == nil || d.Version == "" {
			d.Status = "unknown" // 无库/无精确版本：状态未知，不臆造
			continue
		}
		d.Status = "checked"
		for _, rec := range db.Vulns {
			if !scaSamePackage(rec, *d) {
				continue
			}
			// 仅显式 "*" 或合法受影响区间才判定命中；affected 为空表示区间缺失，
			// 不再盲目通配所有版本（避免已修复版本产生大面积误报）。
			if strings.TrimSpace(rec.Affected) == "" || !versioncmp.VersionIn(d.Version, rec.Affected) {
				continue
			}
			d.Vulns = append(d.Vulns, SCAVuln{
				ID: rec.ID, Summary: rec.Summary,
				Severity: rec.Severity, Affected: rec.Affected,
			})
		}
		if len(d.Vulns) > 0 {
			sort.Slice(d.Vulns, func(a, b int) bool { return d.Vulns[a].ID < d.Vulns[b].ID })
			rep.Vulnerable++
		}
	}
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		return deps[i].Version < deps[j].Version
	})
	sort.Strings(rep.Files)
	rep.Dependencies = deps
	rep.Total = len(deps)
	return rep
}

var pypiNormRe = regexp.MustCompile(`[-_.]+`)

// normalizePackageName 按生态归一化包名：PyPI 遵循 PEP 503 将连续 `-` / `_` / `.`
// 折为单个 `-`，其余生态按小写匹配。
func normalizePackageName(eco, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if strings.EqualFold(strings.TrimSpace(eco), "PyPI") {
		n = pypiNormRe.ReplaceAllString(n, "-")
	}
	return n
}

// scaSamePackage 依赖与本地库记录是否同一生态+包名（PyPI 做 PEP 503 归一化）。
func scaSamePackage(rec osvRecord, d SCADependency) bool {
	if rec.ID == "" || rec.Package == "" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(rec.Ecosystem), d.Ecosystem) {
		return false
	}
	return normalizePackageName(d.Ecosystem, rec.Package) == normalizePackageName(d.Ecosystem, d.Name)
}

// scaManifest 一个待解析清单。
type scaManifest struct {
	abs  string
	rel  string
	kind string // gomod | npmlock | requirements | composerlock
}

// findManifests 遍历 root 收集依赖清单（跳过 vendor/node_modules 等目录）。
func findManifests(root string) []scaManifest {
	var out []scaManifest
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if err == nil && d.IsDir() && p != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if len(out) >= scaMaxManifests {
			return filepath.SkipAll
		}
		base := strings.ToLower(d.Name())
		kind := ""
		switch {
		case base == "go.mod":
			kind = "gomod"
		case base == "package-lock.json":
			kind = "npmlock"
		case base == "requirements.txt" ||
			(strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")):
			kind = "requirements"
		case base == "composer.lock":
			kind = "composerlock"
		}
		if kind == "" {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		out = append(out, scaManifest{abs: p, rel: filepath.ToSlash(rel), kind: kind})
		return nil
	})
	return out
}

// parseGoMod 解析 go.mod 的 require 与 replace（单行与块语法），标记 // indirect，
// 并将 replace 替换应用到最终模块名与版本上（本地路径替换清空版本避免误报旧版本）。
func parseGoMod(data []byte, source string) []SCADependency {
	type goRepTarget struct {
		name  string
		ver   string
		local bool
	}
	var out []SCADependency
	repExact := map[string]goRepTarget{} // "old@ver" -> target
	repAny := map[string]goRepTarget{}   // "old" -> target

	isBlockOpen := func(line, kw string) bool {
		if !strings.HasPrefix(line, kw) {
			return false
		}
		rest := strings.TrimSpace(line[len(kw):])
		return rest == "("
	}
	parseReplaceEntry := func(fields []string) {
		arrow := -1
		for i, f := range fields {
			if f == "=>" {
				arrow = i
				break
			}
		}
		if arrow < 1 || arrow+1 >= len(fields) {
			return
		}
		lhs := fields[:arrow]
		rhs := fields[arrow+1:]
		oldName := lhs[0]
		oldVer := ""
		if len(lhs) >= 2 {
			oldVer = lhs[1]
		}
		newTarget := rhs[0]
		var target goRepTarget
		if strings.HasPrefix(newTarget, ".") || strings.HasPrefix(newTarget, "/") ||
			strings.HasPrefix(newTarget, `\`) || (len(newTarget) >= 2 && newTarget[1] == ':') ||
			len(rhs) < 2 {
			target = goRepTarget{local: true}
		} else {
			target = goRepTarget{name: newTarget, ver: rhs[1]}
		}
		if oldVer != "" {
			repExact[oldName+"@"+oldVer] = target
		} else {
			repAny[oldName] = target
		}
	}

	mode := "" // "" | "require" | "replace"
	for _, line := range strings.Split(string(data), "\n") {
		raw := line
		t := strings.TrimSpace(raw)
		if i := strings.Index(t, "//"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if t == "" {
			continue
		}
		if mode == "" {
			switch {
			case isBlockOpen(t, "require"):
				mode = "require"
				continue
			case isBlockOpen(t, "replace"):
				mode = "replace"
				continue
			}
		} else if t == ")" {
			mode = ""
			continue
		}

		fields := strings.Fields(t)
		switch mode {
		case "require":
			if len(fields) < 2 {
				continue
			}
			out = append(out, SCADependency{
				Ecosystem: "Go", Name: fields[0], Version: fields[1],
				Direct:  !strings.Contains(raw, "// indirect"),
				Sources: []string{source},
			})
		case "replace":
			parseReplaceEntry(fields)
		default:
			if len(fields) >= 3 && fields[0] == "require" {
				out = append(out, SCADependency{
					Ecosystem: "Go", Name: fields[1], Version: fields[2],
					Direct:  !strings.Contains(raw, "// indirect"),
					Sources: []string{source},
				})
			} else if len(fields) >= 4 && fields[0] == "replace" {
				parseReplaceEntry(fields[1:])
			}
		}
	}

	// 应用 replace 覆盖：具体版本优先，其次按模块名覆盖。
	for i := range out {
		target, ok := repExact[out[i].Name+"@"+out[i].Version]
		if !ok {
			target, ok = repAny[out[i].Name]
		}
		if !ok {
			continue
		}
		if target.local {
			out[i].Spec = "replace(local)"
			out[i].Version = ""
		} else {
			out[i].Name = target.name
			out[i].Version = target.ver
		}
	}
	return out
}

type npmLockDep struct {
	Version      string                `json:"version"`
	Dev          bool                  `json:"dev"`
	Dependencies map[string]npmLockDep `json:"dependencies"`
}

// parsePackageLock 解析 npm package-lock.json（v1 递归 dependencies / v2+ packages 含别名 name）。
func parsePackageLock(data []byte, source string) ([]SCADependency, error) {
	var lock struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
		Dependencies map[string]npmLockDep `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("package-lock.json 解析失败")
	}
	out := make([]SCADependency, 0, len(lock.Packages)+len(lock.Dependencies))
	for key, pkg := range lock.Packages {
		if key == "" { // 根包（被审计项目自身）不计入依赖
			continue
		}
		name := strings.TrimSpace(pkg.Name)
		if name == "" {
			name = npmNameFromPath(key)
		}
		if name == "" || pkg.Version == "" {
			continue
		}
		out = append(out, SCADependency{
			Ecosystem: "npm", Name: name, Version: pkg.Version,
			Sources: []string{source},
		})
	}
	var walkV1 func(deps map[string]npmLockDep)
	walkV1 = func(deps map[string]npmLockDep) {
		for name, dep := range deps {
			if name != "" && dep.Version != "" {
				// v1 结构无 packages 时才有意义；v2+ 两者并存会由 mergeDeps 去重。
				out = append(out, SCADependency{
					Ecosystem: "npm", Name: name, Version: dep.Version,
					Sources: []string{source},
				})
			}
			if len(dep.Dependencies) > 0 {
				walkV1(dep.Dependencies)
			}
		}
	}
	walkV1(lock.Dependencies)
	return out, nil
}

// parseComposerLock 解析 composer.lock：packages（运行依赖）与 packages-dev。
// 只取 name + version（精确版本）；version 为空/非法（如 dev-master 之外的
// 分支别名仍算版本串，原样保留）的条目跳过，避免制造「有依赖无版本」的噪声。
func parseComposerLock(data []byte, source string) ([]SCADependency, error) {
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, fmt.Errorf("composer.lock 解析失败")
	}
	out := make([]SCADependency, 0, len(lock.Packages)+len(lock.PackagesDev))
	add := func(name, version string, direct bool) {
		if name == "" || version == "" {
			return
		}
		out = append(out, SCADependency{
			Ecosystem: "Packagist", Name: name, Version: version,
			Direct: direct, Sources: []string{source},
		})
	}
	for _, p := range lock.Packages {
		add(p.Name, p.Version, true)
	}
	for _, p := range lock.PackagesDev {
		add(p.Name, p.Version, false)
	}
	return out, nil
}

// npmNameFromPath 从 packages 键取包名："node_modules/@scope/x" → "@scope/x"，
// "a/node_modules/b" → "b"；键不含 node_modules 返回空（根/workspace 条目）。
func npmNameFromPath(key string) string {
	idx := strings.LastIndex(key, "node_modules/")
	if idx < 0 {
		return ""
	}
	return key[idx+len("node_modules/"):]
}

// joinRequirementContinuations 拼接 requirements*.txt 中行尾 `\` 续行（如 pip-compile --generate-hashes）。
func joinRequirementContinuations(text string) []string {
	rawLines := strings.Split(text, "\n")
	var out []string
	var cur strings.Builder
	for _, raw := range rawLines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		if strings.HasSuffix(trimmed, `\`) {
			piece := strings.TrimSpace(strings.TrimSuffix(trimmed, `\`))
			if cur.Len() > 0 && piece != "" {
				cur.WriteByte(' ')
			}
			cur.WriteString(piece)
			continue
		}
		if cur.Len() > 0 {
			if trimmed != "" {
				cur.WriteByte(' ')
				cur.WriteString(trimmed)
			}
			out = append(out, cur.String())
			cur.Reset()
		} else {
			out = append(out, trimmed)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// stripRequirementOptions 剥离需求行尾部的 pip 选项（--hash=... / --global-option=... 等）。
func stripRequirementOptions(s string) string {
	for i := 0; i < len(s); i++ {
		if (s[i] == ' ' || s[i] == '\t') && i+2 < len(s) && s[i+1] == '-' && s[i+2] == '-' {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), `\`))
}

// parseRequirements 解析 requirements*.txt：只认 name==version（精确版本）；
// 其它约束（===、>=、~=、无版本）记为 Spec 且 Version 空（漏洞状态 unknown）。
func parseRequirements(data []byte, source string) []SCADependency {
	var out []SCADependency
	for _, t := range joinRequirementContinuations(string(data)) {
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "-") {
			continue
		}
		if i := strings.Index(t, "#"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if i := strings.Index(t, ";"); i >= 0 { // 环境标记
			t = strings.TrimSpace(t[:i])
		}
		t = stripRequirementOptions(t)
		if t == "" {
			continue
		}
		// 先判 `===`（PEP 440 任意字面等号，非版本区间约束），避免被 `==` 提前截出 `=2.0.0`。
		if !strings.Contains(t, "===") {
			if i := strings.Index(t, "=="); i > 0 {
				name := strings.TrimSpace(t[:i])
				ver := stripRequirementOptions(t[i+2:])
				// 去掉 extras：requests[security]==2.0
				if b := strings.IndexByte(name, '['); b > 0 {
					name = name[:b]
				}
				if name == "" || ver == "" {
					continue
				}
				out = append(out, SCADependency{
					Ecosystem: "PyPI", Name: name, Version: ver,
					Sources: []string{source},
				})
				continue
			}
		}
		// 非精确约束：保留名称与原始约束，版本不可比对。
		name, spec := t, ""
		for _, op := range []string{"===", ">=", "<=", "~=", "!=", ">", "<"} {
			if i := strings.Index(name, op); i > 0 {
				spec = strings.TrimSpace(name[i:])
				name = strings.TrimSpace(name[:i])
				break
			}
		}
		if b := strings.IndexByte(name, '['); b > 0 {
			name = name[:b]
		}
		if name == "" {
			continue
		}
		out = append(out, SCADependency{
			Ecosystem: "PyPI", Name: name, Spec: spec,
			Sources: []string{source},
		})
	}
	return out
}

// mergeDeps 按 ecosystem|归一化包名|version 去重并合并来源清单。
func mergeDeps(deps []SCADependency) []SCADependency {
	type key struct{ eco, name, ver, spec string }
	idx := map[key]int{}
	out := make([]SCADependency, 0, len(deps))
	for _, d := range deps {
		k := key{d.Ecosystem, normalizePackageName(d.Ecosystem, d.Name), d.Version, d.Spec}
		if i, ok := idx[k]; ok {
			out[i].Sources = append(out[i].Sources, d.Sources...)
			out[i].Direct = out[i].Direct || d.Direct
			continue
		}
		idx[k] = len(out)
		out = append(out, d)
	}
	for i := range out {
		out[i].Sources = uniqueSorted(out[i].Sources)
	}
	return out
}

// uniqueSorted 去重排序（保持确定性输出）。
func uniqueSorted(in []string) []string {
	set := map[string]bool{}
	for _, s := range in {
		if s != "" {
			set[s] = true
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

//go:embed osvdb/osv_db.json
var embeddedOSVDB []byte

// embeddedOSVSource 内嵌 OSV 库来源标识（写进报告 osv_source）。
const embeddedOSVSource = "embedded:internal/audit/osvdb/osv_db.json"

// loadLocalOSVDB 加载 OSV 库：环境变量 → 仓库约定候选 → 随包内嵌库。
// 返回 nil 表示无库可用（调用方标 unknown）。
func loadLocalOSVDB() (*osvDB, string) {
	if p := strings.TrimSpace(os.Getenv(scaOSVDBEnv)); p != "" {
		if db, err := readOSVDB(p); err == nil {
			return db, p
		}
		return nil, ""
	}
	for _, p := range scaOSVDBDefaults {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if db, err := readOSVDB(p); err == nil {
			return db, p
		}
	}
	// 随包内嵌库：缺字段/坏 JSON 一律当没有（宁少报，不臆造）。
	if db, err := readOSVDBBytes(embeddedOSVDB); err == nil {
		return db, embeddedOSVSource
	}
	return nil, ""
}

// readOSVDB 读取最小本地 OSV 库 JSON。vulns 字段必须存在（空数组 =
// 已查询但无已知漏洞，是合法库）；缺失字段视为格式错误，避免空对象被
// 当成「有库但零漏洞」而误报「已扫」。
func readOSVDB(path string) (*osvDB, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return readOSVDBBytes(data)
}

// readOSVDBBytes 解析 OSV 库字节（文件与内嵌库共用同一套校验）。
func readOSVDBBytes(data []byte) (*osvDB, error) {
	var raw struct {
		Vulns *[]osvRecord `json:"vulns"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw.Vulns == nil {
		return nil, fmt.Errorf("OSV 库缺 vulns 字段")
	}
	return &osvDB{Vulns: *raw.Vulns}, nil
}
