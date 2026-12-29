// 设置页「高级设置」通道：把 .sitelens.yml 里剩余的可调键统一暴露到页面。
//
// 背景（Issue #113）：设置页「引擎配置」此前只覆盖十几个键（crawler.max_pages、
// scan.timeout_sec 等），其余几十个同样影响扫描行为的键（crawler.max_depth、
// dast.max_params、batch.workers、audit.max_files、active.dir_max_paths、
// scan.max_concurrent……）只能手改 yml。逐个手写控件既容易漏，也会让每次新增
// 配置项都要改一遍前端。
//
// 这里用**声明式白名单**统一收口：
//   - 前端从 GET /api/settings 拿 advanced（当前值）+ advanced_fields（字段元数据），
//     动态渲染控件，无需前端硬编码；
//   - PUT /api/settings 的 advanced 段按白名单校验（键未知 / 类型不符 / 越界
//     整单 400），然后写回快照并落 yml。
//
// 白名单是安全边界：只有表里的键可写，不能借 advanced 改任意配置（例如
// web.auth_secret、store.dsn 这类不该由页面改的键一律不在表内）。
package server

import (
	"fmt"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// advField 一个可远程修改的配置键（声明式白名单条目）。
type advField struct {
	Key   string   `json:"key"`   // "scan.max_hops"（段.键，与 yml 一致）
	Group string   `json:"group"` // 页面分组标题
	Label string   `json:"label"` // 控件标签
	Hint  string   `json:"hint"`  // 一行说明
	Kind  string   `json:"kind"`  // int | bool | string | enum | list
	Min   int      `json:"min,omitempty"`
	Max   int      `json:"max,omitempty"`
	Enum  []string `json:"enum,omitempty"`
	// URL 为真时该字符串项需是 http(s) 地址（空值合法）。
	URL bool `json:"url,omitempty"`
	// Reboot 为真表示该项需重启引擎才生效（页面标「重启生效」）。
	Reboot bool `json:"reboot,omitempty"`
	// Default 内置默认值（配置缺省时的取值），设置页「恢复默认」用。
	// 不是当前值 —— 当前值在 GET 的 advanced 段里。
	Default any `json:"default"`
	// Tier 档位：1=基础（平铺）/ 2=进阶（按组折叠）/ 3=专家（默认整块隐藏）。
	// 99 项各自在 advTiers 表里显式标档，漏标会被 TestAdvancedFieldsTiered 拦下。
	Tier int `json:"tier"`
	// Danger 为真：放宽安全闸或主动对外发送数据，必属 T3。
	Danger bool `json:"danger,omitempty"`

	ptr func(*config.Config) any // 取字段地址（*int / *bool / *string / *[]string）
}

const (
	advKindInt    = "int"
	advKindBool   = "bool"
	advKindString = "string"
	advKindEnum   = "enum"
	advKindList   = "list"
)

func advInt(key, group, label, hint string, min, max int, p func(*config.Config) *int) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindInt, Min: min, Max: max, ptr: func(c *config.Config) any { return p(c) }}
}
func advInt64(key, group, label, hint string, min, max int, p func(*config.Config) *int64) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindInt, Min: min, Max: max, ptr: func(c *config.Config) any { return p(c) }}
}
func advBool(key, group, label, hint string, p func(*config.Config) *bool) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindBool, ptr: func(c *config.Config) any { return p(c) }}
}
func advStr(key, group, label, hint string, p func(*config.Config) *string) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindString, ptr: func(c *config.Config) any { return p(c) }}
}
func advEnum(key, group, label, hint string, enum []string, p func(*config.Config) *string) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindEnum, Enum: enum, ptr: func(c *config.Config) any { return p(c) }}
}
func advList(key, group, label, hint string, p func(*config.Config) *[]string) advField {
	return advField{Key: key, Group: group, Label: label, Hint: hint, Kind: advKindList, ptr: func(c *config.Config) any { return p(c) }}
}

// advFields 高级设置白名单（顺序即页面渲染顺序），带档位与默认值。
func advFields() []advField {
	fields := advFieldList()
	def := config.Default()
	for i := range fields {
		f := &fields[i]
		f.Tier = advTiers[f.Key]
		f.Danger = advDanger[f.Key]
		f.Default = advValue(*f, def)
	}
	return fields
}

// advTiers 档位表（Issue #113 分档设计，见 PR 描述）。
//
//	T1 基础：从 advanced 里提到平铺区的四个高频项；
//	T2 进阶：资源上限、并发、超时、各探测开关 —— 按组折叠；
//	T3 专家：放宽安全闸、主动外发、执行外部路径、默认关的发包探测 —— 默认整块隐藏。
var advTiers = map[string]int{
	// T1
	"crawler.max_depth":   1,
	"scan.max_concurrent": 1,
	"scan.rate_mode":      1,
	"checks.level":        1,

	// T3
	"scan.resolve":               3,
	"scan.allow_hosts":           3,
	"scan.user_agent":            3,
	"active.dir_bypass_403":      3,
	"oob.enabled":                3,
	"oob.mode":                   3,
	"oob.callback":               3,
	"oob.csv_path":               3,
	"oob.token_host":             3,
	"oob.max_probes":             3,
	"ssrf.beacon_enabled":        3,
	"ssrf.beacon_base":           3,
	"ssrf.max_probes":            3,
	"batch.webhook_url":          3,
	"batch.use_worker_pool":      3,
	"feedback.endpoint":          3,
	"dast.deep_probes":           3,
	"dast.proto":                 3,
	"dast.deser":                 3,
	"dast.logic":                 3,
	"dast.upload":                3,
	"dast.idor":                  3,
	"crawler.headless_exec_path": 3,
	"checks.nuclei_dir":          3,
	"checks.plugin_dir":          3,
	"active.wordlist_dir":        3,
	"ml.assets_dir":              3,
	"ml.onnxrt_dll":              3,
	"web.shutdown_sec":           3,

	// T2（其余全部显式列出，漏标即测试红）
	"scan.rate_max_rps":                  2,
	"scan.opsec":                         2,
	"scan.preflight":                     2,
	"scan.deep":                          2,
	"scan.max_hops":                      2,
	"scan.max_body_mb":                   2,
	"scan.max_memory_mb":                 2,
	"scan.pages_retained":                2,
	"crawler.headless_all_pages":         2,
	"crawler.auth_max_pages":             2,
	"crawler.post_login_max_pages":       2,
	"crawler.post_login_max_anon_checks": 2,
	"checks.workers":                     2,
	"dast.max_params":                    2,
	"dast.max_probes_per_class":          2,
	"dast.blind_threshold_ms":            2,
	"dast.sleep_seconds":                 2,
	"dast.max_url_len":                   2,
	"dast.max_requests":                  2,
	"dast.time_blind":                    2,
	"dast.bool_blind":                    2,
	"dast.cmd_inject":                    2,
	"dast.crlf":                          2,
	"dast.error_status":                  2,
	"dast.random_diff":                   2,
	"dast.stored_xss":                    2,
	"dast.cache_hygiene":                 2,
	"dast.weak_cookie":                   2,
	"dast.captcha_replay":                2,
	"dast.authz_bypass":                  2,
	"dast.api_audit":                     2,
	"dast.crypto_probe":                  2,
	"dast.upload_bypass":                 2,
	"batch.max_urls":                     2,
	"batch.workers":                      2,
	"audit.max_files":                    2,
	"audit.max_file_kb":                  2,
	"audit.max_archive_mb":               2,
	"audit.max_findings_per_rule":        2,
	"audit.ast_enabled":                  2,
	"active.dir_max_paths":               2,
	"active.sub_max_words":               2,
	"active.sub_workers":                 2,
	"active.shell_max_paths":             2,
	"active.fp_max_requests":             2,
	"active.takeover_max":                2,
	"active.probe_workers":               2,
	"active.probe_timeout_ms":            2,
	"netsec.tls_timeout_sec":             2,
	"netsec.mail_check":                  2,
	"store.max_records":                  2,
	"store.archive_keep":                 2,
	"intel.search_limit":                 2,
	"intel.update_hours":                 2,
	"web.history_limit":                  2,
	"web.history_cap":                    2,
	"modules.subdomain":                  2,
	"modules.dir_scan":                   2,
	"modules.webshell":                   2,
	"modules.service_probe":              2,
	"modules.netsec":                     2,
	"modules.browser_ua":                 2,
	"modules.passive":                    2,
	"modules.active_fp":                  2,
	"modules.weak_audit":                 2,
	"feedback.timeout":                   2,
}

// advDanger 危险项（放宽安全闸 / 主动外发 / 执行外部文件），必须全部落在 T3。
var advDanger = map[string]bool{
	"scan.resolve":               true,
	"scan.allow_hosts":           true,
	"scan.user_agent":            true,
	"active.dir_bypass_403":      true,
	"oob.enabled":                true,
	"oob.callback":               true,
	"oob.token_host":             true,
	"oob.csv_path":               true,
	"ssrf.beacon_enabled":        true,
	"ssrf.beacon_base":           true,
	"batch.webhook_url":          true,
	"batch.use_worker_pool":      true,
	"feedback.endpoint":          true,
	"crawler.headless_exec_path": true,
	"checks.nuclei_dir":          true,
	"checks.plugin_dir":          true,
	"active.wordlist_dir":        true,
	"ml.assets_dir":              true,
	"ml.onnxrt_dll":              true,
}

// advFieldList 白名单条目（未标档，advFields 补 Tier/Default）。
func advFieldList() []advField {
	const (
		gScan    = "扫描（scan）"
		gCrawl   = "爬取（crawler）"
		gChecks  = "验证（checks）"
		gDAST    = "注入探测（dast）"
		gBatch   = "批量扫描（batch）"
		gAudit   = "源码审计（audit）"
		gActive  = "主动探测（active）"
		gNetsec  = "网络层（netsec）"
		gStore   = "存储（store）"
		gIntel   = "情报（intel）"
		gWeb     = "Web 服务（web）"
		gOob     = "出带回调（oob）"
		gSsrf    = "SSRF 回调（ssrf）"
		gModules = "默认模块（modules）"
		gML      = "模型资产（ml）"
		gFeed    = "反馈（feedback）"
	)
	return []advField{
		// ---- 扫描 ----
		advEnum("scan.rate_mode", gScan, "限速档位", "balanced=自适应（默认）；polite=固定 rate_interval_ms", []string{"balanced", "polite"},
			func(c *config.Config) *string { return &c.Scan.RateMode }),
		advInt("scan.rate_max_rps", gScan, "balanced 档硬上限（req/s/主机）", "1–10；调低更保守", 1, 10,
			func(c *config.Config) *int { return &c.Scan.RateMaxRPS }),
		advEnum("scan.opsec", gScan, "噪声档位（opsec）", "stealth/evasive/balanced/noisy，只调节奏与检测面", []string{"stealth", "evasive", "balanced", "noisy"},
			func(c *config.Config) *string { return &c.Scan.Opsec }),
		advBool("scan.preflight", gScan, "输入目标后自动预检", "只读 1 次预检，供建议卡；关 = 完全关闭", func(c *config.Config) *bool { return &c.Scan.Preflight }),
		advBool("scan.deep", gScan, "默认同域浅爬取", "关 = 只打入口页", func(c *config.Config) *bool { return &c.Scan.Deep }),
		advBool("scan.resolve", gScan, "DNS 解析做 SSRF 校验", "内网授权靶场可关（关 = 放宽私网判定）", func(c *config.Config) *bool { return &c.Scan.Resolve }),
		advInt("scan.max_hops", gScan, "重定向最大跳数", "1–20", 1, 20, func(c *config.Config) *int { return &c.Scan.MaxHops }),
		advInt("scan.max_body_mb", gScan, "正文留存上限（MB）", "1–50", 1, 50, func(c *config.Config) *int { return &c.Scan.MaxBodyMB }),
		advInt("scan.max_concurrent", gScan, "并发扫描任务数", "同时进行的扫描上限，1–64", 1, 64, func(c *config.Config) *int { return &c.Scan.MaxConcurrent }),
		advInt("scan.max_memory_mb", gScan, "内存预算（MB）", "超限逐级降档，128–8192", 128, 8192, func(c *config.Config) *int { return &c.Scan.MaxMemoryMB }),
		advInt("scan.pages_retained", gScan, "页面清单驻留上限", "超出省略并计数，100–20000", 100, 20000, func(c *config.Config) *int { return &c.Scan.PagesRetained }),
		advStr("scan.user_agent", gScan, "自定义 User-Agent", "留空 = SiteLens/x.y 自报标识", func(c *config.Config) *string { return &c.Scan.UserAgent }),
		advList("scan.allow_hosts", gScan, "授权白名单", "每行一条：精确域名或 *.example.com；空 = 不限制", func(c *config.Config) *[]string { return &c.Scan.AllowHosts }),

		// ---- 爬取 ----
		advInt("crawler.max_depth", gCrawl, "最大爬取深度", "首页=0，首页直达链接=1；0 = 默认 4", 0, 10, func(c *config.Config) *int { return &c.Crawler.MaxDepth }),
		advBool("crawler.headless_all_pages", gCrawl, "无头渲染扩展到全部页", "默认仅首页渲染；页面多时显著变慢", func(c *config.Config) *bool { return &c.Crawler.HeadlessAllPages }),
		advStr("crawler.headless_exec_path", gCrawl, "浏览器可执行路径", "留空 = 自动探测（Chrome/Edge/Tabbit）", func(c *config.Config) *string { return &c.Crawler.HeadlessExecPath }),
		advInt("crawler.auth_max_pages", gCrawl, "认证态爬取页数上限", "登录态扫描的页数预算（默认 200）", 1, 2000, func(c *config.Config) *int { return &c.Crawler.AuthMaxPages }),
		advInt("crawler.post_login_max_pages", gCrawl, "登录后复扫页数上限", "弱口令命中后带会话复扫（默认 100）", 1, 2000, func(c *config.Config) *int { return &c.Crawler.PostLoginMaxPages }),
		advInt("crawler.post_login_max_anon_checks", gCrawl, "匿名可达性差分上限", "「匿名 vs 登录后」逐页比对页数（默认 50）", 1, 200, func(c *config.Config) *int { return &c.Crawler.PostLoginMaxAnonChecks }),

		// ---- 验证型 check ----
		advEnum("checks.level", gChecks, "check 档位", "none=只采集 / core=核心 / all=全部", []string{"none", "core", "all"},
			func(c *config.Config) *string { return &c.Checks.Level }),
		advInt("checks.workers", gChecks, "check 组并行数", "0 = 引擎默认 24；1–64", 0, 64, func(c *config.Config) *int { return &c.Checks.Workers }),
		advStr("checks.nuclei_dir", gChecks, "Nuclei 模板目录", "留空 = 不装载模板（改后重启生效）", func(c *config.Config) *string { return &c.Checks.NucleiDir }),
		advStr("checks.plugin_dir", gChecks, "自定义 check 插件目录", "JSON 数组格式插件（改后重启生效）", func(c *config.Config) *string { return &c.Checks.PluginDir }),

		// ---- DAST ----
		advInt("dast.max_params", gDAST, "单页最多探测参数数", "1–1000", 1, 1000, func(c *config.Config) *int { return &c.DAST.MaxParams }),
		advInt("dast.max_probes_per_class", gDAST, "单类探针上限", "1–200", 1, 200, func(c *config.Config) *int { return &c.DAST.MaxProbesPerClass }),
		advInt64("dast.blind_threshold_ms", gDAST, "盲注延迟判定阈值（毫秒）", "500–30000", 500, 30000, func(c *config.Config) *int64 { return &c.DAST.BlindThresholdMS }),
		advInt("dast.sleep_seconds", gDAST, "注入的 SLEEP 秒数", "1–30", 1, 30, func(c *config.Config) *int { return &c.DAST.SleepSeconds }),
		advInt("dast.max_url_len", gDAST, "探测 URL 长度上限", "256–8192", 256, 8192, func(c *config.Config) *int { return &c.DAST.MaxURLLen }),
		advInt("dast.max_requests", gDAST, "进阶面单次请求硬上限", "1–500（仅 G09/G10 开关开启时生效）", 1, 500, func(c *config.Config) *int { return &c.DAST.MaxRequests }),
		advBool("dast.deep_probes", gDAST, "深度探测面总闸", "SSTI/命令注入/CRLF/NoSQL/XPath/LDAP/表达式/JNDI/XXE", func(c *config.Config) *bool { return &c.DAST.DeepProbes }),
		advBool("dast.time_blind", gDAST, "时间盲注", "", func(c *config.Config) *bool { return &c.DAST.TimeBlind }),
		advBool("dast.bool_blind", gDAST, "布尔差分盲注", "", func(c *config.Config) *bool { return &c.DAST.BoolBlind }),
		advBool("dast.cmd_inject", gDAST, "命令注入时间差分", "重类，可单独关", func(c *config.Config) *bool { return &c.DAST.CmdInject }),
		advBool("dast.crlf", gDAST, "CRLF 响应头注入", "", func(c *config.Config) *bool { return &c.DAST.CRLF }),
		advBool("dast.error_status", gDAST, "报错状态差分", "", func(c *config.Config) *bool { return &c.DAST.ErrorStatus }),
		advBool("dast.random_diff", gDAST, "会话载体随机差分", "", func(c *config.Config) *bool { return &c.DAST.RandomDiff }),
		advBool("dast.stored_xss", gDAST, "存储型 XSS", "", func(c *config.Config) *bool { return &c.DAST.StoredXSS }),
		advBool("dast.cache_hygiene", gDAST, "敏感页缓存卫生", "", func(c *config.Config) *bool { return &c.DAST.CacheHygiene }),
		advBool("dast.weak_cookie", gDAST, "弱会话 Cookie 判定", "", func(c *config.Config) *bool { return &c.DAST.WeakCookie }),
		advBool("dast.captcha_replay", gDAST, "验证码重放探测（DAST）", "", func(c *config.Config) *bool { return &c.DAST.CaptchaReplay }),
		advBool("dast.authz_bypass", gDAST, "越权探测", "", func(c *config.Config) *bool { return &c.DAST.AuthzBypass }),
		advBool("dast.api_audit", gDAST, "开放 API 通道审计", "", func(c *config.Config) *bool { return &c.DAST.APIAudit }),
		advBool("dast.crypto_probe", gDAST, "加密实现弱点", "", func(c *config.Config) *bool { return &c.DAST.CryptoProbe }),
		advBool("dast.upload_bypass", gDAST, "上传绕过验证", "", func(c *config.Config) *bool { return &c.DAST.UploadBypass }),
		advBool("dast.proto", gDAST, "协议面探测（默认关）", "ws/wss 明文/未校验 Origin、h2c/ALPN", func(c *config.Config) *bool { return &c.DAST.Proto }),
		advBool("dast.deser", gDAST, "反序列化入口标记（默认关）", "纯识别，零额外请求", func(c *config.Config) *bool { return &c.DAST.Deser }),
		advBool("dast.logic", gDAST, "业务逻辑探测（默认关）", "默认 dry-run：只生成计划", func(c *config.Config) *bool { return &c.DAST.Logic }),
		advBool("dast.upload", gDAST, "上传面探测（默认关）", "默认 dry-run：只生成计划", func(c *config.Config) *bool { return &c.DAST.Upload }),
		advBool("dast.idor", gDAST, "多会话越权检测（默认关）", "需调用方提供引擎会话", func(c *config.Config) *bool { return &c.DAST.IDOR }),

		// ---- 批量扫描 ----
		advInt("batch.max_urls", gBatch, "单批 URL 数上限", "1–5000（批量页显示的上限来自它）", 1, 5000, func(c *config.Config) *int { return &c.Batch.MaxURLs }),
		advInt("batch.workers", gBatch, "并发扫描 worker 数", "1–32", 1, 32, func(c *config.Config) *int { return &c.Batch.Workers }),
		advBool("batch.use_worker_pool", gBatch, "走分布式 worker 池分派", "开 = 同 host 串行/重试/取消走池", func(c *config.Config) *bool { return &c.Batch.UseWorkerPool }),
		advStr("batch.webhook_url", gBatch, "批量完成回调地址", "空 = 不推送；http(s) 地址，POST JSON", func(c *config.Config) *string { return &c.Batch.WebhookURL }),

		// ---- 源码审计 ----
		advInt("audit.max_files", gAudit, "最多审计文件数", "1–20000", 1, 20000, func(c *config.Config) *int { return &c.Audit.MaxFiles }),
		advInt("audit.max_file_kb", gAudit, "单文件大小上限（KB）", "1–10240", 1, 10240, func(c *config.Config) *int { return &c.Audit.MaxFileKB }),
		advInt("audit.max_archive_mb", gAudit, "上传压缩包上限（MB）", "1–200", 1, 200, func(c *config.Config) *int { return &c.Audit.MaxArchiveMB }),
		advInt("audit.max_findings_per_rule", gAudit, "单规则命中上限", "1–1000", 1, 1000, func(c *config.Config) *int { return &c.Audit.MaxFindingsPerRule }),
		advBool("audit.ast_enabled", gAudit, "AST 污点分析", "非 CGO 构建自动回退行级正则", func(c *config.Config) *bool { return &c.Audit.ASTEnabled }),

		// ---- 主动探测 ----
		advInt("active.dir_max_paths", gActive, "目录探测路径上限", "1–5000", 1, 5000, func(c *config.Config) *int { return &c.Active.DirMaxPaths }),
		advBool("active.dir_bypass_403", gActive, "403 绕过重试", "伪造来源头", func(c *config.Config) *bool { return &c.Active.DirBypass403 }),
		advInt("active.sub_max_words", gActive, "子域名字典截取上限", "1–20000", 1, 20000, func(c *config.Config) *int { return &c.Active.SubMaxWords }),
		advInt("active.sub_workers", gActive, "子域名并发解析数", "1–128", 1, 128, func(c *config.Config) *int { return &c.Active.SubWorkers }),
		advInt("active.shell_max_paths", gActive, "WebShell 探测路径上限", "1–5000", 1, 5000, func(c *config.Config) *int { return &c.Active.ShellMaxPaths }),
		advInt("active.fp_max_requests", gActive, "主动指纹请求上限", "1–500", 1, 500, func(c *config.Config) *int { return &c.Active.FPMaxRequests }),
		advInt("active.takeover_max", gActive, "子域名接管探测上限", "1–500", 1, 500, func(c *config.Config) *int { return &c.Active.TakeoverMax }),
		advInt("active.probe_workers", gActive, "端口探测并发数", "1–128", 1, 128, func(c *config.Config) *int { return &c.Active.ProbeWorkers }),
		advInt("active.probe_timeout_ms", gActive, "端口连接/读取超时（毫秒）", "100–30000", 100, 30000, func(c *config.Config) *int { return &c.Active.ProbeTimeoutMS }),
		advStr("active.wordlist_dir", gActive, "内置字典目录", "wordlist_dir（登录破爆破内置词表所在）", func(c *config.Config) *string { return &c.Active.WordlistDir }),

		// ---- 网络层 ----
		advInt("netsec.tls_timeout_sec", gNetsec, "TLS 握手超时（秒）", "1–60", 1, 60, func(c *config.Config) *int { return &c.Netsec.TLSTimeoutSec }),
		advBool("netsec.mail_check", gNetsec, "SPF/DMARC/MX 检查", "", func(c *config.Config) *bool { return &c.Netsec.MailCheck }),

		// ---- 存储 ----
		advInt("store.max_records", gStore, "历史记录留存上限", "超出裁掉最旧，1–100000", 1, 100000, func(c *config.Config) *int { return &c.Store.MaxRecords }),
		advInt("store.archive_keep", gStore, "归档保留条数", "主库超限即移入 archive/，0 = 默认 2000", 0, 100000, func(c *config.Config) *int { return &c.Store.ArchiveKeep }),

		// ---- 情报 ----
		advInt("intel.search_limit", gIntel, "漏洞搜索返回上限", "1–200", 1, 200, func(c *config.Config) *int { return &c.Intel.SearchLimit }),
		advInt("intel.update_hours", gIntel, "KEV 自动更新间隔（小时）", "1–720", 1, 720, func(c *config.Config) *int { return &c.Intel.UpdateHours }),

		// ---- Web 服务 ----
		advInt("web.history_limit", gWeb, "历史默认返回条数", "1–1000", 1, 1000, func(c *config.Config) *int { return &c.Web.HistoryLimit }),
		advInt("web.history_cap", gWeb, "limit 参数硬上限", "1–5000", 1, 5000, func(c *config.Config) *int { return &c.Web.HistoryCap }),
		advInt("web.shutdown_sec", gWeb, "优雅关闭等待（秒）", "1–60（改后重启生效）", 1, 60, func(c *config.Config) *int { return &c.Web.ShutdownSec }),

		// ---- 出带回调 ----
		advBool("oob.enabled", gOob, "出带回调总闸", "默认关：主动外发，需显式开启", func(c *config.Config) *bool { return &c.Oob.Enabled }),
		advEnum("oob.mode", gOob, "回调模式", "callback=轮询接收端日志 / csv=本地落盘", []string{"callback", "csv"},
			func(c *config.Config) *string { return &c.Oob.Mode }),
		advStr("oob.callback", gOob, "日志拉取地址", "callback 模式：GET 返回命中记录", func(c *config.Config) *string { return &c.Oob.Callback }),
		advStr("oob.csv_path", gOob, "csv 落盘路径", "", func(c *config.Config) *string { return &c.Oob.CSVPath }),
		advStr("oob.token_host", gOob, "触发用回调域名", "如 abc.oast.pro", func(c *config.Config) *string { return &c.Oob.TokenHost }),
		advInt("oob.max_probes", gOob, "单扫描探测参数上限", "0 = 不限（全部目标）；1–100", 0, 100, func(c *config.Config) *int { return &c.Oob.MaxProbes }),

		// ---- SSRF 自托管回调 ----
		advBool("ssrf.beacon_enabled", gSsrf, "内置 beacon 回调", "默认关：目标需能连回扫描器", func(c *config.Config) *bool { return &c.Ssrf.BeaconEnabled }),
		advStr("ssrf.beacon_base", gSsrf, "beacon 基地址", "如 http://<扫描器局域网IP>:5412", func(c *config.Config) *string { return &c.Ssrf.BeaconBase }),
		advInt("ssrf.max_probes", gSsrf, "单扫描探测参数上限", "0 = 不限（全部目标）；1–100", 0, 100, func(c *config.Config) *int { return &c.Ssrf.MaxProbes }),

		// ---- 默认模块开关 ----
		advBool("modules.subdomain", gModules, "子域名枚举", "扫描请求仍可单独指定", func(c *config.Config) *bool { return &c.Modules.Subdomain }),
		advBool("modules.dir_scan", gModules, "目录探测", "", func(c *config.Config) *bool { return &c.Modules.DirScan }),
		advBool("modules.webshell", gModules, "WebShell 探测", "", func(c *config.Config) *bool { return &c.Modules.Webshell }),
		advBool("modules.service_probe", gModules, "端口服务识别", "", func(c *config.Config) *bool { return &c.Modules.ServiceProbe }),
		advBool("modules.netsec", gModules, "TLS/DNS 安全检测", "", func(c *config.Config) *bool { return &c.Modules.Netsec }),
		advBool("modules.browser_ua", gModules, "浏览器 UA", "", func(c *config.Config) *bool { return &c.Modules.BrowserUA }),
		advBool("modules.passive", gModules, "被动安全检测", "", func(c *config.Config) *bool { return &c.Modules.Passive }),
		advBool("modules.active_fp", gModules, "主动路径指纹", "", func(c *config.Config) *bool { return &c.Modules.ActiveFP }),
		advBool("modules.weak_audit", gModules, "弱口令/敏感信息审计", "", func(c *config.Config) *bool { return &c.Modules.WeakAudit }),

		// ---- 模型资产 ----
		advStr("ml.assets_dir", gML, "模型资产目录", "缺失/损坏静默跳过预测", func(c *config.Config) *string { return &c.ML.AssetsDir }),
		advStr("ml.onnxrt_dll", gML, "ONNX 共享库路径", "空 = data/onnxruntime/onnxruntime.dll", func(c *config.Config) *string { return &c.ML.OnnxrtDLL }),

		// ---- 反馈 ----
		advStr("feedback.endpoint", gFeed, "自建反馈收集端点", "空 = 不提交，仅本地生成/复制", func(c *config.Config) *string { return &c.Feedback.Endpoint }),
		advInt("feedback.timeout", gFeed, "反馈提交超时（秒）", "1–120", 1, 120, func(c *config.Config) *int { return &c.Feedback.Timeout }),
	}
}

// advIndex 键 → 字段（避免每次查询线性扫表）。
func advIndex() map[string]*advField {
	fields := advFields()
	m := make(map[string]*advField, len(fields))
	for i := range fields {
		m[fields[i].Key] = &fields[i]
	}
	return m
}

// advancedSchema 返回给前端的字段元数据（含档位与默认值，不含当前取值）。
func advancedSchema() []advField {
	return advFields()
}

// advancedState 取当前配置在高级白名单上的取值（GET /api/settings 的 advanced 段）。
func advancedState(cfg *config.Config) map[string]any {
	out := make(map[string]any, 96)
	if cfg == nil {
		return out
	}
	for _, f := range advFields() {
		out[f.Key] = advValue(f, cfg)
	}
	return out
}

// advValue 读一个字段的当前值。
func advValue(f advField, cfg *config.Config) any {
	switch p := f.ptr(cfg).(type) {
	case *int:
		return *p
	case *int64:
		return *p
	case *bool:
		return *p
	case *string:
		return *p
	case *[]string:
		// 空列表要回 JSON []（不是 null）：客户端把 GET 的值原样回传时，
		// null 会被 advAsList 判成类型不符 → 整单 400。
		out := append([]string{}, *p...)
		return out
	}
	return nil
}

// advCodec 把 JSON 值转成 Go 值并校验（越界/类型不符/未知枚举一律报错）。
func advCoerce(f advField, raw any) (any, error) {
	label := f.Label
	if label == "" {
		label = f.Key
	}
	switch f.Kind {
	case advKindInt:
		n, err := advAsInt(raw)
		if err != nil {
			return nil, fmt.Errorf("%s 需要整数：%v", label, err)
		}
		if n < f.Min || n > f.Max {
			return nil, fmt.Errorf("%s 应在 %d 到 %d 之间", label, f.Min, f.Max)
		}
		return n, nil
	case advKindBool:
		b, ok := raw.(bool)
		if !ok {
			return nil, fmt.Errorf("%s 需要布尔值", label)
		}
		return b, nil
	case advKindString:
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s 需要字符串", label)
		}
		s = strings.TrimSpace(s)
		if len(s) > 512 {
			return nil, fmt.Errorf("%s 过长（≤512 字符）", label)
		}
		if f.URL && s != "" && !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
			return nil, fmt.Errorf("%s 需以 http:// 或 https:// 开头", label)
		}
		return s, nil
	case advKindEnum:
		s, ok := raw.(string)
		if !ok {
			return nil, fmt.Errorf("%s 需要字符串", label)
		}
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			// 空 = 未设置（引擎按默认档处理）；GET 回传未设置项时也是空串，
			// 不允许空串会让"读取→回填→保存"的回路直接 400。
			return "", nil
		}
		for _, e := range f.Enum {
			if s == e {
				return s, nil
			}
		}
		return nil, fmt.Errorf("%s 只能是 %s", label, strings.Join(f.Enum, " / "))
	case advKindList:
		items, err := advAsList(raw)
		if err != nil {
			return nil, fmt.Errorf("%s 需要字符串列表：%v", label, err)
		}
		if len(items) > 200 {
			return nil, fmt.Errorf("%s 最多 200 条", label)
		}
		for _, it := range items {
			if len(it) > 256 {
				return nil, fmt.Errorf("%s 单条过长（≤256 字符）", label)
			}
		}
		return items, nil
	}
	return nil, fmt.Errorf("%s 类型未知", label)
}

// advAsInt 只接受 JSON 数字（float64/int）；字符串一律拒绝 ——
// 页面提交的数值都是 JSON number，把 "7" 当数字收会让「类型不符」静默通过。
func advAsInt(raw any) (int, error) {
	switch v := raw.(type) {
	case float64:
		if v != float64(int(v)) {
			return 0, fmt.Errorf("不是整数")
		}
		return int(v), nil
	case int:
		return v, nil
	case int64:
		return int(v), nil
	}
	return 0, fmt.Errorf("类型不支持（需 JSON 数字）")
}

func advAsList(raw any) ([]string, error) {
	if raw == nil {
		return []string{}, nil // 空列表：调用方把 null 当"清空"处理
	}
	switch v := raw.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, it := range v {
			s, ok := it.(string)
			if !ok {
				return nil, fmt.Errorf("存在非字符串项")
			}
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			out = append(out, s)
		}
		return out, nil
	case string:
		var out []string
		for _, line := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == '\r' }) {
			s := strings.TrimSpace(line)
			if s == "" {
				continue
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("类型不支持")
}

// advSet 把校验后的值写进配置快照（调用方已保证 newCfg 是可写的拷贝）。
func advSet(f advField, cfg *config.Config, val any) error {
	switch p := f.ptr(cfg).(type) {
	case *int:
		p2, ok := val.(int)
		if !ok {
			return fmt.Errorf("%s 需要整数", f.Key)
		}
		*p = p2
	case *int64:
		p2, ok := val.(int)
		if !ok {
			return fmt.Errorf("%s 需要整数", f.Key)
		}
		*p = int64(p2)
	case *bool:
		p2, ok := val.(bool)
		if !ok {
			return fmt.Errorf("%s 需要布尔值", f.Key)
		}
		*p = p2
	case *string:
		p2, ok := val.(string)
		if !ok {
			return fmt.Errorf("%s 需要字符串", f.Key)
		}
		*p = p2
	case *[]string:
		p2, ok := val.([]string)
		if !ok {
			return fmt.Errorf("%s 需要字符串列表", f.Key)
		}
		*p = p2
	default:
		return fmt.Errorf("%s 不可写", f.Key)
	}
	return nil
}

// validateAdvanced 校验设置页提交的 advanced 段；未知键/非法值整单拒绝。
// 返回归一后的取值（键 → Go 值），供 apply / persist 复用。
func validateAdvanced(submitted map[string]any) (map[string]any, error) {
	if len(submitted) == 0 {
		return nil, nil
	}
	idx := advIndex()
	out := make(map[string]any, len(submitted))
	for key, raw := range submitted {
		f, ok := idx[key]
		if !ok {
			return nil, fmt.Errorf("未知的高级设置项：%s", key)
		}
		val, err := advCoerce(*f, raw)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}

// applyAdvanced 把校验后的取值写进新快照（热生效）。
func applyAdvanced(newCfg *config.Config, vals map[string]any) {
	if len(vals) == 0 || newCfg == nil {
		return
	}
	idx := advIndex()
	for key, val := range vals {
		if f, ok := idx[key]; ok {
			_ = advSet(*f, newCfg, val)
		}
	}
}

// advancedYAML 把高级设置按键转成 UpsertYAMLSections 的 updates 结构。
func advancedYAML(vals map[string]any) map[string]map[string]any {
	out := map[string]map[string]any{}
	for key, val := range vals {
		section, k, ok := strings.Cut(key, ".")
		if !ok {
			continue
		}
		if out[section] == nil {
			out[section] = map[string]any{}
		}
		out[section][k] = val
	}
	return out
}

// intPtr 取 int 指针（JSON 里区分「未提交」与「提交 0」）。
func intPtr(v int) *int { return &v }
