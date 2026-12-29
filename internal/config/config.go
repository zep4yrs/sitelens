// Package config 提供 .sitelens.yml 用户配置。
//
// 设计约定：所有阈值/超时/并发/上限统一定义在本包，各 internal 包从这里取值，
// 不再各自硬编码。默认值 = 最佳实践；用户可在 .sitelens.yml 覆盖任意子集，
// 未设置的项（零值）自动回退默认值。
package config

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	"path/filepath"
)

// Config 用户可配置项（.sitelens.yml 或默认值）。
type Config struct {
	Scan       ScanConfig       `yaml:"scan"`
	Target     TargetConfig     `yaml:"target"`
	Checks     ChecksConfig     `yaml:"checks"`
	Crawler    CrawlerConfig    `yaml:"crawler"`
	DAST       DASTConfig       `yaml:"dast"`
	Intel      IntelConfig      `yaml:"intel"`
	Netsec     NetsecConfig     `yaml:"netsec"`
	LoginBrute LoginBruteConfig `yaml:"loginbrute"`
	Audit      AuditConfig      `yaml:"audit"`
	AutoFix    AutoFixConfig    `yaml:"autofix"`
	Batch      BatchConfig      `yaml:"batch"`
	Web        WebConfig        `yaml:"web"`
	Store      StoreConfig      `yaml:"store"`
	Active     ActiveConfig     `yaml:"active"`
	Modules    ModulesConfig    `yaml:"modules"`
	Auth       AuthConfig       `yaml:"auth"`
	Ssrf       SsrfConfig       `yaml:"ssrf"`
	Oob        OobConfig        `yaml:"oob"`
	Exploit    ExploitConfig    `yaml:"exploit"`
	ML         MLConfig         `yaml:"ml"`
	Feedback   FeedbackConfig   `yaml:"feedback"`
}

// FeedbackConfig 反馈通道（5.2）。
//
// 产品**不做常驻埋点**（隐私承诺见《用户服务协议》：「无账号体系、无埋点、
// 无遥测、无崩溃上报」）——那是承诺，不是遗漏。故反馈走折中路线：
// 诊断包在**本机**生成、内容脱敏、由用户自己决定带不带；提交目标也由用户
// 自行配置（默认空 = 不提交，只能复制到 Issue）。
//
// Endpoint 指向**用户自己的**收集端点（自建/内网皆可）；本项目不提供、
// 也不运营任何服务端，因此不存在"数据发到开发者服务器"的情况。
type FeedbackConfig struct {
	Endpoint string `yaml:"endpoint"` // 自建收集端点（空 = 不提交，仅本地生成/复制）
	Timeout  int    `yaml:"timeout"`  // 提交超时秒数（0 = 默认 15）
}

// MLConfig 5.0 内嵌 ML 线性模型推理（L3 阶段 A：cve-tech + cwe-type）。
// 扫描收尾对含 CVE 的发现做先验富化；模型只提供先验参考，
// 不改变扫描行为与判定结果（开发文档-5.0-ML预训练.md §10.0）。
type MLConfig struct {
	Predict   bool   `yaml:"predict"`    // ML 总闸：前置产品先验调度 + 收尾预测富化（默认开）
	AssetsDir string `yaml:"assets_dir"` // 模型资产目录（缺失/损坏静默跳过预测）
	// SevLinear sev-linear 线性严重度回归开关（5.2 阶段 1，默认开）：
	// NVD/情报行查不到 CVSS 分时用 0.7MB 线性模型兜底（留出 MAE 1.180）。
	SevLinear bool `yaml:"sev_linear"`
	// SevONNX sev-prior v3.1 严重度模型推理开关（默认关，可选高级包）：
	// 需 -tags onnx 构建与 onnxruntime 共享库；关闭或失败回退线性/NVD（§10.8）
	SevONNX   bool   `yaml:"sev_onnx"`
	OnnxrtDLL string `yaml:"onnxrt_dll"` // 共享库路径（空 = data/onnxruntime/onnxruntime.dll）
}

// AuthConfig 登录流认证：扫描前以配置凭证登录，会话 Cookie 全扫描复用。
type AuthConfig struct {
	LoginURL      string `yaml:"login_url"`  // 登录端点（空 = 禁用认证态）
	UserField     string `yaml:"user_field"` // 用户名字段名
	PassField     string `yaml:"pass_field"` // 密码字段名
	Username      string `yaml:"username"`
	Password      string `yaml:"password"`
	SuccessMarker string `yaml:"success_marker"` // 响应正文成功标记（可选）
}

// SsrfConfig 出带回调（自托管 beacon）：目标侧回连扫描器内置 beacon
// 端点以确认 SSRF 可达。beacon_base 形如 http://<扫描器局域网IP>:5412。
type SsrfConfig struct {
	BeaconEnabled bool   `yaml:"beacon_enabled"` // 默认关（主动能力折中）
	BeaconBase    string `yaml:"beacon_base"`    // 目标可达的扫描器基地址
	MaxProbes     int    `yaml:"max_probes"`     // 单扫描探测参数上限
}

// OobConfig 出带回调（外部接收端）：与 Ssrf.Beacon 的分工是「无需目标能
// 连回扫描器」。beacon 方案要求目标侧能访问到扫描器局域网地址，公网靶场
// 场景下普遍不成立（靶场连不回你的内网），因此 SSRF 长期处于"能力有、
// 测不了"的状态——CSV 方案把回调地址换成可公网访问的第三方（如
// interact.sh / dnslog / Burp Collaborator），目标只要向外发一次请求，
// 我们轮询该接收端的日志即可确认。
type OobConfig struct {
	Enabled   bool   `yaml:"enabled"`    // 默认关（主动外发，需显式开启）
	Mode      string `yaml:"mode"`       // callback（轮询日志）| csv（写入本地文件）
	Callback  string `yaml:"callback"`   // callback 模式的日志拉取地址（GET，返回命中记录）
	CSVPath   string `yaml:"csv_path"`   // csv 模式的落盘路径（供外部同步/人工核对）
	TokenHost string `yaml:"token_host"` // 触发用的回调域名（如 abc.oast.pro）
	MaxProbes int    `yaml:"max_probes"` // 单扫描探测参数上限
}

// StoreConfig 历史持久化（文件式，替代 Python 版的 PG 依赖）。
type StoreConfig struct {
	DataDir    string `yaml:"data_dir"`    // 状态目录（history.json 所在）
	MaxRecords int    `yaml:"max_records"` // 历史记录留存上限（超出裁掉最旧）
	// ArchiveKeep 分层归档保留条数（CP-06）：主库超过该值即把最旧记录移入
	// <data_dir>/archive/<year>.json（服务端历史 List/Get 跨档透明读取）；
	// 0/负值 = 默认 2000。
	ArchiveKeep int `yaml:"archive_keep"`
	// Driver 历史存储后端：json（默认，文件式）| sqlite | postgres。
	// 非 json 时需 DSN；driver 未注册/连接失败时回退 json 并打日志。
	Driver string `yaml:"driver"`
	// DSN 数据库连接串（driver != json 时必填）。
	DSN string `yaml:"dsn"`
}

// ActiveConfig 主动探测模块阈值（默认关；目标合规责任在使用者）。
type ActiveConfig struct {
	DirMaxPaths    int    `yaml:"dir_max_paths"`    // 目录探测路径上限
	DirBypass403   bool   `yaml:"dir_bypass_403"`   // 403 绕过重试（伪造来源头）
	SubMaxWords    int    `yaml:"sub_max_words"`    // 子域名字典截取上限
	SubWorkers     int    `yaml:"sub_workers"`      // 子域名并发解析数
	ShellMaxPaths  int    `yaml:"shell_max_paths"`  // WebShell 探测路径上限
	FPMaxRequests  int    `yaml:"fp_max_requests"`  // FingerDir 主动指纹请求上限
	TakeoverMax    int    `yaml:"takeover_max"`     // 子域名接管探测候选上限（0=50）
	ProbePorts     []int  `yaml:"probe_ports"`      // 服务识别端口（空 = 内置常见端口集）
	ProbeTimeoutMS int    `yaml:"probe_timeout_ms"` // 端口连接/读取超时
	ProbeWorkers   int    `yaml:"probe_workers"`    // 端口探测并发数
	WordlistDir    string `yaml:"wordlist_dir"`     // 字典目录
}

// ScanConfig HTTP 采集与扫描全局阈值。
type ScanConfig struct {
	RateIntervalMS int    `yaml:"rate_interval_ms"` // 请求最小间隔（毫秒）——0/负值回退默认 250；polite 档固定间隔
	RateMode       string `yaml:"rate_mode"`        // 限速档位：balanced（自适应，默认）/ polite（固定 rate_interval_ms，兼容旧行为）
	RateMaxRPS     int    `yaml:"rate_max_rps"`     // balanced 档硬上限（req/s/主机，默认 10=100ms 代码硬下限；调低更保守）
	// Opsec 噪声档位（5.3）：stealth/evasive/balanced/noisy；只调请求节奏与检测面，
	// 不突破 10 req/s 代码硬顶。空/未知按 balanced。
	Opsec     string `yaml:"opsec"`
	Preflight bool   `yaml:"preflight"` // 输入目标后自动发 1 次只读预检（供建议卡；开始扫描时复用为首页）；false = 完全关闭
	// AllowHosts 授权白名单（空 = 不限制）：精确域名或 "*.example.com" 后缀；
	// 不在白名单的目标在扫描/网络层检测前直接拒绝（SSRF/gov.cn 等硬闸门不受影响）。
	AllowHosts    []string `yaml:"allow_hosts"`
	TimeoutSec    int      `yaml:"timeout_sec"`    // 单请求超时（秒）
	MaxHops       int      `yaml:"max_hops"`       // 重定向最大跳数
	MaxBodyMB     int      `yaml:"max_body_mb"`    // 正文留存上限（MB）
	UserAgent     string   `yaml:"user_agent"`     // 自定义 UA（空 = SiteLens/x.y）
	Deep          bool     `yaml:"deep"`           // 默认开启同域浅爬取
	Resolve       bool     `yaml:"resolve"`        // 目标校验时是否做 DNS 解析（SSRF 防护强度）
	MaxConcurrent int      `yaml:"max_concurrent"` // 同时进行的扫描任务数（信号量）
	Graph         bool     `yaml:"graph"`          // 收集结构化事实图（4.0 P2，默认关）
	MaxMemoryMB   int      `yaml:"max_memory_mb"`  // A7 内存预算（MB）：超限逐级降档；0=默认 768
	PagesRetained int      `yaml:"pages_retained"` // A8 页面清单驻留上限：超出省略并计数；0=默认 2000
}

// TargetConfig 目标安全闸配置。
// allow_private：本机靶场/授权内网目标开关（默认 false，行为与既往版本
// 一致）。开启后放宽私网/保留地址与本地主机名校验，供本机靶场、授权内网
// 测试等操作者自担合规责任的场景使用；gov.cn 硬保护与云 metadata 端点
// 永久阻断不受本开关影响。
type TargetConfig struct {
	AllowPrivate  bool `yaml:"allow_private"`
	AutoNormalize bool `yaml:"auto_normalize"` // URL 输入自动修正（补协议/去标点/hxxp 还原/默认端口；只改格式不改目标）
}

// ChecksConfig 验证型 check 引擎。
type ChecksConfig struct {
	Level       string   `yaml:"level"`        // none | core | all
	DisabledIDs []string `yaml:"disabled_ids"` // 禁用的 check id 列表
	PluginDir   string   `yaml:"plugin_dir"`   // 用户自定义 check 插件目录
	NucleiCap   int      `yaml:"nuclei_cap"`   // Nuclei 模板子集数量上限
	Workers     int      `yaml:"workers"`      // check 组级并行 worker 数（0 = 默认 24）
	NucleiDir   string   `yaml:"nuclei_dir"`   // Nuclei 模板库目录（空 = 不装载）
}

// CrawlerConfig 同域爬取。
type CrawlerConfig struct {
	MaxPages           int    `yaml:"max_pages"`            // 最多爬取的页面数
	MaxDepth           int    `yaml:"max_depth"`            // 最大爬取深度（首页=0；0=默认 4；超深不跟进但仍记录链接）
	RespectRobots      bool   `yaml:"respect_robots"`       // 是否遵循 robots.txt
	MaxLinksPerPage    int    `yaml:"max_links_per_page"`   // 每页最多提取的链接数
	TimeoutSec         int    `yaml:"timeout_sec"`          // 爬取阶段总时长上限（秒）——0/负值回退默认 60，当前实现不支持 0=不限
	Headless           bool   `yaml:"headless"`             // 无头浏览器渲染（SPA 支持；需本机有 Chromium 系浏览器，缺失自动降级）
	HeadlessAllPages   bool   `yaml:"headless_all_pages"`   // 无头渲染扩展到全部已爬页（默认仅首页；页面多时显著变慢）
	HeadlessTimeoutSec int    `yaml:"headless_timeout_sec"` // 单页渲染超时（秒）
	HeadlessExecPath   string `yaml:"headless_exec_path"`   // 浏览器可执行路径（空 = 自动探测；支持 Chrome/Edge/Tabbit 等 Chromium 系）
	// AuthMaxPages 带认证态扫描的爬取页数上限（默认 200）。
	//
	// 入口带认证态时爬到的是登录后可达面，页面数不够连后台菜单都铺不开
	// （Issue #107 靶场实测只报 3 条）。此前该值是引擎里的硬编码常量。
	AuthMaxPages int `yaml:"auth_max_pages"`
	// PostLoginMaxPages 弱口令命中后「带会话复扫」的爬取页数上限（默认 100）。
	// 复扫是追加面，不占主扫描预算；此前同样是硬编码常量。
	PostLoginMaxPages int `yaml:"post_login_max_pages"`
	// PostLoginMaxAnonChecks 「匿名 vs 登录后」逐页可达性差分的匿名探活上限
	// （默认 50）。每多一页就多一次匿名请求，调大更准也更吵。
	PostLoginMaxAnonChecks int `yaml:"post_login_max_anon_checks"`
}

// DASTConfig 参数级注入探测。
type DASTConfig struct {
	MaxParams         int   `yaml:"max_params"`           // 最多探测的参数个数
	TimeBlind         bool  `yaml:"time_blind"`           // 时间盲注开关
	BoolBlind         bool  `yaml:"bool_blind"`           // 布尔差分盲注开关
	BlindThresholdMS  int64 `yaml:"blind_threshold_ms"`   // 延迟判定阈值（毫秒）
	SleepSeconds      int   `yaml:"sleep_seconds"`        // 注入的 SLEEP 秒数
	MaxURLLen         int   `yaml:"max_url_len"`          // 探测 URL 长度上限
	DeepProbes        bool  `yaml:"deep_probes"`          // 深度探测面总闸（SSTI/命令注入/CRLF/NoSQL/XPath/LDAP/表达式/JNDI/XXE）
	CmdInject         bool  `yaml:"cmd_inject"`           // 命令注入时间差分（重类，深度面内单独可关）
	CRLF              bool  `yaml:"crlf"`                 // CRLF 响应头注入
	ErrorStatus       bool  `yaml:"error_status"`         // 报错状态差分（注入引号后 2xx→5xx 判定）
	MaxProbesPerClass int   `yaml:"max_probes_per_class"` // 单类探针上限（防重类吃满预算）
	RandomDiff        bool  `yaml:"random_diff"`          // 会话载体随机差分（两次取样比标识值）
	StoredXSS         bool  `yaml:"stored_xss"`           // 存储型 XSS 探测（写无害标记，别处读回）
	CacheHygiene      bool  `yaml:"cache_hygiene"`        // 敏感页缓存卫生（缺 no-store 判定）
	WeakCookie        bool  `yaml:"weak_cookie"`          // 状态变更表单下发弱会话 Cookie（值形态判定）
	CaptchaReplay     bool  `yaml:"captcha_replay"`       // 验证码重放/校验缺失（侧信道，不需 OCR）
	AuthzBypass       bool  `yaml:"authz_bypass"`         // 越权探测（身份标识客户端可控）
	APIAudit          bool  `yaml:"api_audit"`            // 开放 API 通道（未授权读取 / IDOR）
	CryptoProbe       bool  `yaml:"crypto_probe"`         // 加密实现弱点（确定性加密 / 弱算法）
	UploadBypass      bool  `yaml:"upload_bypass"`        // 上传绕过验证（危险扩展名/类型/双扩展名）

	// G09/G10 进阶面（additive，默认全关；关 = 零请求零行为变化）。
	Proto       bool `yaml:"proto"`        // 协议面探测：ws/wss 明文/匿名/Origin、h2c/ALPN
	Deser       bool `yaml:"deser"`        // 反序列化入口标记识别（Java/PHP/.NET/Python，零额外请求）
	Logic       bool `yaml:"logic"`        // 业务逻辑探测（默认 dry-run：只生成计划，不发请求）
	Upload      bool `yaml:"upload"`       // 上传绕过探测（默认 dry-run：只生成计划，不发请求）
	IDOR        bool `yaml:"idor"`         // 多会话越权检测（需调用方提供引擎 Options.Sessions）
	MaxRequests int  `yaml:"max_requests"` // 进阶面单次请求硬上限（默认 20）
}

// IntelConfig 漏洞情报知识库。
type IntelConfig struct {
	DumpPath         string `yaml:"dump_path"`         // 知识库数据包路径
	RangesPath       string `yaml:"ranges_path"`       // 精选区间文件路径
	NVDPath          string `yaml:"nvd_path"`          // NVD 全量 CVE 字典（update-nvd 生成，缺失则跳过）
	TplIntelPath     string `yaml:"tpl_intel_path"`    // 模板情报行（update-tplintel 生成，缺失则跳过）
	TechnologiesPath string `yaml:"technologies_path"` // 指纹规则文件路径
	SearchLimit      int    `yaml:"search_limit"`      // /api/vuln-search 返回上限
	UpdateHours      int    `yaml:"update_hours"`      // KEV 自动更新间隔（小时）——0/负值回退默认 24，当前实现不支持 0=关闭自动更新
	OverridesPath    string `yaml:"overrides_path"`    // OSV 同步覆盖文件（存在则启动合并）
}

// NetsecConfig TLS/DNS 网络层检测。
type NetsecConfig struct {
	TLSTimeoutSec int  `yaml:"tls_timeout_sec"` // TLS 握手超时（秒）
	MailCheck     bool `yaml:"mail_check"`      // SPF/DMARC/MX 检查开关
	PortScan      bool `yaml:"port_scan"`       // 端口探测（默认关：会额外发 TCP connect，仅授权目标开启）
}

// ExploitConfig 3.0 利用级无害验证（总闸默认关，设置页可开）。
type ExploitConfig struct {
	Enabled bool `yaml:"enabled"` // 总闸：false 时利用级探针一层请求都不发
	// Authorized 为保留键：授权白名单语义已按用户要求移除（目标合规
	// 责任在使用者），保留键位以兼容历史 yml，当前版本不消费。
	Authorized       []string `yaml:"authorized"`
	DelayThresholdMS int      `yaml:"delay_threshold_ms"` // 时延通道判定阈值
}

// LoginBruteConfig 登录爆破（默认关；目标合规责任在使用者）。
type LoginBruteConfig struct {
	MaxTries      int    `yaml:"max_tries"`       // 总尝试次数上限
	MaxUsers      int    `yaml:"max_users"`       // 用户名字典截取上限
	MaxPasswords  int    `yaml:"max_passwords"`   // 密码字典截取上限
	IntervalMS    int    `yaml:"interval_ms"`     // 相邻尝试间隔（毫秒）
	CaptchaOCRURL string `yaml:"captcha_ocr_url"` // ddddocr sidecar 地址（空 = 无 OCR 能力）
	CaptchaType   string `yaml:"captcha_type"`    // 验证码形态 digits | calc（空 = digits）
	// 侧信道重放判定：DVWA Insecure CAPTCHA 这类模块不要求 OCR 成功，
	// 而是要求「验证码校验结果被跨步骤复用」——同一次提交在「通过校验」
	// 与「未通过校验」两个步骤间重放同一凭证。此通道默认开（不需要 OCR）。
	CaptchaReplay bool `yaml:"captcha_replay"` // 验证码重放（侧信道）探测
	// MaxPerUser 每账号尝试上限（护栏）：同一用户名最多试的口令数，
	// 0 = 默认 20。调大换覆盖面，代价是更容易把真实账号打锁；库层
	// Options.MaxPerUser 传负值可关闭，配置层不支持关闭（负值回退默认）。
	MaxPerUser int `yaml:"max_per_user"`
	// MaxConsecutiveFails 连续失败阈值（护栏）：连续失败这么多次即停止并
	// 给出原因，0 = 默认 1000（对齐默认上限下的最大组合池：
	// max_users 50 × 每账号 20 次）。库层 Options.MaxConsecutiveFails 传负值可关闭；
	// 命中锁号特征 / 429 / 403 时无论本阈值如何都立即停止。
	MaxConsecutiveFails int `yaml:"max_consecutive_fails"`
	// MaxConcurrent 为保留键：爆破刻意顺序执行（降低触发账户锁定的
	// 风险），保留键位以兼容历史配置文件，当前版本不消费。
	MaxConcurrent int `yaml:"max_concurrent"`
	// UsersFile / PasswordsFile 自定义字典文件（设置页上传后写入）。
	// 空 = 用 wordlist_dir 下的内置词表 weak_users.txt / weak_passwords.txt。
	// 需要独立键位的原因：桌面端安装目录只读，上传件只能落在可写数据目录，
	// 不能覆写随包的 data/wordlists。
	UsersFile     string `yaml:"users_file"`
	PasswordsFile string `yaml:"passwords_file"`
}

// 登录爆破字典种类（设置页上传 / 重置接口的 kind 取值）。
const (
	WordlistKindUsers     = "users"
	WordlistKindPasswords = "passwords"
)

// WordlistKindName 归一字典种类（未知值返回空串）。
func WordlistKindName(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case WordlistKindUsers, "user", "usernames":
		return WordlistKindUsers
	case WordlistKindPasswords, "password", "passwd":
		return WordlistKindPasswords
	}
	return ""
}

// LoginBruteWordlistName 字典种类 → 内置词表文件名。
func LoginBruteWordlistName(kind string) string {
	if WordlistKindName(kind) == WordlistKindUsers {
		return "weak_users.txt"
	}
	return "weak_passwords.txt"
}

// LoginBruteWordlist 登录爆破字典的解析路径（kind: users | passwords）。
// 显式配置优先（设置页上传的自定义字典），否则回退 wordlist_dir 下的内置词表。
func (c *Config) LoginBruteWordlist(kind string) string {
	if c == nil {
		return ""
	}
	k := WordlistKindName(kind)
	p := ""
	switch k {
	case WordlistKindUsers:
		p = strings.TrimSpace(c.LoginBrute.UsersFile)
	case WordlistKindPasswords:
		p = strings.TrimSpace(c.LoginBrute.PasswordsFile)
	default:
		return ""
	}
	if p != "" {
		return p
	}
	return filepath.Join(c.Active.WordlistDir, LoginBruteWordlistName(k))
}

// AuditConfig 源码审计。
type AuditConfig struct {
	MaxArchiveMB       int  `yaml:"max_archive_mb"`        // 上传压缩包大小上限（MB）
	MaxFiles           int  `yaml:"max_files"`             // 最多审计的文件数
	MaxFileKB          int  `yaml:"max_file_kb"`           // 单文件大小上限（KB）
	MaxFindingsPerRule int  `yaml:"max_findings_per_rule"` // 单规则命中上限
	ASTEnabled         bool `yaml:"ast_enabled"`           // AST 污点分析（默认开；非 CGO 构建自动回退行级正则）
	// Waivers 审计豁免（AU-04）：已确认的误报/已接受风险，命中即不进
	// findings，但计数与清单写进 Report.Waived（豁免留痕，不静默吞告警）。
	Waivers []WaiverConfig `yaml:"waivers"`
}

// WaiverConfig 一条审计豁免：规则（精确或 `GO-*` 通配，`*` 全规则）
// + 文件 glob（空/`*` = 任意文件）+ 理由（建议写清为什么接受）。
type WaiverConfig struct {
	Rule   string `yaml:"rule"`             // 规则 ID，支持前缀通配（GO-*）
	File   string `yaml:"file,omitempty"`   // 文件 glob，空 = 任意文件
	Reason string `yaml:"reason,omitempty"` // 豁免理由（写进报告留痕）
	// Count 可选上限（同规则同文件最多豁免多少条；0 = 不限）。
	Count int `yaml:"count,omitempty"`
}

// AutoFixConfig controls optional, offline remediation guidance. A proposal
// never grants permission to modify a source file.
type AutoFixConfig struct {
	Enabled        bool `yaml:"enabled" json:"enabled"`
	MaxSuggestions int  `yaml:"max_suggestions" json:"max_suggestions"`
	SARIFFixes     bool `yaml:"sarif_fixes" json:"sarif_fixes"`
}

// BatchConfig 批量扫描。
type BatchConfig struct {
	MaxURLs int `yaml:"max_urls"` // 单批 URL 数上限
	Workers int `yaml:"workers"`  // 并发扫描 worker 数
	// WebhookURL 批量完成/取消后推送 JSON（空 = 不推送）。
	WebhookURL string `yaml:"webhook_url"`
	// UseWorkerPool 批量扫描改用分布式 worker 池分派（默认 false = 旧并发路径，
	// 行为零变化）；Workers 同时作为池并发数（上限 16）。
	UseWorkerPool bool `yaml:"use_worker_pool"`
}

// WebConfig 内置 Web 服务。
type WebConfig struct {
	Listen       string `yaml:"listen"`        // 监听地址
	APIToken     string `yaml:"api_token"`     // 非空则 /api/* 需 X-Token 头（可用环境变量 SLENS_API_TOKEN）
	HistoryLimit int    `yaml:"history_limit"` // /api/history 默认返回条数
	HistoryCap   int    `yaml:"history_cap"`   // limit 参数硬上限
	ShutdownSec  int    `yaml:"shutdown_sec"`  // 优雅关闭等待秒数
	// AuthMode 认证模式：none（默认，沿用 api_token/X-Token 行为）| token
	// （RBAC：Authorization: Bearer <authz 令牌>，按角色/租户鉴权）。
	AuthMode string `yaml:"auth_mode"`
	// AuthSecret token 模式的 HMAC 密钥（authz 令牌签发/验证共用；空 = 启动报错）。
	AuthSecret string `yaml:"auth_secret"`
}

// ModulesConfig 可选模块默认开关（每次扫描请求仍可单独指定）。
type ModulesConfig struct {
	Subdomain    bool `yaml:"subdomain"`     // 子域名枚举
	DirScan      bool `yaml:"dir_scan"`      // 目录探测
	Webshell     bool `yaml:"webshell"`      // WebShell 探测
	ServiceProbe bool `yaml:"service_probe"` // 端口服务识别
	Netsec       bool `yaml:"netsec"`        // TLS/DNS 安全
	BrowserUA    bool `yaml:"browser_ua"`    // 浏览器 UA
	Passive      bool `yaml:"passive"`       // 被动安全检测
	ActiveFP     bool `yaml:"active_fp"`     // FingerDir 主动路径指纹
	WeakAudit    bool `yaml:"weak_audit"`    // 弱口令/敏感信息审计
}

// Default 返回默认配置（= 最佳实践值）。
func Default() *Config {
	return &Config{
		Target: TargetConfig{
			AutoNormalize: true, // URL 输入自动修正默认开；要严格旧行为可置 false
		},
		Scan: ScanConfig{
			RateIntervalMS: 250,
			RateMode:       "balanced",
			Opsec:          "balanced",
			RateMaxRPS:     10,
			Preflight:      true,
			TimeoutSec:     20,
			MaxHops:        10,
			MaxBodyMB:      5,
			Deep:           true,
			Resolve:        true,
			MaxConcurrent:  6,
			MaxMemoryMB:    1536,
			PagesRetained:  5000,
		},
		Checks: ChecksConfig{
			Level:     "all",
			PluginDir: "data/plugins",
			NucleiCap: 3000,
			Workers:   24,
			NucleiDir: "data/nuclei",
		},
		Crawler: CrawlerConfig{
			MaxPages:               200,
			MaxDepth:               4,
			RespectRobots:          true,
			MaxLinksPerPage:        300,
			TimeoutSec:             180,
			Headless:               false, // 默认关：需要本机 Chrome/Chromium
			HeadlessTimeoutSec:     30,
			AuthMaxPages:           200,
			PostLoginMaxPages:      100,
			PostLoginMaxAnonChecks: 50,
		},
		DAST: DASTConfig{
			MaxParams:         200,
			TimeBlind:         true,
			BoolBlind:         true,
			BlindThresholdMS:  3500,
			SleepSeconds:      4,
			MaxURLLen:         4096,
			DeepProbes:        true, // 深度探测面默认开：覆盖面是评测的核心诉求
			CmdInject:         true,
			CRLF:              true,
			ErrorStatus:       true,
			MaxProbesPerClass: 40,
			RandomDiff:        true,
			StoredXSS:         true,
			CacheHygiene:      true,
			WeakCookie:        true,
			CaptchaReplay:     true,
			AuthzBypass:       true,
			APIAudit:          true,
			CryptoProbe:       true,
			UploadBypass:      true,
			// G09/G10 进阶面默认全关（零请求零行为变化）；max_requests 仅在开关开启时生效。
			MaxRequests: 100,
		},
		Exploit: ExploitConfig{
			Enabled:          false, // 总闸默认关：设置页「利用级验证」可开
			DelayThresholdMS: 3000,
		},
		Intel: IntelConfig{
			DumpPath:         "data/intel_dump.json.gz",
			RangesPath:       "data/affected_ranges.json",
			NVDPath:          "data/nvd_cves.json.gz",
			TplIntelPath:     "data/tpl_intel.json.gz",
			TechnologiesPath: "data/go/technologies.json",
			SearchLimit:      100,
			UpdateHours:      24,
			OverridesPath:    "data/intel_overrides.json",
		},
		Netsec: NetsecConfig{TLSTimeoutSec: 8, MailCheck: true},
		LoginBrute: LoginBruteConfig{
			MaxTries: 5000, MaxUsers: 50, MaxPasswords: 1000,
			IntervalMS: 100, MaxPerUser: 20, MaxConsecutiveFails: 1000,
			MaxConcurrent: 2, CaptchaReplay: true,
		},
		Audit: AuditConfig{
			MaxArchiveMB: 100, MaxFiles: 5000, MaxFileKB: 8192,
			// AST 污点默认开（4.0 P3 起曾默认关）：AST 提供真实函数作用域与
			// source→sink 步骤，行级正则/TAINT-lite 作为兜底始终并存。非 CGO
			// 构建（astx.Available()=false）自动静默回退行级，零行为差异。
			MaxFindingsPerRule: 500, ASTEnabled: true,
		},
		AutoFix: AutoFixConfig{MaxSuggestions: 200, SARIFFixes: true},
		Batch:   BatchConfig{MaxURLs: 200, Workers: 8},
		Web: WebConfig{
			Listen: "127.0.0.1:5000", HistoryLimit: 200,
			HistoryCap: 1000, ShutdownSec: 5, AuthMode: "none",
		},
		Modules: ModulesConfig{},
		Store:   StoreConfig{DataDir: "data/state", MaxRecords: 2000, ArchiveKeep: 10000, Driver: "json"},
		Active: ActiveConfig{
			DirMaxPaths: 2000, SubMaxWords: 10000, SubWorkers: 40,
			ShellMaxPaths: 500, FPMaxRequests: 120, TakeoverMax: 200,
			ProbeTimeoutMS: 2500, ProbeWorkers: 20,
			WordlistDir: "data/wordlists",
		},
		ML: MLConfig{
			Predict:   true, // 默认开：预测是附加产物，失败静默跳过
			AssetsDir: "data/go/ml_assets",
			SevLinear: true,  // 默认开：0.7MB 线性严重度兜底（NVD 查表优先）
			SevONNX:   false, // 默认关：ONNX 构建属可选高级包（§10.8）
		},
		Feedback: FeedbackConfig{
			// 默认不提交：产品承诺「不采集用户数据」，提交目标由用户自建。
			Endpoint: "",
			Timeout:  15,
		},
	}
}

// Load 从 YAML 文件加载配置；文件不存在返回默认值；解析出错返回默认值 + err。
// 加载后做零值回退：未设置（0/空）的数值项恢复默认，负值视为非法同样回退。
//
// 例外（Issue #113「保存后重启又恢复原状」）：对**语义上 0 有意义**的键
// （scan.rate_interval_ms=0 不限速、crawler.timeout_sec=0 不限时），
// yml 里显式写的 0 视为有效取值，不再被当"未设置"回退默认。
func Load(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			applyEnvOverrides(cfg)
			cfg.fillDefaults()
			return cfg, nil
		}
		return cfg, err
	}
	// 已知键检查：未知顶层键（如 crawl: vs crawler: 一字之差）会被
	// yaml 静默忽略，用户以为生效的配置实际全程走默认——同类事故
	// 多次发生，必须在 stderr 喊出来
	if unknown := unknownTopKeys(data); len(unknown) > 0 {
		fmt.Fprintf(os.Stderr, "配置警告：%s 含未知配置键 %v（请核对拼写，这些键将被忽略）\n",
			path, unknown)
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return cfg, err
	}
	// C-17：桌面壳把状态目录固定到用户数据区（安装目录通常不可写）。
	// 环境变量优先级高于 yaml：壳是权威的进程环境，用户手改 yaml 也不应把
	// 数据写回安装目录。
	applyEnvOverrides(cfg)
	cfg.fillDefaults()
	keepExplicitZero(cfg, data)
	return cfg, nil
}

// zeroMeaningful 语义上 0 是有效取值的数值键（点分键）。
//
// 这些键写 0 = "不限/关掉该阈值"，不是"没设置"。此前它们与其它数值项一样
// 被 fillDefaults 归零回默认，导致设置页保存 0 后一重启就弹回默认值。
var zeroMeaningful = map[string]bool{
	"scan.rate_interval_ms": true,
	"crawler.timeout_sec":   true,
}

// keepExplicitZero 恢复 yml 里显式写 0 的 zeroMeaningful 键。
//
// 只在文档里确实写了该键（且值为数值 0）时生效；负值仍按非法回退默认。
func keepExplicitZero(c *Config, data []byte) {
	if c == nil || len(data) == 0 {
		return
	}
	zeros := explicitZeroKeys(data)
	if zeros["scan.rate_interval_ms"] {
		c.Scan.RateIntervalMS = 0
	}
	if zeros["crawler.timeout_sec"] {
		c.Crawler.TimeoutSec = 0
	}
}

// explicitZeroKeys 返回 yml 文档里显式写成数值 0 的键集合（点分键）。
func explicitZeroKeys(data []byte) map[string]bool {
	out := map[string]bool{}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || len(root.Content) == 0 {
		return out
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		section := doc.Content[i].Value
		sec := doc.Content[i+1]
		if sec.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(sec.Content); j += 2 {
			key := section + "." + sec.Content[j].Value
			if !zeroMeaningful[key] {
				continue
			}
			val := sec.Content[j+1]
			if val.Kind == yaml.ScalarNode && val.Tag == "!!int" && strings.TrimSpace(val.Value) == "0" {
				out[key] = true
			}
		}
	}
	return out
}

// applyEnvOverrides 应用运行环境注入的覆盖项（优先级高于 yaml）。
//
// SITLENS_DATA_DIR：状态目录。桌面壳安装态引擎的 cwd 是安装目录（Windows 下
// 通常在 Program Files，普通用户不可写），必须把 data_dir 指到
// %APPDATA%\<产品>\data，否则历史/图谱/存档全部写失败。
func applyEnvOverrides(c *Config) {
	if c == nil {
		return
	}
	if v := strings.TrimSpace(os.Getenv("SITLENS_DATA_DIR")); v != "" {
		c.Store.DataDir = v
	}
}

// unknownTopKeys 返回配置中不属于任何已知顶层段的键（排序）。
// 用 yaml.Node 解析以区分「键存在但值为空」与「键不存在」。
func unknownTopKeys(data []byte) []string {
	var m map[string]yaml.Node
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil
	}
	var out []string
	for k := range m {
		if !knownTopKeys[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// knownTopKeys 合法顶层配置段（与 Config 字段 yaml 标签一一对应）。
var knownTopKeys = map[string]bool{
	"scan": true, "target": true, "checks": true, "crawler": true, "dast": true,
	"intel": true, "netsec": true, "loginbrute": true, "audit": true,
	"batch": true, "web": true, "store": true, "active": true, "modules": true,
	"auth": true, "ssrf": true, "oob": true, "exploit": true, "ml": true,
	"feedback": true, "autofix": true,
}

// LoadOrDefault 加载配置；出错时 stderr 告警并使用默认值
// （此前静默回退会让用户配置失效而无感知——YAML 双引号反斜杠路径
// 即可触发解析失败）。
func LoadOrDefault(path string) *Config {
	cfg, err := Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "配置加载失败（使用默认值）：", err)
	}
	return cfg
}

// fillDefaults 零值/负值回退默认值。
// 布尔项不回退（false 是合法的"关"），仅处理数值与字符串。
func (c *Config) fillDefaults() {
	d := Default()
	fillInt(&c.Scan.RateIntervalMS, d.Scan.RateIntervalMS)
	fillInt(&c.Scan.RateMaxRPS, d.Scan.RateMaxRPS)
	if c.Scan.RateMode == "" {
		c.Scan.RateMode = d.Scan.RateMode
	} else if c.Scan.RateMode != "balanced" && c.Scan.RateMode != "polite" {
		// 未知档位按最保守处理：宁慢不扰民（polite）
		c.Scan.RateMode = "polite"
	}
	fillInt(&c.Scan.TimeoutSec, d.Scan.TimeoutSec)
	fillInt(&c.Scan.MaxHops, d.Scan.MaxHops)
	fillInt(&c.Scan.MaxBodyMB, d.Scan.MaxBodyMB)
	fillInt(&c.Scan.MaxConcurrent, d.Scan.MaxConcurrent)
	fillInt(&c.Scan.MaxMemoryMB, d.Scan.MaxMemoryMB)
	fillInt(&c.Scan.PagesRetained, d.Scan.PagesRetained)
	if c.Scan.UserAgent == "" {
		c.Scan.UserAgent = ""
	}

	fillInt(&c.Checks.NucleiCap, d.Checks.NucleiCap)
	fillInt(&c.Checks.Workers, d.Checks.Workers)
	if c.Checks.Level == "" {
		c.Checks.Level = d.Checks.Level
	}
	if c.Checks.PluginDir == "" {
		c.Checks.PluginDir = d.Checks.PluginDir
	}
	if c.Checks.NucleiDir == "" {
		c.Checks.NucleiDir = d.Checks.NucleiDir
	}

	fillInt(&c.Crawler.MaxPages, d.Crawler.MaxPages)
	fillInt(&c.Crawler.MaxDepth, d.Crawler.MaxDepth)
	fillInt(&c.Crawler.MaxLinksPerPage, d.Crawler.MaxLinksPerPage)
	fillInt(&c.Crawler.TimeoutSec, d.Crawler.TimeoutSec)
	fillInt(&c.Crawler.HeadlessTimeoutSec, d.Crawler.HeadlessTimeoutSec)
	fillInt(&c.Crawler.AuthMaxPages, d.Crawler.AuthMaxPages)
	fillInt(&c.Crawler.PostLoginMaxPages, d.Crawler.PostLoginMaxPages)
	fillInt(&c.Crawler.PostLoginMaxAnonChecks, d.Crawler.PostLoginMaxAnonChecks)

	fillInt(&c.DAST.MaxParams, d.DAST.MaxParams)
	fillInt64(&c.DAST.BlindThresholdMS, d.DAST.BlindThresholdMS)
	fillInt(&c.DAST.SleepSeconds, d.DAST.SleepSeconds)
	fillInt(&c.DAST.MaxURLLen, d.DAST.MaxURLLen)
	fillInt(&c.DAST.MaxProbesPerClass, d.DAST.MaxProbesPerClass)
	fillInt(&c.DAST.MaxRequests, d.DAST.MaxRequests)

	if c.Intel.DumpPath == "" {
		c.Intel.DumpPath = d.Intel.DumpPath
	}
	if c.Intel.OverridesPath == "" {
		c.Intel.OverridesPath = d.Intel.OverridesPath
	}
	if c.Intel.RangesPath == "" {
		c.Intel.RangesPath = d.Intel.RangesPath
	}
	if c.Intel.NVDPath == "" {
		c.Intel.NVDPath = d.Intel.NVDPath
	}
	if c.Intel.TplIntelPath == "" {
		c.Intel.TplIntelPath = d.Intel.TplIntelPath
	}
	if c.Intel.TechnologiesPath == "" {
		c.Intel.TechnologiesPath = d.Intel.TechnologiesPath
	}
	fillInt(&c.Intel.SearchLimit, d.Intel.SearchLimit)
	fillInt(&c.Intel.UpdateHours, d.Intel.UpdateHours)

	fillInt(&c.Netsec.TLSTimeoutSec, d.Netsec.TLSTimeoutSec)

	fillInt(&c.LoginBrute.MaxTries, d.LoginBrute.MaxTries)
	fillInt(&c.LoginBrute.MaxUsers, d.LoginBrute.MaxUsers)
	fillInt(&c.LoginBrute.MaxPasswords, d.LoginBrute.MaxPasswords)
	fillInt(&c.LoginBrute.IntervalMS, d.LoginBrute.IntervalMS)
	fillInt(&c.LoginBrute.MaxPerUser, d.LoginBrute.MaxPerUser)
	fillInt(&c.LoginBrute.MaxConsecutiveFails, d.LoginBrute.MaxConsecutiveFails)
	fillInt(&c.LoginBrute.MaxConcurrent, d.LoginBrute.MaxConcurrent)

	fillInt(&c.Audit.MaxArchiveMB, d.Audit.MaxArchiveMB)
	fillInt(&c.Audit.MaxFiles, d.Audit.MaxFiles)
	fillInt(&c.Audit.MaxFileKB, d.Audit.MaxFileKB)
	fillInt(&c.Audit.MaxFindingsPerRule, d.Audit.MaxFindingsPerRule)
	fillInt(&c.AutoFix.MaxSuggestions, d.AutoFix.MaxSuggestions)
	c.AutoFix.MaxSuggestions = min(c.AutoFix.MaxSuggestions, 500)

	fillInt(&c.Batch.MaxURLs, d.Batch.MaxURLs)
	fillInt(&c.Batch.Workers, d.Batch.Workers)

	if c.Web.Listen == "" {
		c.Web.Listen = d.Web.Listen
	}
	fillInt(&c.Web.HistoryLimit, d.Web.HistoryLimit)
	fillInt(&c.Web.HistoryCap, d.Web.HistoryCap)
	fillInt(&c.Web.ShutdownSec, d.Web.ShutdownSec)

	if c.Store.DataDir == "" {
		c.Store.DataDir = d.Store.DataDir
	}
	fillInt(&c.Store.MaxRecords, d.Store.MaxRecords)
	fillInt(&c.Store.ArchiveKeep, d.Store.ArchiveKeep)
	if c.Store.Driver == "" {
		c.Store.Driver = d.Store.Driver
	}
	if c.Web.AuthMode == "" {
		c.Web.AuthMode = d.Web.AuthMode
	}

	// overrides_path 归一到数据目录：它**运行期会被写**（设置页保存 / update-osv），
	// 默认值 "data/intel_overrides.json" 是相对路径——安装到 Program Files 后
	// 该目录只读，写入即 EPERM。归入数据目录后，任何配置来源都落在可写位置。
	c.Intel.OverridesPath = underDataDir(c.Store.DataDir, c.Intel.OverridesPath,
		d.Intel.OverridesPath)

	fillInt(&c.Active.DirMaxPaths, d.Active.DirMaxPaths)
	fillInt(&c.Active.SubMaxWords, d.Active.SubMaxWords)
	fillInt(&c.Active.SubWorkers, d.Active.SubWorkers)
	fillInt(&c.Active.ShellMaxPaths, d.Active.ShellMaxPaths)
	fillInt(&c.Active.FPMaxRequests, d.Active.FPMaxRequests)
	fillInt(&c.Active.TakeoverMax, d.Active.TakeoverMax)
	fillInt(&c.Active.ProbeTimeoutMS, d.Active.ProbeTimeoutMS)
	fillInt(&c.Active.ProbeWorkers, d.Active.ProbeWorkers)
	if c.Active.WordlistDir == "" {
		c.Active.WordlistDir = d.Active.WordlistDir
	}

	if c.ML.AssetsDir == "" {
		c.ML.AssetsDir = d.ML.AssetsDir
	}
	// c.ML.Predict 为布尔项，不回退（false 是合法的"关"）；
	// 默认值 true 由 Default() 基底带入，用户显式写 predict: false 即关。
	if c.Feedback.Timeout <= 0 {
		c.Feedback.Timeout = d.Feedback.Timeout
	}
	// c.Feedback.Endpoint 刻意**不**回退到任何默认地址：默认空 = 不提交。
}

func fillInt(v *int, def int) {
	if *v <= 0 {
		*v = def
	}
}

func fillInt64(v *int64, def int64) {
	if *v <= 0 {
		*v = def
	}
}

// underDataDir 把「写入型」数据文件的路径归一到数据目录下。
//
// 动机：installer 装到 Program Files 等只读目录后，任何相对路径写入都会
// EPERM。凡是引擎运行期会**写入**的文件（如 intel_overrides.json），
// 都应落在可写的数据目录里。
//
// 规则：
//   - 空值 → 用默认值（同样归一）；
//   - 相对路径 → 视为「相对默认数据目录」的约定路径，改挂到实际数据目录下
//     （用文件名），避免写进安装目录；
//   - 绝对路径 → 用户显式指定，原样尊重（不擅自搬动）。
func underDataDir(dataDir, path, def string) string {
	if path == "" {
		path = def
	}
	if path == "" {
		return ""
	}
	if filepath.IsAbs(path) {
		return path // 用户显式绝对路径：尊重
	}
	// 相对路径：取文件名挂到数据目录（保留用户自定义的基名）
	return filepath.Join(dataDir, filepath.Base(path))
}
