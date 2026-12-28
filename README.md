<div align="center">
  <img src="docs/assets/logo.png" width="110" alt="SiteLens logo">
</div>

<br>



<div align="center">

**[产品架构](#产品架构) · [五分钟上手](#五分钟上手) · [配置](#配置) · [七种扫描模式](#七种扫描模式) · [证据链](#证据链长什么样) · [产品说明](docs/产品说明.md) · [开发文档](docs/开发文档.md)**

</div>

---

## 为什么是 SiteLens

成熟工具的组合（Nuclei + httpx + 子域工具 + 报告器）能产生大量警报，但它们的输出是各自为政的警报。SiteLens 只做一件事：**把每条警报变成可复核的验证结论**。

- 每条发现经**二次确认重放**，杜绝"一击即报"；
- 每条发现附带**证据链**：重放请求、响应快照、命中信号、curl 一键复现；
- 引擎 + 指纹 + 情报 + 报告装在**一个零运行时依赖的二进制**里（不需要 Node/Python/JRE），下载即用；Web 界面的中文字体走 Google Fonts CDN，该 CDN 不可达时自动回退系统字体（只影响观感，不影响任何功能）；
- **内置回归靶场门禁**：每次引擎改动都跑真实缺陷命中与零误报断言。

如果你需要的是更多的警报，成熟组合很好；如果你需要的是更少但可复核的结论——这就是 SiteLens 的位置。

---

## 产品架构

SiteLens 是**单二进制引擎 + 零构建前端**的验证器：CLI、Web 控制台、扫描引擎、数据资产与前端全部打进一个可执行文件，下载即跑。引擎侧零外部运行时依赖（无数据库、无外部服务、无 Node/Python 运行时），前端无构建步骤、静态资源随二进制内嵌（Turbo 也已本地内嵌为 `/js/turbo.js`）；唯一的外部请求是网页外壳的字体（Google Fonts 的 Noto Sans SC + jsDelivr 的霞鹜文楷样式表），不可达时回退系统字体栈，不影响扫描能力。

### 分层结构

```
cmd/sitelens        进程入口：scan / serve / audit / update-* 子命令
internal/
  engine            扫描编排器：阶段调度、进度回调、取消、结果聚合
  target/httpx      目标校验（SSRF 防护）与 HTTP 采集
  crawler           同域爬取 + headless 渲染（chromedp）
  sitelens          指纹识别（响应头/Cookie/Meta/HTML/Script/icon_hash）
  intel             漏洞情报库：CVE/CVSS/KEV 三级判定
  checks/nuclei     验证型 check 与 Nuclei 模板漏斗
  modules           可选模块：目录/子域/接管/端口/WebShell
  dast              参数级主动探测（XSS/SQLi/重定向/穿越/盲注 + 深度面）
  audit             白盒污点分析
  security          安全响应头评分
  store             扫描历史持久化 + 异步作业管理
  server            HTTP 服务：REST API + 内嵌 SPA + 报告导出
data                指纹库 / 情报库 / 字典等数据资产
web                 内嵌前端（HTML/CSS/JS，零构建）
```

### 一次扫描的数据流

引擎 `engine.Scan` 是一条**顺序流水线**，每个阶段都可独立降级（数据缺失只跳过该能力，不阻塞整体）：

```
目标校验 → 认证登录 → 首页采集 → JS 攻击面提取 → 同域爬取
   → 指纹识别 → 安全头评分 → 专项 check → Nuclei 模板子集
   → 被动检测 → DAST 参数探测 → 子域/目录/端口/WebShell 枚举
   → TLS/DNS 检测 → 情报关联 → 安全评分
```

**关键设计**：指纹库（`sitelens.Matcher`）与情报库（`intel.KB`）支持运行期热替换，进行中的扫描持旧快照、新扫描取新数据，互不干扰；单次扫描全程用同一份数据快照，保证结果自洽。

### 交付形态

| 形态 | 入口 | 说明 |
|---|---|---|
| 桌面版 | 安装包 `SiteLens-Setup-*.exe` | **Wails 壳**（Go + 系统 WebView2）+ 引擎，安装即用（Windows 正式交付形态） |
| 桌面版（Linux） | `.deb` / `dist/wails/linux-*/` | 同一 Wails 壳 + 引擎，`tools/wails_build_unix.sh` 构建（CI 已验证 amd64 构建与 deb 打包） |
| 桌面版（macOS） | `.app` / `.dmg` | 代码已移植（平台能力拆分完成），待 macOS 实机验证与签名公证 |
| CLI | `sitelens scan <url>` | 全流水线扫描，stdout 出 JSON，可直接管道消费；经 npm 包 `@fengqiao666/sitelens-cli`（`tui/`）分发 |
| Web 控制台 | `sitelens serve` | 内嵌 SPA + REST API，默认 `http://127.0.0.1:5000` |
| 白盒审计 | `sitelens audit <dir>` | 源码污点分析，输出 JSON 报告 |

以上形态共用同一个 `internal/engine` 编排器与 `internal/store` 历史库——**同一套引擎，多种用法**。

### 仓库结构

| 目录 | 职责 |
|---|---|
| `cmd/` | Go 入口：`sitelens`（CLI，随 TUI npm 线分发）、`sitelens-engine`（桌面引擎） |
| `internal/` | 引擎主体（扫描 / 检查 / 情报 / 存储 / 服务） |
| `web/` | 前端源码，经 `go:embed` 编进引擎二进制 |
| `ml/` | ML 子系统：Python 训练 / 导出流水线 + 模型资产（`ml/models/`，线性模型随仓库分发） |
| `data/` | 运行时数据（NVD 快照 / 情报 / 字典） |
| `packs/` | 模板池（含 `src/protocol/` 模板源） |
| `desktop-wails/` | 桌面壳（Wails + WebView2）+ 安装器（`installer/`），拉起引擎并加载其 HTTP UI |
| `tui/` | 命令行 npm 包（唯一 CLI 入口） |
| `tools/` | 构建 / 发版 / CI 脚本（含 `build-engine.js`） |
| `docs/` | 文档（`docs/assets/` 放 README 配图） |
| `vendor/` | Go 依赖（离线构建） |
| `.archive/` | **保留但不参与构建/测试/发版**的退役产物（Electron 壳、旧发行说明、旧图等），见 [.archive/README.md](.archive/README.md) |

依赖关系：`tui/` 打包 `cmd/sitelens`；`desktop-wails/` 拉起 `cmd/sitelens-engine`；两者共用 `internal/` 引擎，`web/` 由 `go:embed` 编进引擎二进制。

模块划分与扩展方式见 [开发文档](docs/开发文档.md)。

## 它能证明什么（真实靶场实测）

SiteLens 不是只报"可能有问题"的扫描器——每条发现都做**二次确认重放**，并附带证据链。以下是它在标准靶场上的实际表现：

| 靶场 | 模式 | 实测结果 |
|---|---|---|
| DVWA（官方镜像，认证态） | full / apocalypse | **真实命中 LFI（读到 `/etc/passwd`）与 phpinfo** |
| pikachu / sqli-labs / upload-labs / xsslabs | full | 反射 XSS、SQL 注入、文件上传缺陷命中 |
| 干净站点（对照） | full × 2 轮 | **内置回归靶场零误报门禁通过** |
| 劫持探测 | takeover | 子域接管指纹命中，可自证 |

同一条扫描管线，在"该报的地方报得准、不该报的地方不吭声"，这就是它和玩具扫描器的区别。

## 五分钟上手

**方式一：桌面安装包（推荐）** —— 从 [Releases](../../releases) 下载 Windows x64 的 `SiteLens-Setup-5.3.4.exe`、Linux x64 的 `.deb` 或 macOS Apple Silicon 的 `.dmg`。Windows 安装程序由 SiteLens 自有界面和安装逻辑实现；三端包都内置 Wails 客户端与扫描引擎。详见 [desktop-wails/README.md](desktop-wails/README.md)。

**方式二：源码**

```bash
go build -o sitelens.exe ./cmd/sitelens
./sitelens.exe serve             # Web 控制台，默认 http://127.0.0.1:5000
./sitelens.exe scan <url>        # 命令行全流水线扫描，JSON 输出
```

## 配置

配置文件从示例复制：把 [`.sitelens.example.yml`](.sitelens.example.yml) 复制为 `.sitelens.yml`，放在工作目录即可被自动加载；不改也能跑，默认零外部依赖。

- **完整键位语义见该示例文件内的注释**（`scan` / `target` / `checks` / `crawler` / `dast` / `auth` 等段）；
- **监听非回环地址时务必配 API Token**：把 `web.listen` 改成 `0.0.0.0:5000` 这类非回环地址、且未配置 token 时，启动只会打一条醒目告警并照常监听（`internal/server/server.go` 的 SEC-8 加固）——**告警不是硬闸**，但此时全部 `/api/*`（含主动扫描能力）对所在网络开放，生产部署请设 `SLENS_API_TOKEN` 或 `web.api_token`；配了 token 后 `/api/*` 一律要求 `X-Token` 头（常量时间比较），鉴权行为与既往版本一致；
- 主动验证能力默认关闭，只有显式开启才会发包（且带硬上限）；
- `target.allow_private` 是私网/本机扫描的安全闸，默认关，仅自有或已书面授权的靶场/内网开启；除配置文件外，也可在「设置 → 引擎配置 → 目标安全」开关，保存后立即生效（gov.cn 与云厂商元数据端点始终硬阻断）；
- ML 资产是可选的补充分析：历史模型包含 CVE 产品预测、CWE 类型预测和 CVSS 文本回归；缺少资产时引擎跳过这些预测。桌面发行包不携带模型权重、词表或 ONNX runtime。NVD/CVSS 数据匹配和确定性技术指纹映射独立运行；指纹映射已是产品调度的主路径，模型不会决定漏洞命中与否。

## 七种扫描模式

| 模式 | 一句话定位 |
|---|---|
| `quick` | 核心验证集，分钟级出结果 |
| `standard` | 爬虫 + 指纹 + 基础 DAST |
| `deep` | 扩展验证集 + 无头浏览器渲染 |
| `full` | 全流水线（模板子集 + 全模块），最常用 |
| `assets` | 资产测绘：子域 / 端口 / 服务面 |
| `stealth` | 隐匿姿态穿 WAF（限速 + 伪装） |
| `apocalypse` | 全模块 + 大模板量，请求量大，谨慎使用 |

## 证据链长什么样

每条验证发现都带四件套：**重放请求、响应快照、通道命中信号、curl 一键复现**。
下面是一条真实形态的发现（JSON 导出）：

```json
{
  "check": "bool-blind-sqli",
  "title": "布尔盲注（SQL 差分确认）",
  "severity": "high",
  "url": "https://target.example.com/v?id=1",
  "evidence": "HTTP 200（二次确认）· 状态码命中 + 词命中",
  "signals": ["状态码命中", "词命中 'sql syntax'"],
  "request": "GET /v?id=1 AND 1=1 HTTP/1.1\r\nHost: target.example.com\r\n",
  "response": { "status": 200, "size": 1000, "snippet": "…query ok…" },
  "replay": "curl -sk --path-as-is 'https://target.example.com/v?id=1 AND 1=1'",
  "confirmed": true
}
```

粘贴 `replay` 命令即可亲手复核——**证据可核对，是验证器和普通扫描器的分界线**。

## 在引擎里工作的是什么

<details>
<summary><b>展开能力清单</b></summary>

- **指纹识别**：372 条精编规则（响应头 / Cookie / Meta / HTML / 脚本 / icon_hash favicon 哈希）+ 主动路径指纹
- **模板漏斗三前端**：nuclei path 形态、raw 请求形态（官方库大量模板 / 新版 afrog / TscanPlus）、afrog 经典 rules+expression——保守转换，不能诚实映射的整条拒收
- **DAST 主动探测**：探针序列 + 类内首个命中短路——反射 XSS / 报错 SQLi（特征表 + **报错状态差分**，覆盖只回通用 500 页、无报错回显的目标）/ 开放重定向 / 路径穿越（多文件 × 6 编码绕过）/ 时间型 + 布尔差分盲注（URL 参数与表单字段）
- **DAST 深度探测面**（v5.1，`[dast] deep_probes` 总闸）：SSTI（模板表达式求值回显）、表达式注入（EL/SpEL/OGNL）、命令注入（时间差分 + **运算结果回显**，覆盖只回显命令输出、无延迟差的模块）、CRLF 响应头注入、NoSQL / XPath / LDAP 注入（数据层报错回显）、JNDI（Log4Shell）特征、XXE（XML 外部实体）、文件上传受理面（无害文本文件，非绕过验证）、Cookie/头注入通道——全部走同一套探针序列、类内短路与证据链
- **会话与持久化面**：弱随机标识差分（时间戳 / 短整数形态的会话标识与防缓存令牌，跨两次取样比对）、存储型 XSS（写无害标记 → 跨请求读回，判定回显上下文可执行性）、敏感页缓存卫生（会话/账户页缺 `no-store`）
- **SSRF 出带确认**：自托管 beacon（`/b/<128 位随机 token>`），目标回连即出带确认，不依赖外部服务，默认关闭
- **403 绕过探测**：路径变异 × 信任头 × 改写头 × HEAD/OPTIONS 变体表，命中即报"访问控制可被绕过"
- **漏洞情报关联**：11024 条情报 + CVSS v3.1 评分 + OSV 在线同步 + KEV 在野利用，三级判定（确认 / 可能 / 不受影响）
- **目录 / 子域 / 接管**：软 404 基线 + 回显剔除；**端点扩展**（爬取到的同域链接并入候选集，词表猜不到的自定义端点也能核到，命中带来源回链）+ **目录列表识别**（IIS/Apache/Nginx 索引页标记，可直读目录/备份/配置的独立发现）；子域 DNS 枚举 + 接管指纹
- **登录爆破审计**：字典爆破 + 验证码识别 sidecar；登录页认不到 `<form>`（SPA 受控组件 / JS 接管提交）时走**登录请求自动识别**（脚本字面量 + 游离密码框推断端点 → 一次错误凭据探测确认处理器语义 → 表单或 JSON 模式继续爆破，识别过程逐候选写进事件流）；命中判定走**响应语义**（JSON 字段 / 新增会话 Cookie，语义明确失败即否决）；命中弱口令后**带会话复扫登录后可访问页面**（可达性实测 + 登录后新面 DAST）。入口 401/403 不终止扫描（Basic 弱口令审计照跑），弱口令审计段整段 panic 隔离
- **白盒源码审计**：TAINT 污点分析引擎（Python / **PHP** / JS-TS / Java / Go 行级 + AST 通道，AST 默认开、非 CGO 自动回退行级）+ **净化器表**（按通道：XSS / SQL / 命令 / 路径 / SSRF，净化过的参数不再报也不传播污点）+ 规则库（PHP 13 条，全语言规则合计 63 条），`sitelens audit <dir>`；SCA 解析 go.mod / package-lock.json / requirements*.txt / **composer.lock**，漏洞查询用**随包内嵌 OSV 库**（npm / PyPI / Go / Packagist 高频包）
- **审计豁免（AU-04）**：`.sitelens.yml` 的 `audit.waivers`（规则精确/前缀通配 + 文件 glob + 理由 + 可选条数上限）或源码注释 `sitelens:ignore` / `sitelens:ignore-next-line`；命中即移出 findings，但报告里有 `waived` 段留痕（条数 + 规则/文件/行号/理由），不静默吞告警
- **批量与历史**：批量扫描、历史记录、双扫描 diff、漏洞检索、JSON/CSV/宽表/HTML/MD/SARIF/**HAR** 多格式导出（HAR 可导入浏览器 DevTools 复核扫描器实际发出的请求）

</details>

## 源码整改与离线复核（5.3.4）

在 **设置 → 引擎配置 → 源码审计 · AutoFix** 开启「生成修复建议」，再回到源码审计。展开一条记录，可以直接跳到原文件、对照修改前后的代码、查看回归检查项。上下文不足时只给人工处理建议。所有补丁都需要人工审阅，SiteLens 不会写回源码。

改代码前选「留作下次对照」，重新选择修改后的项目即可看到新增、仍然存在和本次未出现的记录。交给同事复核时，导出单文件 HTML，里面保留相对文件名与行号，省去原始代码和补丁。复核人可以离线补充结论、保存带批注的副本，或导出 CSV 台账。

详见 [AutoFix 与离线复核指南](docs/release-5.3.4/AutoFix与离线复核.md)，包括命令行参数、支持的改写、适用条件和每种导出文件包含的内容。

## 工程质量

- **22 个包的单元测试**（62 个测试文件）+ CI 阻断级 `-race` 竞态门禁
- **govulncheck** 依赖漏洞扫描，当前零发现
- **百万次级 fuzz** 锤炼模板转换漏斗与 DSL 安全子集求值器
- **靶场回归门禁**：`tools/regression_nightly.sh`（农场→矩阵→**内置回归靶场零误报断言**→拆场；这是固定靶场的门禁口径，不代表真实互联网环境的误报率承诺）
- **3.0 利用器**：非 HTTP 协议检测（568 协议模板，netx 拨号层）· 利用级无害验证（四通道，授权闸默认关）· 验证回归（replay + regression CLI）
- **情报规模**：NVD 字典 435,138（2026-12-28 快照）+ 模板情报行 29,556，关联情报合计 31,541 条；指纹库 13,727 条
- **模板规模**：全库可运行模板 **133,640 条**（官方 nuclei-templates http+协议族 / afrog-pocs / Wordfence CVE 镜像 / linuxadi/40k 合集 / coffinxp / UltimateSec 极致攻防，统一漏斗准入 + 靶场实弹校准）
- **情报与指纹**：NVD CVE 字典全量镜像 **435,138 条**（update-nvd，2026-12-28 快照）+ 模板情报行 **29,556 条**（update-tplintel，覆盖 10,289 产品），漏洞情报合计 **40,580 条**；指纹库 **13,727 条**（精编 372 + webappanalyzer 2,377 + EHole 中文产品 10,978）

## 路线图 —— 产品远景

<div align="center">
  <img src="docs/assets/roadmap-banner.png" width="100%" alt="SiteLens 产品远景路线图：从发现到智能，构建面向未来的红队验证与安全智能系统">
</div>

**不是工具的堆叠，而是红队能力与机器学习的深度融合。** 从发现到自进化，让安全验证更智能、更高效、更有价值。

| 版本 | 定位 | 核心问题 | 关键能力 |
|---|---|---|---|
| **1.0 发现器**（已发布） | DISCOVERY | 看见攻击面 | 指纹识别 · 资产发现 · 情报关联 · DAST · 扫描模式 |
| **2.0 验证器**（已发布） | VERIFICATION | 证明漏洞真实存在 | 证据链（请求/响应/命中）· 盲注/出带验证 · 认证态复用 · 可复现报告 |
| **3.0 利用器**（已发布） | EXPLOIT VALIDATION | 证明漏洞能够影响 | 非 HTTP 协议检测（568 协议模板）· 利用级无害验证四通道 · 验证回归 replay · 数据扩容 · 桌面安装版唯一交付形态 |
| **4.0 攻击链·黑白盒验证**（已发布） | ATTACK CHAIN | 把结果连成证据链 | 事实图与证据关联 · 黑白盒关联 · AST/Data Flow · CWE 关联 · 攻击链还原（证据驱动，不做自动路径推理）· 内存治理 |
| **5.0 安全推理器·ML**（已发布，当前 5.x 线 · v5.3.4） | ML REASONING | 让机器理解安全关系 | 风险评分 · 漏洞关联预测 · 攻击路径评分 · 验证目标排序 · 异常行为识别 · 模板调度 CVE 通道 |
| **6.0 红蓝对抗验证** | RED-BLUE VALIDATION | 验证攻击，也验证防御 | 攻击验证 · 检测结果 · 防御结果 · 攻防效果对比 · 重新验证 |
| **7.0 安全知识系统** | SECURITY INTELLIGENCE | 积累安全经验 | 漏洞 · 证据 · 攻击链 · 代码关系 · 历史案例 |
| **8.0 ML 智能攻防引擎** | 从工具到决策 | 下一步做什么？ | ML 模型 · 决策引擎 · 状态管理 · Planner · 工具编排 |
| **9.0 自主安全验证** | AUTONOMOUS VERIFICATION | 自主寻找并验证薄弱点 | 安全假设生成 · 验证路径选择 · 结果反馈 · 动态调整策略 |
| **10.0 多智能体安全系统** | MULTI-AGENT | 专业 Agent 协作 | Discovery / Analysis / Verification / Attack-Chain / Defense Agent |
| **11.0+ 自进化攻防平台** | SELF-EVOLVING | 持续学习，自我进化 | 持续学习 · 策略优化 · 知识增长 · 模型迭代 · 验证经验反哺 |

**能力演进**：发现能力 → 证明能力 → 攻击链能力 → 黑白盒融合 → ML 推理 → 红蓝闭环 → 知识积累 → Agent 决策 → 自主验证 → 多 Agent → 自进化

**已定型的版本宣发图**（3.0 利用器 / 4.0 攻击链）：

<div align="center">
<img src="docs/assets/release-3.0.0.png" width="100%" alt="SiteLens 3.0.0 利用器 — 让漏洞从可能到可利用。更大规模的检测覆盖、更深入的影响证明、更全面的情报数据。">
</div>

<div align="center">
  <img src="docs/assets/banner-4.0-attackchain.png" width="100%" alt="SiteLens 4.0 攻击链·黑白盒验证 — 从单点突破，到攻击链分析。Attack Chain Analysis">
</div>

## 合规

使用本工具产生的合规责任由使用者承担，请遵守所在司法辖区的法律法规。主动能力默认关闭且有硬上限；`*.gov.cn` 政府站点在代码层面被强制拒绝扫描，该保护无法通过配置关闭。

**多租户数据面隔离已按 `tenant` 字段接线（BL-5 / A-04 已修复）**：`web.auth_mode=token` 的 HMAC 令牌 / RBAC / `X-Tenant-ID` 负责"谁是谁"；存储层（JSON/Tiered 与 SQL 后端）记录带 `tenant` 字段，`/api/history`、`/api/export`、`/api/graph`、`/api/diff`、`/api/replay`、`/api/triage`、job 等按 `{id}` 读取/删除的接口均做跨租户归属校验，不匹配一律 **404**（不泄露存在性），列表/统计只返回本租户数据。**边界如实说明**：多租户目前是「认证基座 + 单机/单库数据隔离」——SQL 后端请自行评估跨实例共享库的隔离与运维（无分布式租户配额/审计）；`web.auth_mode=none`（默认单机部署）下记录 `tenant` 为空、全局可见（既有行为不变）。细节见 `内部文档（不随仓库分发）`（内部文档，不随仓库分发）。

## 开源协议

本项目基于 **[GPL-3.0](LICENSE)** 协议开源：任何基于本项目的二次开发与再发布，必须同样以 GPL-3.0 开源并保留原始版权声明。

---

<div align="center">
<sub>SiteLens 站点透视 · fengqiao · 单二进制 · 引擎零外部依赖 · 前端零构建</sub>
</div>
