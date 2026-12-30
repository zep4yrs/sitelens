<div align="center">
  <img src="docs/assets/logo.png" width="88" alt="SiteLens 站点透视">
  <h1>SiteLens · 站点透视</h1>
  <p><strong>看见攻击面，验证风险，把证据带回去。</strong></p>
  <p>面向授权安全测试的 Web 安全验证平台，提供桌面工作台、扫描引擎与源码审计。</p>
  <p>
    <a href="https://github.com/zep4yrs/sitelens/releases/tag/v5.3.5"><img alt="Desktop 5.3.5" src="https://img.shields.io/badge/desktop-v5.3.5-2455d6"></a>
    <a href="LICENSE"><img alt="GPL v3" src="https://img.shields.io/badge/license-GPL--3.0-777"></a>
    <img alt="Windows x64, Linux x64, macOS arm64" src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20macOS%20arm64-14804a">
  </p>
  <p>
    <a href="https://github.com/zep4yrs/sitelens/releases/tag/v5.3.5">下载</a> ·
    <a href="docs/release-5.3.5/release-body-5.3.5.md">5.3.5 更新说明</a> ·
    <a href="docs/产品说明.md">产品能力</a> ·
    <a href="docs/开发文档.md">开发文档</a>
  </p>
  <p>
    <a href="README.md">简体中文</a> ·
    <a href="README.en.md">English</a> ·
    <a href="README.ru.md">Русский</a>
  </p>
</div>

---

## 先看它怎么工作

![SiteLens 5.3.5 工作台：选择检查方式并查看一次本机示例扫描结果](docs/assets/readme-demo-scan.gif)

*动图使用本机示例站点演示工作台设置和报告结果；没有访问第三方目标。*

**SiteLens 把发现、验证、复核和回归放进同一条工作流。** 目标范围和检查动作由操作者选择；扫描结果保留实际覆盖范围与判定依据，供人工复核和整改交接。

> 只对你拥有或明确获准测试的目标运行。自动扫描不能证明目标不存在其他风险。

## 下载与快速开始

| 平台 | 安装包 | 安装 |
| --- | --- | --- |
| Windows x64 | [SiteLens-Setup-5.3.5.exe](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens-Setup-5.3.5.exe) | 运行 SiteLens 自有安装程序 |
| Linux x64 · Debian / Ubuntu | [SiteLens_5.3.5_amd64.deb](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens_5.3.5_amd64.deb) | <code>sudo apt install ./SiteLens_5.3.5_amd64.deb</code> |
| macOS · Apple Silicon | [SiteLens_5.3.5_arm64.dmg](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens_5.3.5_arm64.dmg) | 打开 DMG，把 SiteLens.app 拖入“应用程序” |
| SHA-256 | [SHA256SUMS.txt](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SHA256SUMS.txt) | 按系统工具核对下载文件 |

1. 启动桌面版，在左侧输入授权目标。
2. 检查扫描范围、验证动作和强度。默认选择包含主动探测的检查项。
3. 开始任务，查看覆盖范围和结果证据；需要交接时导出交互式离线报告。

标准强度运行核心验证集，不运行社区模板池。深度、完整和穷尽逐档增加模板与字典预算；穷尽档最耗时、请求量最高。

## 能力一览

| 工作环节 | 能力 |
| --- | --- |
| 发现资产 | HTTP 采集与同域爬取、JS / SPA 路由线索、技术指纹、子域、目录、端口与协议探测 |
| 验证风险 | 参数级 DAST、验证模板、登录态复用、被动检查；可选高级 Web 检查 |
| 审计源码 | Python、PHP、JavaScript / TypeScript、Java、Go 规则与污点分析；支持的依赖清单 SCA |
| 复核交付 | 历史与差异、证据记录、离线交互报告、JSON / CSV / Markdown / SARIF / HAR |
| 自动化 | REST API、批量任务、结构化事实图、MCP stdio 接口、部分发现回归重放 |
| 界面语言 | 简体中文、English、日本語、한국어、Deutsch、Français、Español、Русский（界面外壳与设置页外观页签） |

### 一次任务的路径

```mermaid
flowchart LR
    A[授权目标] --> B[发现页面与端点]
    B --> C[运行所选检查]
    C --> D[按证据复核结果]
    D --> E[整改与记录]
    E --> F[对照或回归复测]
```

## 详细说明

<details>
<summary>界面语言（8 门）与覆盖率边界</summary>

### 支持的语言

| 语言 | 代码 | 自称 |
| --- | --- | --- |
| 简体中文 | zh-CN | 简体中文 |
| English | en-US | English |
| 日本語 | ja-JP | 日本語 |
| 한국어 | ko-KR | 한국어 |
| Deutsch | de-DE | Deutsch |
| Français | fr-FR | Français |
| Español | es-ES | Español |
| Русский | ru-RU | Русский |

在 **设置 → 外观与个性化 → 语言** 切换，选完立即生效并记住。选项列表取自 `i18n.langs()`（单一来源），仍由 `web/js/i18n.js` 异步加载，字典未就绪时按静态两门降级显示，不空着。

短码与地区变体会归到上表某一门：`zh-Hans / zh-TW → zh-CN`、`en-GB → en-US`、`ja / jp → ja-JP`、`ko / kr → ko-KR`、`de-AT → de-DE`、`fr-CA → fr-FR`、`es-419 → es-ES`、`ru → ru-RU`；未知语言回退中文。

切换语言时一并跟随的三处：`<html lang>`（屏幕阅读器发音规则）、字体栈（日文汉字走日文字体栈，不会被中文字体顶成中文写法）、日期与数字的 `toLocaleString()`。

### 已覆盖

导航、模式行、按钮、表单标签、状态提示、空态、严重度、表头、页面标题、无障碍名，以及设置页「外观与个性化」页签的全部文案。

### 还没覆盖（说清楚）

设置页「引擎配置 / 数据管理 / 协议与声明」三个页签正文、工作台左栏选项，以及历史 / 情报 / 攻击链 / 反馈 / API 文档等页面正文仍是中文（约 1.9 万条文案）。字典骨架与门禁已就位，后续按页面逐批补。

### 新增一门语言

在 `web/js/i18n.js` 里加一份与 `zh-CN` 键集合完全对称的字典，并把代码加进 `SUPPORTED` 与 `LANG_NAMES`——设置页选项、皮肤导入导出的语言白名单、短码归一都从同一处取，不用再改页面。`node --test scripts/i18n.test.mjs` 会拦住缺键、缺 `{n}` 占位符和空译文。

</details>

<details>
<summary>扫描范围、强度与安全控制</summary>

### 三个选择维度

| 维度 | 选项 |
| --- | --- |
| 范围 | Web 站点、子域资产、端口服务、协议模板、JS 端点、敏感信息 |
| 验证动作 | 被动、主动指纹、目录探测、WebShell、参数注入、403 绕过、利用级验证 |
| 强度 | 快速、标准、深度、完整、穷尽 |

强度只调整已选中的检查；它不会自动打开未勾选模块。

| 档位 | 实际执行 |
| --- | --- |
| 快速 | 不运行内置验证集和社区模板池；缩小字典与端口范围 |
| 标准 | 核心验证集和标准字典；默认不运行社区模板池 |
| 深度 | 核心验证集、社区模板池（预算上限 3,000）和扩大后的字典 |
| 完整 | 全量验证集、社区模板池（预算上限 6,000）、完整字典与端口集 |
| 穷尽 | 全量验证集、社区模板池（预算上限 12,000）和最大字典 |

被动 Web 检查不发送主动验证探针，也不使用强度档位。若同时选择子域、端口或协议范围，这些资产检查仍会发出相应网络请求。

高级 Web 检查默认关闭：

- 越权矩阵需要操作者提供多个角色的会话。
- 业务逻辑和上传类检查默认只生成计划或以 dry-run 运行。
- 反序列化检查可识别入口，不等于执行利用。
- 利用级无害验证需要额外开启总闸。

私网和本机目标默认拒绝。授权靶场可在 **设置 → 引擎配置 → 目标安全** 开启 <code>target.allow_private</code>；可用 <code>scan.allow_hosts</code> 固定扫描白名单。gov.cn 和云厂商元数据地址仍受代码保护。

</details>

<details>
<summary>源码审计、AutoFix 与离线报告</summary>

### 源码审计

当前支持 Python、PHP、JavaScript / TypeScript、Java、Go。构建条件允许时启用 AST 分析；不支持 CGO 的构建退回行级规则分析。SCA 检查 go.mod、package-lock.json、requirements*.txt 和 composer.lock。

AutoFix 默认关闭，只对一部分上下文明确的记录生成补丁建议。当前覆盖包括部分 Go TLS / 弱随机数 / 摘要、Java 弱随机数、浏览器端 TypeScript 弱随机数、部分 JavaScript / TypeScript eval 调用和符合条件的 PyYAML 读取。建议标记为未验证；不会执行项目代码或写回源码，需要开发者审核并运行项目自己的检查。

基线和差异用于比较两次审计。文件移动、行号改变或审计范围变化都可能影响匹配，差异不能单独证明问题已修复。

### 离线交接

扫描 HTML 导出为单文件交互报告，可搜索、筛选和填写人工复核意见，并导出批注 JSON 或 CSV。源码复核报告可记录审计意见和整改状态。人工意见与扫描原始结论分开。

扫描报告省略原始请求、响应正文、证据文本和复现命令。报告中的人工批注仍可能含项目名、工单号或人员信息，分享前请检查内容。

完整步骤和支持场景见 [AutoFix 与离线复核指南](docs/release-5.3.4/AutoFix与离线复核.md)。

</details>

<details>
<summary>命令行、API 与 MCP</summary>

### Go 引擎命令

在仓库根目录安装 Go 1.26.12 工具链后：

```bash
go run ./cmd/sitelens serve
go run ./cmd/sitelens scan https://authorized.example
go run ./cmd/sitelens audit ./src --sca
```

Web 服务默认监听 127.0.0.1:5000。CLI 配置读取当前目录的 .sitelens.yml；可以从 [配置示例](.sitelens.example.yml) 开始。

### npm 终端工具

```bash
npm install -g @fengqiao666/sitelens-cli
sitelens
sitelens scan https://authorized.example --level standard
```

TUI 是独立的 npm 发布线，版本和 --level 参数与桌面工作台分别维护。详见 [TUI README](tui/README.md)。

### API / MCP

Go 引擎提供 REST API。MCP stdio server 可向兼容客户端提供能力查询、扫描状态、结果、历史和复核相关工具。主动 MCP 工具默认关闭；开启后仍受一次性确认和目标白名单约束。

</details>

<details>
<summary>架构、部署和数据处理</summary>

桌面版由 Wails 外壳启动本机 Go 引擎；浏览器工作台由引擎服务托管。npm 终端包独立分发命令行交互工具与相应平台的引擎。

    desktop / web / npm TUI / MCP
                  ↓
       Go engine + REST API
       ├─ discovery / DAST / audit
       ├─ templates / fingerprints / intel
       └─ history / graph / reports

主要目录：

| 路径 | 内容 |
| --- | --- |
| cmd/sitelens/ | Go 命令入口 |
| internal/ | 扫描、审计、情报、存储和 API |
| web/ | 工作台与报告界面 |
| desktop-wails/ | 桌面外壳 |
| desktop-setup/ | Windows 自有安装器与删除器 |
| tui/ | npm 终端工具 |
| data/、packs/ | 情报和规则数据 |
| docs/ | 产品、发行和开发说明 |

桌面版默认在本机运行。Windows 用户数据位于 %APPDATA%\SiteLens-Wails，卸载程序不会自动删除用户数据。自托管 Web 服务在服务端处理扫描；远程源码审计会把所选源码发给当前服务。

服务默认只监听 127.0.0.1:5000。改为非回环地址时应配置 web.api_token 或 SLENS_API_TOKEN 并限制网络访问。服务在未配置令牌时会告警但继续监听，告警不是访问控制。

默认反馈地址为空，不会自动向项目提交反馈或使用遥测。扫描会向目标发送你选中的探测请求；更新情报会访问对应数据源。网页字体通过公共 CDN 加载，失败时退回系统字体。

</details>

<details>
<summary>限制与发行注意事项</summary>

- 扫描覆盖受目标可达性、登录流程、爬取深度和检查选择影响；复杂 SPA、MFA、验证码和自定义认证可能需要额外配置。
- 静态分析受语言语法、框架与调用上下文影响；支持的依赖清单以当前实现为准。
- 发现或关联结果不代表已经完成完整安全审计；没有命中也不能证明不存在漏洞。
- 5.3.5 桌面包不含 ML / ONNX 模型资源；依赖模型资产的补充预测会跳过。
- macOS DMG 未做 Developer ID 签名与公证；Windows 安装器没有公开 Authenticode 证书。
- Linux 仅发布 x64 Debian 包；macOS 仅发布 Apple Silicon DMG。Linux 与 macOS 需要手动更新。

</details>

## 文档与社区

- [产品说明与安装包区别](docs/产品说明.md)
- [5.3.5 发行说明](docs/release-5.3.5/release-body-5.3.5.md)
- [AutoFix 与离线复核](docs/release-5.3.4/AutoFix与离线复核.md)
- [开发文档](docs/开发文档.md)
- [桌面端说明](desktop-wails/README.md)
- [更新日志](CHANGELOG.md)
- [发行校验口径（release-matrix）](scripts/release/release-matrix.md)
- [English README](README.en.md) · [Русский README](README.ru.md)
- [问题反馈](https://github.com/zep4yrs/sitelens/issues)

提交问题前，请移除 Token、账号、真实目标、私网信息和扫描证据。

## 许可证

SiteLens 采用 [GNU GPL v3](LICENSE)。第三方依赖遵循各自的许可证。
