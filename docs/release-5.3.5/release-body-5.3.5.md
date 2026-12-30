# SiteLens 5.3.5

5.3.4 以来主要变化的合集：设置页可以直接配引擎，黑盒扫描更容易报出注入类漏洞，
默认扫描范围放大一档，Windows 卸载换成自写的带界面程序。

> 求稳可以继续用 5.3.4。本版的默认扫描范围与登录爆破力度都比之前大，升级前先看文末「升级说明」。

[简体中文](release-body-5.3.5.md) · [English](release-body-5.3.5.en.md) · [Русский](release-body-5.3.5.ru.md)

## 新增功能

- 界面新增六门常用外语（日本語 / 한국어 / Deutsch / Français / Español / Русский），在「设置 → 外观与个性化 → 语言」里选，选完立即生效并记住。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 设置页里就能配引擎：常用项直接可见，高级项按基础 / 进阶 / 专家三档收起，支持搜索、只看改过的项、一键恢复默认，危险项默认隐藏并标出风险。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 登录爆破的参数与字典也进了设置页：尝试上限、间隔、验证码相关配置都能改；用户名与口令字典可上传自己的词表，也能一键恢复内置。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Windows 卸载换成和安装程序同款的带界面程序：确认 → 移除 → 完成，也支持静默卸载；只删除安装时校验过、未被修改的程序文件，用户数据保留。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 黑盒扫描新增参数名探测：页面上没有链接、没有表单的隐藏参数也能被发现，注入类漏洞的检出明显增加。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 源码审计增强：PHP 规则扩充并加入误报净化，JavaScript / TypeScript / Java / Go 补上行级污点线索；随程序自带公开漏洞区间库，离线也能查依赖漏洞；支持配置或源码注释豁免，被豁免的条目在报告里单独留痕。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 登录检测更准：SPA 与 JSON 接口的登录框也能识别，命中弱口令后会带着会话继续检查登录后才能访问的页面。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## 体验优化

- 扫描记录多的时候启动不再卡住。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 开启无头渲染后，前端渲染页面能正常参与指纹与登录框识别。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 指纹与组件版本匹配更准，Log4Shell 等历史漏洞重新能命中。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 默认扫描范围整体放大一档：爬取页数、探测点与字典、源码审计范围都上调，同一目标的覆盖更完整。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 界面去掉多余的说明文字与徽章，页面更干净。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 启动动画不再和主界面一起弹出，浅色壁纸上的文字也能看清。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 攻击链页恢复显示扫描历史，导出 HTML 改为附件下载，自动更新开关状态不再回弹。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 随包漏洞情报按厂商 / 产品去重，条目少了一半，匹配更快、更省内存。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)

## 问题修复

- 修设置里填的 0（不限速、不限时）重启后被打回默认值。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 修「选择字体大小」没有反应。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 修命令行 TUI 在部分平台装不上、配置被意外覆盖。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 修自动更新的几处安全问题：安装包文件名严格校验、用系统接口提权拉起安装器、更新清单与下载强制 HTTPS。 — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- 修复 Windows 安装器启动时无法读取内嵌客户端载荷、误报安装包资源不完整的问题。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 修外部请求与报告的几处安全边界，敏感信息统一脱敏。 — [@Planto-AI](https://github.com/Planto-AI)(Rey) [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 修自身扫描的误报，并统一各处的版本号自报。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## 其他变更

- 升级依赖，修掉一处 WebSocket 内存放大漏洞。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- 版本常量、安装程序与启动窗口统一到 5.3.5。 — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## 下载

CNB 版本页提供 Windows、Linux 与 macOS Apple Silicon 安装包，并附有三端 SHA-256 校验清单：

- Windows x64：[SiteLens-Setup-5.3.5.exe](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens-Setup-5.3.5.exe)
- Linux x64（Debian/Ubuntu）：[SiteLens_5.3.5_amd64.deb](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens_5.3.5_amd64.deb)
- macOS Apple Silicon：[SiteLens_5.3.5_arm64.dmg](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens_5.3.5_arm64.dmg)
- 校验清单：[SHA256SUMS.txt](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SHA256SUMS.txt)

macOS DMG 未使用 Developer ID 签名与公证，首次打开需在「隐私与安全性」中手动允许。
桌面发行包不含 ML / ONNX 模型资产，依赖模型资产的补充预测在资产缺席时自动跳过。

## 升级说明

- Windows 直接运行新安装程序即可原地升级，用户数据目录不受影响。
- 默认扫描范围放大后，同一目标的请求量比 5.3.4 明显上升。想保持旧节奏，可在「设置 → 引擎配置」把爬取页数（`crawler.max_pages`）、探测点上限（`dast.max_params`）、限速（`scan.rate_max_rps`）调回旧值，或把噪声档位（`scan.opsec`）设为 `stealth` / `evasive`。
- 登录爆破每账号尝试上限从 3 提到 20，被锁号的风险比之前高；不熟悉的站点建议调回 3~5。
- 安全闸与硬上限没有放松：内网目标、利用级验证、带外回连探测、端口扫描仍默认关闭，限速仍有 10 次/秒的硬顶。

完整变更记录见 [CHANGELOG.md](https://cnb.cool/feng-qiao/sitelens/-/blob/main/CHANGELOG.md)。

Full Changelog: https://cnb.cool/feng-qiao/sitelens/-/compare/v5.3.4...v5.3.5
