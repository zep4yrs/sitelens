# desktop-setup — Windows 自写安装器与删除器

Windows x64 的安装与卸载程序，都是本项目自己的 C# / Avalonia 代码，不用 NSIS、Inno 等通用安装器。
安装包内置完整 Wails 客户端 + 扫描引擎；删除器随客户端一起装进安装目录。

## 目录

| 路径 | 内容 |
| --- | --- |
| `SiteLens.Setup.Core/` | 共享内核（net8.0）：安装/移除事务、安装清单、品牌样式、自删除。两端共用 |
| `SiteLens.Setup/` | 安装器 `SiteLens.Setup.exe`：首次安装、同目录升级、修复、移除 |
| `SiteLens.Uninstall/` | 删除器 `uninstall.exe`：独立界面，也支持 `/S` 静默 |
| `Tests/` | 单测（xUnit，42 项）：安装→移除闭环、路径越界、清单校验、无头 UI 状态机 |
| `Tools/Preview/` | 无头渲染删除器各界面状态，导出 PNG 预览 |

## 构建

```bash
# 客户端载荷（先构建桌面客户端）
bash tools/wails_build.sh

# 删除器（自包含单文件，裁剪+压缩后约 20MB）
dotnet publish desktop-setup/SiteLens.Uninstall/SiteLens.Uninstall.csproj -c Release -r win-x64 \
  --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true -o dist/release/uninstall-publish
cp dist/release/uninstall-publish/uninstall.exe dist/wails/SiteLens/uninstall.exe

# 安装器（把整份 dist/wails/SiteLens 打进内嵌载荷）
dotnet publish desktop-setup/SiteLens.Setup/SiteLens.Setup.csproj -c Release -r win-x64 \
  --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true \
  -o dist/release/setup-publish
```

`tools/release_local.sh` 与 `.github/workflows/desktop-release.yml` 走的就是这条路径。

## 测试与预览

```bash
dotnet test desktop-setup/Tests/SiteLens.Setup.Tests.csproj -c Release
dotnet run --project desktop-setup/Tools/Preview/SiteLens.Setup.Preview.csproj -c Release -- docs/assets/uninstall-preview
```

测试在 Linux 上也能跑（net8.0 内核 + Avalonia 无头），CI 的「安装器/删除器回归」stage 跑的就是它。
预览工具同样不需要桌面环境：用 Avalonia Headless + Skia 渲染真实窗口再截图。

## 移除的规则

只删「安装清单里登记、且内容未改变」的程序文件：

- 清单 `.sitelens-install.json` 记录每个文件的 SHA-256；摘要不符的文件**保留**（用户改过），
  用户另放的文件与子目录也保留，目录只清理空的部分。
- 清单里的路径必须是安装目录内的相对路径（拒绝 `..`、盘符、反斜杠），解析到目录外就直接拒绝。
- 安装目录里的链接/重定向（reparse point）不会被跟随，遇到就停止。
- 清单缺失或损坏时不猜测删除，直接报「此目录没有可用的安装记录」。
- 用户数据（`%APPDATA%\SiteLens-Wails`）不在安装目录里，卸载不会碰。

删除器自己是 `uninstall.exe`，运行中删不掉，退出后由一条 PowerShell 短脚本收尾（删自己 + 回收空目录）。
