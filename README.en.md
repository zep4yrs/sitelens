<div align="center">
  <img src="docs/assets/logo.png" width="88" alt="SiteLens">
  <h1>SiteLens</h1>
  <p><strong>See the attack surface, verify the risk, bring the evidence back.</strong></p>
  <p>A web security validation platform for authorized testing — desktop workbench, scanning engine and source audit.</p>
  <p>
    <a href="https://github.com/zep4yrs/sitelens/releases/tag/v5.3.5"><img alt="Desktop 5.3.5" src="https://img.shields.io/badge/desktop-v5.3.5-2455d6"></a>
    <a href="LICENSE"><img alt="GPL v3" src="https://img.shields.io/badge/license-GPL--3.0-777"></a>
    <img alt="Windows x64, Linux x64, macOS arm64" src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux%20x64%20%7C%20macOS%20arm64-14804a">
  </p>
  <p>
    <a href="https://github.com/zep4yrs/sitelens/releases/tag/v5.3.5">Download</a> ·
    <a href="docs/release-5.3.5/release-body-5.3.5.en.md">5.3.5 release notes</a> ·
    <a href="docs/产品说明.md">Product details (zh)</a> ·
    <a href="docs/开发文档.md">Developer docs (zh)</a>
  </p>
  <p>
    <a href="README.md">简体中文</a> ·
    <a href="README.en.md">English</a> ·
    <a href="README.ru.md">Русский</a>
  </p>
</div>

---

## How it works

![SiteLens 5.3.5 workbench: pick a check mode and review a local sample scan](docs/assets/readme-demo-scan.gif)

*The GIF drives the workbench against a local sample site; no third-party target was touched.*

**SiteLens keeps discovery, validation, review and regression in one workflow.** The operator chooses the scope and the actions; every result keeps the coverage actually reached and the reasoning behind it, so a human can review it and hand it over.

> Only run it against targets you own or are explicitly authorized to test. A clean scan does not prove the absence of other risks.

## Download and quick start

| Platform | Package | Install |
| --- | --- | --- |
| Windows x64 | [SiteLens-Setup-5.3.5.exe](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens-Setup-5.3.5.exe) | Run the SiteLens installer |
| Linux x64 · Debian / Ubuntu | [SiteLens_5.3.5_amd64.deb](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens_5.3.5_amd64.deb) | <code>sudo apt install ./SiteLens_5.3.5_amd64.deb</code> |
| macOS · Apple Silicon | [SiteLens_5.3.5_arm64.dmg](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SiteLens_5.3.5_arm64.dmg) | Open the DMG, drag SiteLens.app into Applications |
| SHA-256 | [SHA256SUMS.txt](https://github.com/zep4yrs/sitelens/releases/download/v5.3.5/SHA256SUMS.txt) | Verify the downloads with your platform tool |

1. Start the desktop app and type an authorized target on the left.
2. Review scope, validation actions and intensity. The default includes active probes.
3. Start the task, check coverage and evidence; export the interactive offline report when you need to hand it over.

Standard intensity runs the core validation set and skips the community template pool. Deep / Full / Exhaustive raise the template and wordlist budgets step by step; Exhaustive takes the longest and sends the most requests.

## Capabilities

| Stage | What it does |
| --- | --- |
| Asset discovery | HTTP collection and same-site crawling, JS / SPA route hints, tech fingerprinting, subdomains, directories, ports and protocol probes |
| Risk validation | Parameter-level DAST, validation templates, session reuse, passive checks; optional advanced web checks |
| Source audit | Python, PHP, JavaScript / TypeScript, Java, Go rules and taint analysis; SCA for supported manifests |
| Review and handoff | History and diff, evidence records, offline interactive report, JSON / CSV / Markdown / SARIF / HAR |
| Automation | REST API, batch jobs, structured fact graph, MCP stdio interface, regression replay of selected findings |
| UI language | 简体中文, English, 日本語, 한국어, Deutsch, Français, Español, Русский (shell and Settings → Appearance tab) |

### One task, end to end

```mermaid
flowchart LR
    A[Authorized target] --> B[Discover pages and endpoints]
    B --> C[Run the selected checks]
    C --> D[Review findings by evidence]
    D --> E[Remediate and record]
    E --> F[Re-check or regression]
```

## Details

<details>
<summary>UI languages (8) and what is not translated yet</summary>

### Supported languages

| Language | Code | Endonym |
| --- | --- | --- |
| Simplified Chinese | zh-CN | 简体中文 |
| English | en-US | English |
| Japanese | ja-JP | 日本語 |
| Korean | ko-KR | 한국어 |
| German | de-DE | Deutsch |
| French | fr-FR | Français |
| Spanish | es-ES | Español |
| Russian | ru-RU | Русский |

Switch in **Settings → Appearance and personalization → Language**; the change applies immediately and is remembered. The option list comes from `i18n.langs()` (single source) and is still loaded asynchronously by `web/js/i18n.js` — before the dictionary arrives the two static options are shown, never an empty control.

Short codes and regional variants fold into one of the languages above: `zh-Hans / zh-TW → zh-CN`, `en-GB → en-US`, `ja / jp → ja-JP`, `ko / kr → ko-KR`, `de-AT → de-DE`, `fr-CA → fr-FR`, `es-419 → es-ES`, `ru → ru-RU`. Unknown languages fall back to Chinese.

Three things follow the language switch: `<html lang>` (screen reader pronunciation rules), the font stack (Japanese kanji use the Japanese stack, so they are not rendered with Chinese glyph shapes), and `toLocaleString()` for dates and numbers.

### Covered

Navigation, mode row, buttons, form labels, status messages, empty states, severity labels, table headers, page titles, accessible names, and every string on the Settings → Appearance tab.

### Not covered yet

The bodies of the Settings tabs **Engine config / Data management / Protocol and notices**, the workbench left column, and the History / Intel / Attack chain / Feedback / API docs pages are still Chinese (about 19k strings). The dictionary skeleton and the tests are in place; those pages will be filled in batch by batch.

### Adding a language

Add a dictionary in `web/js/i18n.js` with exactly the same key set as `zh-CN`, then add the code to `SUPPORTED` and `LANG_NAMES`. The Settings options, the skin import/export language whitelist and short-code normalization all read from that single place — no page changes needed. `node --test scripts/i18n.test.mjs` fails on missing keys, missing `{n}` placeholders and empty translations.

</details>

<details>
<summary>Scan scope, intensity and safety controls</summary>

### Three dimensions

| Dimension | Options |
| --- | --- |
| Scope | Web site, subdomain assets, port services, protocol templates, JS endpoints, sensitive info |
| Actions | Passive, active fingerprinting, directory probing, WebShell, parameter injection, 403 bypass, exploit-level validation |
| Intensity | Quick, Standard, Deep, Full, Exhaustive |

Intensity only tunes what is already selected; it never turns on a module you did not tick.

| Level | What actually runs |
| --- | --- |
| Quick | No built-in validation set, no community template pool; smaller wordlists and port ranges |
| Standard | Core validation set and standard wordlists; community template pool off by default |
| Deep | Core validation set, community template pool (budget 3,000), wider wordlists |
| Full | Full validation set, community template pool (budget 6,000), full wordlists and port set |
| Exhaustive | Full validation set, community template pool (budget 12,000), largest wordlists |

Passive web checks send no active probes and ignore intensity. If you also select subdomain, port or protocol scope, those asset checks still make their own network requests.

Advanced web checks are off by default:

- The authorization matrix needs sessions for several roles from the operator.
- Business-logic and upload checks only produce a plan or run as dry-run.
- Deserialization checks identify entry points; that is not exploitation.
- Exploit-level harmless validation needs an extra master switch.

Private and local targets are rejected by default. Authorized labs can enable <code>target.allow_private</code> in **Settings → Engine config → Target safety**; <code>scan.allow_hosts</code> pins the scan allowlist. gov.cn and cloud metadata addresses stay protected in code.

</details>

<details>
<summary>Source audit, AutoFix and offline reports</summary>

### Source audit

Currently supports Python, PHP, JavaScript / TypeScript, Java and Go. AST analysis is used when the build allows it; builds without CGO fall back to line-level rules. SCA reads go.mod, package-lock.json, requirements*.txt and composer.lock.

AutoFix is off by default and only suggests patches for findings with clear context. Current coverage includes some Go TLS / weak randomness / digest cases, Java weak randomness, browser-side TypeScript weak randomness, some JavaScript / TypeScript eval calls and matching PyYAML reads. Suggestions are marked unverified: no project code is executed and nothing is written back; a developer reviews them and runs the project's own checks.

Baselines and diffs compare two audits. Moved files, shifted line numbers or a changed audit scope can affect matching, so a diff alone does not prove a fix.

### Offline handoff

Scan HTML exports to a single-file interactive report: search, filter, add review comments, and export the annotations as JSON or CSV. Source review reports record audit opinions and remediation status. Human opinions stay separate from the scanner's own conclusions.

The scan report omits raw requests, response bodies, evidence text and reproduction commands. Annotations may still contain project names, ticket numbers or people's names — check before sharing.

Full steps and supported scenarios: [AutoFix and offline review guide](docs/release-5.3.4/AutoFix与离线复核.md) (Chinese).

</details>

<details>
<summary>CLI, API and MCP</summary>

### Go engine commands

With the Go 1.26.12 toolchain installed at the repository root:

```bash
go run ./cmd/sitelens serve
go run ./cmd/sitelens scan https://authorized.example
go run ./cmd/sitelens audit ./src --sca
```

The web service listens on 127.0.0.1:5000 by default. The CLI reads .sitelens.yml from the current directory; start from the [example config](.sitelens.example.yml).

### npm terminal tool

```bash
npm install -g @fengqiao666/sitelens-cli
sitelens
sitelens scan https://authorized.example --level standard
```

The TUI is a separate npm release line: its version and `--level` parameters are maintained apart from the desktop workbench. See the [TUI README](tui/README.md).

### API / MCP

The Go engine exposes a REST API. The MCP stdio server offers capability queries, scan status, results, history and review tools to compatible clients. Active MCP tools are off by default; once enabled they still require one-shot confirmation and a target allowlist.

</details>

<details>
<summary>Architecture, deployment and data handling</summary>

The desktop build starts a local Go engine through the Wails shell; the browser workbench is served by the engine. The npm terminal package ships the CLI/TUI plus the engine for each platform.

    desktop / web / npm TUI / MCP
                  ↓
       Go engine + REST API
       ├─ discovery / DAST / audit
       ├─ templates / fingerprints / intel
       └─ history / graph / reports

Main directories:

| Path | Contents |
| --- | --- |
| cmd/sitelens/ | Go command entrypoints |
| internal/ | Scanning, audit, intel, storage and API |
| web/ | Workbench and report UI |
| desktop-wails/ | Desktop shell |
| desktop-setup/ | Windows installer and uninstaller |
| tui/ | npm terminal tool |
| data/、packs/ | Intel and rule data |
| docs/ | Product, release and developer docs |

The desktop build runs locally. On Windows user data lives in %APPDATA%\SiteLens-Wails and the uninstaller does not delete it. A self-hosted web service scans on the server side; remote source audit sends the selected source to that service.

The service listens on 127.0.0.1:5000 by default. If you bind a non-loopback address, configure web.api_token or SLENS_API_TOKEN and restrict network access. Without a token the service warns but keeps listening — a warning is not access control.

The feedback endpoint is empty by default: nothing is submitted automatically and there is no telemetry. Scanning sends the probes you selected to your target; intel updates contact their data sources. Web fonts load from a public CDN and fall back to system fonts.

</details>

<details>
<summary>Limitations and release notes</summary>

- Coverage depends on target reachability, login flows, crawl depth and the checks you selected; complex SPAs, MFA, CAPTCHAs and custom auth may need extra configuration.
- Static analysis depends on language syntax, framework and call context; the supported manifests are those in the current implementation.
- A finding or correlation is not a complete security audit; no findings does not prove there are no vulnerabilities.
- The 5.3.5 desktop packages ship without ML / ONNX model assets; predictions that need them are skipped.
- The macOS DMG is not Developer ID signed or notarized; the Windows installer has no public Authenticode certificate.
- Linux ships only an x64 Debian package; macOS only an Apple Silicon DMG. Linux and macOS update manually.

</details>

## Docs and community

- [Product details and package variants](docs/产品说明.md) (zh)
- [5.3.5 release notes](docs/release-5.3.5/release-body-5.3.5.en.md)
- [AutoFix and offline review](docs/release-5.3.4/AutoFix与离线复核.md) (zh)
- [Developer docs](docs/开发文档.md) (zh)
- [Desktop shell notes](desktop-wails/README.md) (zh)
- [Changelog](CHANGELOG.md) (zh)
- [Release verification matrix](scripts/release/release-matrix.md) (zh)
- [简体中文 README](README.md) · [Русский README](README.ru.md)
- [Issues](https://github.com/zep4yrs/sitelens/issues)

Before filing an issue, remove tokens, accounts, real targets, private-network details and scan evidence.

## License

SiteLens is licensed under [GNU GPL v3](LICENSE). Third-party dependencies keep their own licenses.
