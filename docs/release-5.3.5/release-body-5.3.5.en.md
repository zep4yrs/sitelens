# SiteLens 5.3.5

A roundup of the changes since 5.3.4: the engine is configurable from Settings, black-box
scanning finds injection classes more readily, default scan scope is one notch wider, and Windows
uninstall is a custom GUI program.

> If you want stability, stay on 5.3.4. This release scans wider and tries harder on login brute-force
> than before — read "Upgrade notes" at the end first.

[简体中文](release-body-5.3.5.md) · [English](release-body-5.3.5.en.md) · [Русский](release-body-5.3.5.ru.md)

## New features

- Six more UI languages (日本語 / 한국어 / Deutsch / Français / Español / Русский): pick them in Settings → Appearance → Language; the switch applies immediately and is remembered. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Engine settings live in Settings now: common keys are visible right away, advanced keys fold into basic / advanced / expert tiers, with search, "changed only", and one-click restore. Risky keys are hidden by default and flagged. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Login brute-force parameters and wordlists are in Settings too: attempt cap, interval and CAPTCHA options are editable; upload your own user / password lists or restore the built-in ones. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Windows uninstall is now a GUI program in the same style as the installer: confirm → remove → done, with silent mode. Only files verified at install time and unmodified are deleted; user data stays. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Black-box scanning probes for parameter names: hidden parameters with no link and no form are discovered too, so injection findings went up noticeably. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Source audit upgrades: more PHP rules with false-positive cleanup, line-level taint hints for JavaScript / TypeScript / Java / Go, a bundled offline public vulnerability range database for dependencies, and exemptions by config or inline comment that are recorded separately in the report. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- More accurate login detection: login forms in SPAs and JSON APIs are recognised, and after a weak password hit the session is reused to keep checking pages behind login. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## Improvements

- Start-up no longer hangs when there are many scan records. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- With headless rendering on, JS-rendered pages take part in fingerprinting and login-form detection. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- Fingerprints and component versions match better; older CVEs such as Log4Shell hit again. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- Default scan scope is one notch wider: crawl pages, probe points, wordlists and source-audit scope are raised, so the same target gets more coverage. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Extra explanatory text and badges were removed from the UI; pages read cleaner. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- The splash animation no longer pops up together with the main window, and text on light wallpapers is readable. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- The attack-chain page shows scan history again, HTML export downloads as an attachment, and the auto-update switch no longer bounces back. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- Bundled vulnerability intel is de-duplicated by vendor / product: about half as many entries, faster matching, less memory. — [@Planto-AI](https://github.com/Planto-AI)(Rey)

## Fixes

- Fixed: a 0 set in Settings (no rate limit, no timeout) was reset to the default after restart. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Fixed: "Font size" had no visible effect. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Fixed: the CLI/TUI failed to install on some platforms and its config got overwritten. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- Fixed several auto-update security issues: strict installer file-name checks, elevation through system APIs, HTTPS enforced for the update manifest and downloads. — [@Planto-AI](https://github.com/Planto-AI)(Rey)
- Fixed Windows installer startup incorrectly reporting the embedded client payload as incomplete. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Fixed several security boundaries around outbound requests and reports; sensitive data is redacted consistently. — [@Planto-AI](https://github.com/Planto-AI)(Rey) [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Fixed false positives in self-scanning and unified the version reported in all places. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## Other changes

- Dependency upgrades, fixing a WebSocket memory amplification issue. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)
- Version constants, installer and splash window unified on 5.3.5. — [@zep4yrs](https://github.com/zep4yrs)(枫桥)

## Downloads

The CNB release provides Windows, Linux and macOS Apple Silicon packages, plus SHA-256 checksums for all three:

- Windows x64: [SiteLens-Setup-5.3.5.exe](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens-Setup-5.3.5.exe)
- Linux x64 (Debian/Ubuntu): [SiteLens_5.3.5_amd64.deb](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens_5.3.5_amd64.deb)
- macOS Apple Silicon: [SiteLens_5.3.5_arm64.dmg](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SiteLens_5.3.5_arm64.dmg)
- Checksums: [SHA256SUMS.txt](https://cnb.cool/feng-qiao/sitelens/-/releases/download/v5.3.5/SHA256SUMS.txt)

The macOS DMG is not Developer ID signed or notarized; on first launch allow it under "Privacy & Security".
Desktop packages ship without ML / ONNX model assets; predictions that depend on them are skipped automatically.

## Upgrade notes

- On Windows just run the new installer — it upgrades in place and leaves user data alone.
- With the wider default scope, a target receives noticeably more requests than in 5.3.4. To keep the old pace, lower crawl pages (`crawler.max_pages`), probe points (`dast.max_params`) and rate (`scan.rate_max_rps`) in Settings → Engine config, or set `scan.opsec` to `stealth` / `evasive`.
- Login brute-force per-account attempt cap went from 3 to 20, which raises lockout risk; on unfamiliar sites set it back to 3–5.
- Safety gates and hard caps are unchanged: private targets, exploit-level validation, out-of-band callbacks and port scanning are still off by default, and the rate limit still has a 10 req/s hard ceiling.

Full change log: [CHANGELOG.md](https://cnb.cool/feng-qiao/sitelens/-/blob/main/CHANGELOG.md).

Full Changelog: https://cnb.cool/feng-qiao/sitelens/-/compare/v5.3.4...v5.3.5
