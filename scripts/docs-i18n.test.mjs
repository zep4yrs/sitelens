// 多语言文档一致性门禁（node --test scripts/docs-i18n.test.mjs）
//
// 背景：README / 发行说明以前只有中文，界面上线 8 门语言后外语用户仍只能看中文文档。
// 这里守住三件事，防止「文档说了、实际没有」与「版本号漂移」：
//   1) README 的 简体中文 / English / Русский 三份齐全，互相有语言切换链接；
//   2) 各语言文档里列出的语言清单与 web/js/i18n.js 的 SUPPORTED 对齐（单一来源）；
//   3) 文档里写的版本号与 desktop-wails/version.go 一致（历史上 5.0.0 出过 README 停在 4.0.1）。
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(root, rel), "utf8");
const i18nMod = await import("../web/js/i18n.js");
const i18n = i18nMod.default ?? i18nMod;

const version = read("desktop-wails/version.go").match(/const Version = "([0-9.]+)"/)[1];

const READMES = {
  "README.md": "zh-CN",
  "README.en.md": "en-US",
  "README.ru.md": "ru-RU",
};
const RELEASE_BODIES = {
  [`docs/release-${version}/release-body-${version}.md`]: "zh-CN",
  [`docs/release-${version}/release-body-${version}.en.md`]: "en-US",
  [`docs/release-${version}/release-body-${version}.ru.md`]: "ru-RU",
};

test("README：简体中文 / English / Русский 三份都在，且互相有切换链接", () => {
  for (const rel of Object.keys(READMES)) {
    assert.ok(existsSync(join(root, rel)), `缺少 ${rel}`);
    const text = read(rel);
    for (const target of Object.keys(READMES)) {
      const linked = text.includes(`(${target})`) || text.includes(`"${target}"`);
      assert.ok(linked, `${rel} 缺少指向 ${target} 的语言切换链接`);
    }
  }
});

test("README：每份都写着当前版本号与同一组下载产物名", () => {
  for (const rel of Object.keys(READMES)) {
    const text = read(rel);
    assert.ok(text.includes(version), `${rel} 未出现当前版本 ${version}`);
    assert.ok(text.includes(`SiteLens-Setup-${version}.exe`), `${rel} 缺 Windows 安装包名`);
    assert.ok(text.includes(`SiteLens_${version}_amd64.deb`), `${rel} 缺 Linux deb 包名`);
    assert.ok(text.includes(`SiteLens_${version}_arm64.dmg`), `${rel} 缺 macOS dmg 包名`);
  }
});

test("README：界面语言一节列出的语言与 i18n.supported 一致（8 门，单一来源）", () => {
  for (const rel of Object.keys(READMES)) {
    const text = read(rel);
    for (const code of i18n.supported) {
      assert.ok(text.includes(code), `${rel} 未列出受支持语言 ${code}`);
    }
  }
  assert.equal(i18n.supported.length, 8);
});

test("发行说明：中文 / English / Русский 三份都在，且互链", () => {
  for (const rel of Object.keys(RELEASE_BODIES)) {
    assert.ok(existsSync(join(root, rel)), `缺少 ${rel}`);
    const text = read(rel);
    const base = `release-body-${version}`;
    for (const suffix of [".md", ".en.md", ".ru.md"]) {
      assert.ok(text.includes(`${base}${suffix}`), `${rel} 缺少指向 ${base}${suffix} 的链接`);
    }
  }
});

test("发行说明：外语版本的每条改动都署了作者（与 check.ps1 R13 同口径）", () => {
  for (const rel of [`docs/release-${version}/release-body-${version}.en.md`, `docs/release-${version}/release-body-${version}.ru.md`]) {
    const text = read(rel);
    const start = text.search(/^## (New features|Новые возможности)/m);
    const end = text.search(/^## (Downloads|Загрузки)/m);
    assert.ok(start >= 0 && end > start, `${rel} 未找到改动小节边界`);
    const unsigned = text.slice(start, end).split("\n").filter((l) => /^- /.test(l) && !/— @/.test(l));
    assert.deepEqual(unsigned, [], `${rel} 有改动没署作者：\n${unsigned.join("\n")}`);
  }
});
