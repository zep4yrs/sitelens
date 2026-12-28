import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import "./audit-review.js";

const { changes, indexOfReport, readIndex, compare } = globalThis.slFixReview;
const a = "a".repeat(64), b = "b".repeat(64), c = "c".repeat(64);
const fixture = {
  files: 2,
  findings: [{ file: "目录/清单.py", snippet: "privateInput" }, { file: "ui/a.ts" }],
  contents: { "目录/清单.py": "privateSource" },
  autofix: { fingerprints: [b, a], patch: "privatePatch" },
  review_html: "<!doctype html>",
};

test("审计清单只保留版本、文件数和去重后的指纹，不修改工作台顺序", () => {
  const index = indexOfReport(fixture);
  assert.deepEqual(index, { format: "SiteLens.audit-index.v1", files: 2, ids: [a, b] });
  assert.deepEqual(fixture.autofix.fingerprints, [b, a]);
  assert.deepEqual(readIndex(JSON.parse(JSON.stringify(index))), index);
  assert.deepEqual(readIndex(fixture), index);
  assert.deepEqual(readIndex({ ...index, contents: "confidential", review_html: "unknown" }), index);
  assert.deepEqual(indexOfReport({ ...fixture, autofix: { fingerprints: [b, b] } }).ids, [b]);
  assert.deepEqual(indexOfReport({ files: 0, findings: null, autofix: { fingerprints: [] } }).ids, []);
});

test("拒绝不完整的报告、无效指纹、重复清单和非预期规模", () => {
  const index = indexOfReport(fixture);
  for (const v of [
    null, [], { files: 3 }, { ...index, files: -1 }, { ...index, files: 1.5 },
    { ...index, format: "other" }, { ...index, ids: [a, a] },
    { ...index, ids: ["<em>unexpected</em>"] }, { ...index, ids: [c.slice(1)] },
    { ...index, ids: [a, 123] }, { ...index, ids: Array(50001).fill(a) },
    { ...fixture, findings: [] }, { ...fixture, autofix: { fingerprints: [a, ""] } },
  ]) assert.throws(() => readIndex(v), /清单/);
});

test("对比按指纹区分新增和未再出现，并单独提示文件数变化", () => {
  const before = indexOfReport(fixture);
  const after = { ...before, ids: [c, a], files: 3 };
  assert.deepEqual(compare(before, after), { added: new Set([c]), remaining: 1, missing: 1, changedScope: true });
  assert.deepEqual(compare(before, before), { added: new Set(), remaining: 2, missing: 0, changedScope: false });
  assert.deepEqual(compare(before, { ...before, ids: [] }), { added: new Set(), remaining: 0, missing: 2, changedScope: false });
});

test("差异只标记变化文本，插入、删除、中文与 emoji 可无损还原", () => {
  for (const [old, next, left, right] of [
    ["yaml.load(x)", "yaml.safe_load(x)", "", "safe_"],
    ["  abc", "abc", "  ", ""], ["", "新", "", "新"], ["相同", "相同", "", ""],
    ["A😀Z", "A😁Z", "😀", "😁"], ["<b>原文</b>", "<b>修订</b>", "原文", "修订"],
  ]) {
    const [before, after] = changes(old, next);
    assert.equal(before.join(""), old);
    assert.equal(after.join(""), next);
    assert.equal(before[1], left);
    assert.equal(after[1], right);
  }
});

test("工作台加载本地复核组件，导入和差异展示不解析外来 HTML 或访问网络", () => {
  const app = readFileSync(new URL("../app.html", import.meta.url), "utf8");
  const js = readFileSync(new URL("./audit-review.js", import.meta.url), "utf8");
  assert.match(app, /src="\/js\/audit-review\.js"[\s\S]*?src="\/js\/audit\.js"/);
  assert.match(app, /id="audit-review-bar" hidden/);
  assert.doesNotMatch(js, /(?:\.innerHTML|\.outerHTML|insertAdjacentHTML|document\.write|new Function\(|\beval\(|\bfetch\(|XMLHttpRequest|localStorage|sessionStorage)/);
});
