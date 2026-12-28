// extras 渲染归一化回归（node --test web/js/extras.test.mjs）。
// 背景缺陷：引擎 Extras["netsec"] 落的是对象 {findings:[…]}，前端通用 extras 循环
// 却直接对值调 items.forEach → 抛「items.forEach is not a function」，
// 结果区整块渲染中断（整页只剩报错）。此后所有 extras 值都必须先归一成列表。
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const src = readFileSync(new URL("./common.js", import.meta.url), "utf8");
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
}[c]));

// 从 common.js 源码里抠出真实的 window.xxx = function {...}; 定义，喂一个假 window 跑起来。
function realFn(sig) {
  const start = src.indexOf(sig);
  assert.ok(start >= 0, `common.js 中未找到 ${sig}`);
  const brace = src.indexOf("{", start);
  let depth = 0, j = brace;
  for (; j < src.length; j++) {
    if (src[j] === "{") depth++;
    else if (src[j] === "}" && --depth === 0) break;
  }
  const code = src.slice(start, j + 1) + ";";
  const name = sig.replace("window.", "").replace(/\s*=.*$/, "");
  const w = {};
  new Function("window", "esc", code)(w, esc);
  return w[name];
}
const extrasItems = realFn("window.extrasItems = function");
const extrasLine = realFn("window.extrasLine = function");

test("对象型 extras（netsec:{findings:[…]}）归一为 findings 列表", () => {
  const f = [{ check: "tls-expiry", severity: "high", title: "证书过期", url: "https://a" }];
  assert.deepEqual(extrasItems({ findings: f }), f);
  assert.equal(extrasItems({ findings: f }).length, 1);
});

test("数组型 extras 原样返回，空数组/空对象/空值归一为 null（整节跳过）", () => {
  assert.deepEqual(extrasItems([{ a: 1 }]), [{ a: 1 }]);
  assert.equal(extrasItems([]).length, 0);
  assert.equal(extrasItems({}), null);
  assert.equal(extrasItems(null), null);
  assert.equal(extrasItems(undefined), null);
  assert.equal(extrasItems(""), null);
});

test("汇总对象（nuclei/exploit，无 findings）不返回列表，交由专属分支渲染", () => {
  assert.equal(extrasItems({ proven: 1, observed: 0, gate: "-" }), null);
  assert.equal(extrasItems({ index_total: 10, sources: { tag: 3 } }), null);
});

test("标量 extras（budget 降档 / panic 摘要）包成单元素列表", () => {
  assert.deepEqual(extrasItems("爬取减半"), ["爬取减半"]);
});

test("extrasLine 处理标量条目不炸、不拆字符", () => {
  assert.equal(extrasLine("budget", "爬取减半"), "• 爬取减半");
  assert.match(extrasLine("netsec", { severity: "high", title: "证书过期", url: "https://a" }),
    /证书过期/);
});

test("app.js / history.html 的 extras 循环必须走 extrasItems 归一", () => {
  for (const f of ["../js/app.js", "../history.html"]) {
    const code = readFileSync(new URL(f, import.meta.url), "utf8");
    assert.ok(!/var items = ex\[key\] \|\| \[\]/.test(code),
      `${f}: 又回到了直接对 extras 值调 forEach 的写法（items 可能不是数组）`);
    assert.match(code, /var items = window\.extrasItems\(val\);/, `${f}: 未用 extrasItems 归一`);
  }
});
