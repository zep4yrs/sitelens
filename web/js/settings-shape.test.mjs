// F5 契约冒烟：GET /api/settings 响应形态变更后，设置页回填必须仍然正确。
//
// 背景：F5 把响应从 `{web:{listen}, crawler:{...}, ...}` 改成**扁平**形态
// `{listen, api_token_set, crawler:{...}, scan:{...}, ...}`，并且
// `web.api_token` 被彻底摘除（只留顶层 api_token_set 布尔）。
//
// 这里跑的是 settings.html 里**真实的 applySettings()**（正则抽取，不复制实现），
// 用一个记录型 ui 替身断言每个字段都被回填到正确控件。
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../settings.html", import.meta.url), "utf8");
const m = html.match(/function applySettings\(c, ui\) \{[\s\S]*?\n  \}/);
if (!m) throw new Error("settings.html 中未找到 applySettings 定义");
const applySettings = new Function("return (" + m[0] + ")")();

/** 记录型 ui：setv/setChecked 都只记录，不碰 DOM。 */
function recorder() {
  const values = {};
  const checked = {};
  const calls = [];
  return {
    values,
    checked,
    calls,
    ui: {
      setv(id, v) { calls.push(["setv", id, v]); values[id] = v; },
      setChecked(id, v) { calls.push(["setChecked", id, v]); checked[id] = v; },
    },
  };
}

// F5 扁平形态（新契约）
const FLAT = {
  listen: "127.0.0.1:6000",
  api_token_set: true,
  crawler: { max_pages: 111, max_links_per_page: 222, timeout_sec: 33, respect_robots: true },
  scan: { rate_interval_ms: 44, timeout_sec: 55 },
  checks: { nuclei_cap: 66 },
  exploit: { enabled: true },
  ml: { predict: true, sev_linear: false, sev_onnx: true },
  intel: { overrides_path: "/tmp/ov.json" },
  target: { allow_private: true },
  batch: { max_urls: 50 },
  note: "保存后：扫描/爬取/Token 立即生效；监听地址需重启服务",
  config_path: "/home/u/.config/SiteLens-Wails/config.yml", // 仅 admin 可见
};

// 旧形态（web 段包裹 listen）
const LEGACY = {
  web: { listen: "127.0.0.1:5087" },
  crawler: { max_pages: 1, max_links_per_page: 2, timeout_sec: 3, respect_robots: false },
  scan: { rate_interval_ms: 4, timeout_sec: 5 },
  checks: { nuclei_cap: 6 },
  exploit: { enabled: false },
  ml: { predict: false, sev_linear: true, sev_onnx: false },
  intel: { overrides_path: "/old/ov.json" },
};

test("扁平形态：listen 与各段字段全部回填", () => {
  const r = recorder();
  const st = applySettings(FLAT, r.ui);
  assert.equal(r.values.listen, "127.0.0.1:6000", "listen 必须从顶层读（F5 新形态）");
  assert.equal(r.values.max_pages, 111);
  assert.equal(r.values.max_links_per_page, 222);
  assert.equal(r.values.crawl_timeout, 33);
  assert.equal(r.checked.respect_robots, true);
  assert.equal(r.values.rate_interval_ms, 44);
  assert.equal(r.values.scan_timeout, 55);
  assert.equal(r.values.nuclei_cap, 66);
  assert.equal(r.checked.exploit_enabled, true);
  assert.equal(r.checked.ml_predict, true);
  assert.equal(r.checked.ml_sev_linear, false);
  assert.equal(r.checked.ml_sev_onnx, true);
  assert.equal(r.values.overrides_path, "/tmp/ov.json");
  assert.equal(r.checked.allow_private, true);
  assert.equal(st.tokenSet, true, "api_token_set 必须从响应顶层读");
});

test("AutoFix 旧设置默认不启用，显式关闭 SARIF 修复不会被默认值覆盖", () => {
  const legacy = recorder();
  applySettings(LEGACY, legacy.ui);
  assert.equal(legacy.checked.autofix_enabled, false);
  assert.equal(legacy.values.autofix_limit, 200);
  assert.equal(legacy.checked.autofix_sarif, true);
  const saved = recorder();
  applySettings({ ...FLAT, autofix: { enabled: true, max_suggestions: 27, sarif_fixes: false } }, saved.ui);
  assert.equal(saved.checked.autofix_enabled, true);
  assert.equal(saved.values.autofix_limit, 27);
  assert.equal(saved.checked.autofix_sarif, false);
});

test("旧形态（web.listen 包裹）仍然兼容", () => {
  const r = recorder();
  const st = applySettings(LEGACY, r.ui);
  assert.equal(r.values.listen, "127.0.0.1:5087");
  assert.equal(r.values.max_pages, 1);
  assert.equal(r.checked.respect_robots, false);
  assert.equal(r.checked.ml_sev_linear, true);
  assert.equal(r.checked.allow_private, false, "缺省安全闸应为关闭");
  assert.equal(st.tokenSet, false, "旧形态无 api_token_set 且无明文 → 未启用");
});

test("token 状态：顶层 api_token_set 优先；旧引擎明文只作兼容值", () => {
  // 新形态：只有布尔
  assert.equal(applySettings({ listen: "x", api_token_set: true }, recorder().ui).tokenSet, true);
  assert.equal(applySettings({ listen: "x", api_token_set: false }, recorder().ui).tokenSet, false);
  // 旧引擎：明文存在性
  const legacy = applySettings({ web: { listen: "x", api_token: "secret" } }, recorder().ui);
  assert.equal(legacy.tokenSet, true);
  assert.equal(legacy.tokenLegacy, "secret", "明文只作为留空保存时的回写值");
  // 新形态不得把任何明文塞进 ui（防止回归成回填输入框）
  const r = recorder();
  applySettings(FLAT, r.ui);
  for (const [kind, id, v] of r.calls) {
    assert.ok(!(kind === "setv" && id === "api_token"), "禁止把 token 回填到输入框");
    assert.ok(String(v !== undefined ? v : "").indexOf("sk-") < 0, "不得出现掩码/明文 token 值");
  }
});

test("config_path 不进入任何表单字段（非 admin 不得泄漏主机路径）", () => {
  const r = recorder();
  applySettings(FLAT, r.ui);
  const ids = r.calls.map((c) => c[1]);
  assert.ok(!ids.includes("config_path"), "页面不应回填 config_path");
  const dumped = JSON.stringify(r.calls);
  assert.ok(!dumped.includes("/home/u/.config"), "config_path 不得出现在任何控件值里");
});

// Issue #113：无头渲染与网络层端口探测此前也只有 yml 入口。
test("爬取 headless / netsec.port_scan 回填（缺省即关）", () => {
  const r = recorder();
  applySettings({
    ...FLAT,
    crawler: { ...FLAT.crawler, headless: true, headless_timeout_sec: 35 },
    netsec: { port_scan: true },
  }, r.ui);
  assert.equal(r.checked.headless, true);
  assert.equal(r.values.headless_timeout_sec, 35);
  assert.equal(r.checked.netsec_port_scan, true);

  const off = recorder();
  applySettings({ listen: "127.0.0.1:1" }, off.ui);
  assert.equal(off.checked.headless, false, "缺省应为关（无头渲染需本机有浏览器）");
  assert.equal(off.checked.netsec_port_scan, false, "缺省应为关（端口探测额外 TCP connect）");
});

// Issue #113：登录爆破段（loginbrute.*）此前在设置页里完全没有入口，
// 现在必须能正确回填到表单（尝试上限 / 字典截取上限 / 验证码参数）。
test("登录爆破段（loginbrute）回填到对应控件", () => {
  const r = recorder();
  applySettings({
    ...FLAT,
    loginbrute: {
      max_tries: 400, max_users: 8, max_passwords: 50, interval_ms: 150,
      max_per_user: 20, max_consecutive_fails: 1000,
      captcha_ocr_url: "http://127.0.0.1:9898", captcha_type: "calc", captcha_replay: false,
    },
  }, r.ui);
  assert.equal(r.values.lb_max_tries, 400);
  assert.equal(r.values.lb_max_users, 8);
  assert.equal(r.values.lb_max_passwords, 50);
  assert.equal(r.values.lb_interval_ms, 150);
  // 护栏两项（#107 后续进设置页）：回填到对应控件，否则页面上看不见、改不了。
  assert.equal(r.values.lb_max_per_user, 20);
  assert.equal(r.values.lb_max_consecutive_fails, 1000);
  assert.equal(r.values.lb_captcha_ocr_url, "http://127.0.0.1:9898");
  assert.equal(r.values.lb_captcha_type, "calc");
  assert.equal(r.checked.lb_captcha_replay, false);
});

test("登录爆破段缺省：验证码形态兜底 digits、重放默认开、数值留空", () => {
  const r = recorder();
  applySettings({ listen: "127.0.0.1:1" }, r.ui);
  assert.equal(r.values.lb_captcha_type, "digits");
  assert.equal(r.checked.lb_captcha_replay, true);
  assert.equal(r.values.lb_max_tries, "");
  // 护栏两项缺省同样留空（不把 0 回填成「每账号 0 次」）
  assert.equal(r.values.lb_max_per_user, "");
  assert.equal(r.values.lb_max_consecutive_fails, "");
});

test("缺字段/空响应不抛异常（旧引擎/部分字段缺失时页面仍可用）", () => {
  for (const resp of [null, undefined, {}, { web: {} }, { listen: null }]) {
    const r = recorder();
    assert.doesNotThrow(() => applySettings(resp, r.ui), `applySettings(${JSON.stringify(resp)}) 不应抛异常`);
  }
  // listen 为空时回填 undefined 也不该炸；有 listen 时正常
  assert.equal(applySettings({ listen: "127.0.0.1:1" }, recorder().ui).tokenSet, false);
});


// Issue #113：设置页此前只覆盖十几个键，crawler.max_depth / dast.max_params /
// batch.workers 等只能手改 yml。高级设置段由后端 advanced_fields 驱动，
// applySettings 必须把 advanced 的当前值交给 ui.setAdv（动态控件回填）。
test("高级设置（advanced）回填交给 ui.setAdv", () => {
  let got = null;
  const r = recorder();
  const ui = Object.assign({}, r.ui, { setAdv(v) { got = v; } });
  applySettings({
    ...FLAT,
    advanced: { "crawler.max_depth": 3, "batch.workers": 7, "dast.time_blind": false },
  }, ui);
  assert.ok(got, "applySettings 应把 advanced 段交给 ui.setAdv");
  assert.equal(got["crawler.max_depth"], 3);
  assert.equal(got["batch.workers"], 7);
  assert.equal(got["dast.time_blind"], false);
});

test("无 advanced 段（旧引擎）时不调 setAdv、不抛异常", () => {
  let called = false;
  const r = recorder();
  const ui = Object.assign({}, r.ui, { setAdv() { called = true; } });
  assert.doesNotThrow(() => applySettings(FLAT, ui));
  assert.equal(called, false, "响应里没有 advanced 就不该调 setAdv");
});

test("settings.html 有高级设置容器与动态渲染接线", () => {
  assert.match(html, /id="adv-groups"/, "应有高级设置渲染容器");
  assert.match(html, /advanced_fields/, "应按后端字段表渲染（不前端硬编码键名）");
  assert.match(html, /function advBuild\(/, "应有字段表构建函数");
  assert.match(html, /function advCollect\(/, "应有保存时的收集函数");
  // 保存体必须带 advanced 段（否则高级设置在保存时全部丢失）
  assert.match(html, /advanced:\s*advCollect\(\)/, "PUT 体应带 advanced");
});

// Issue #113 分档：99 项不能全塞给用户。后端标 tier（1 基础 / 2 进阶 / 3 专家），
// 前端按档渲染：T1 平铺、T2/3 按组折叠、T3 默认整块隐藏 + 勾选二次确认。
test("settings.html 三档渲染接线齐全", () => {
  assert.match(html, /function advTierBlock\(/, "应有按档渲染函数");
  assert.match(html, /setAttribute\("data-tier"/, "分区节点应带 data-tier");
  assert.match(html, /ex\.id = "adv-expert"/, "专家档应有独立容器便于整块隐藏");
  assert.match(html, /id="adv-show-expert"/, "应有「显示专家项」开关");
  assert.match(html, /window\.confirm\(/, "勾选专家项应二次确认");
  assert.match(html, /function advRefreshDirty\(/, "应有「已改」标记刷新");
  assert.match(html, /function advFilter\(/, "应有高级项搜索过滤");
  assert.match(html, /function advResetOne\(/, "应能单键恢复默认");
  assert.match(html, /only-changed/, "应有「只看已改过的」开关");
  // 默认隐藏：专家档容器构建后立刻 hidden（不靠用户先点一下才消失）
  assert.match(html, /ex\.hidden\s*=\s*true;/, "专家容器初始应隐藏（advBuild 里给 id=adv-expert 的元素设 hidden）");
  assert.match(html, /id="adv-expert-warn"/, "专家档应有风险提示条");
});

test("advTier 归一：未知/缺省档位落到 T2（不误进基础档或专家档）", () => {
  const m = html.match(/function advTier\(f\) \{[^\n]*\}/);
  if (!m) throw new Error("settings.html 中未找到 advTier 定义");
  const advTier = new Function("return (" + m[0] + ")")();
  assert.equal(advTier({ tier: 1 }), 1);
  assert.equal(advTier({ tier: 2 }), 2);
  assert.equal(advTier({ tier: 3 }), 3);
  assert.equal(advTier({}), 2, "缺 tier 应落进阶档");
  assert.equal(advTier({ tier: 99 }), 2, "非法档位应落进阶档");
});

// 字体大小档位（2026-12-29 用户反馈「选了没反应」）：
// 界面字号是 px 硬编码，只改 body 的 font-size 谁都继承不到 →
// 改为 html[data-fs] 整体 zoom。tier1/2/3 的 md 必须是「不缩放」。
test("字号档位用 html[data-fs] zoom，md 不缩放", () => {
  const css = readFileSync(new URL("../css/app.css", import.meta.url), "utf8");
  for (const [k, z] of [["sm", ".9"], ["lg", "1.1"], ["xl", "1.2"]]) {
    assert.match(css, new RegExp(`html\\[data-fs="${k}"\\]\\{zoom:${z.replace(".", "\\.")}\\}`),
      `html[data-fs="${k}"] 应 zoom:${z}`);
  }
  assert.ok(!/html\[data-fs="md"\]/.test(css), "md 是标准档，不该有缩放规则");
  // 旧实现只改 body 的 font-size（硬编码 px 之下等于没改），不得回潮
  assert.ok(!/html\[data-fs="xl"\] body\{font-size/.test(css), "不得退回只改 body font-size 的写法");
});
