// These checks exercise the embedded documents and the actual presentation
// scripts. No engine, desktop instance, network, user profile or npm install.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext, Script } from "node:vm";

const read = name => readFileSync(new URL(name, import.meta.url), "utf8");
const entries = ["app", "settings", "history", "feedback", "intel", "chain", "api-docs", "404", "design"];
const sheet = read("../css/studio.css");
const shared = read("./studio.js");
const splash = read("../../desktop-wails/assets/splash.html");
const offline = read("../../desktop-wails/assets/index.html");
const inlineScripts = html => Array.from(html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g), m => m[1].trim()).filter(Boolean);

test("应用页面都在绘制前引用同一份样式和交互脚本", () => {
  const embed = read("../embed.go");
  for (const pattern of ["*.html", "js/*.js", "css/*.css"]) assert.ok(embed.includes(pattern));
  for (const name of entries) {
    const html = read("../" + name + ".html");
    const head = html.split("</head>")[0];
    assert.ok(html.includes('data-sl-page="' + name + '"'), name);
    for (const asset of ["/css/app.css", "/css/studio.css", "/js/studio.js"]) {
      assert.equal(head.split('"' + asset + '"').length - 1, 1, name + " " + asset);
    }
    assert.ok(head.indexOf("/css/app.css") < head.indexOf("/css/studio.css"), name);
    assert.equal(html.split('src="/js/common.js"').length - 1, 1, name);
    for (const code of inlineScripts(html)) new Script(code, { filename: name + ".html" });
  }
  new Script(shared);
});

test("公共视觉层的变量都有声明，浅色和深色都提供界面用色", () => {
  const tokens = read("../css/tokens.css");
  const declarations = new Set(Array.from((sheet + tokens).matchAll(/(--[\w-]+)\s*:/g), m => m[1]));
  const used = Array.from(sheet.matchAll(/var\(\s*(--[\w-]+)\s*\)/g), m => m[1]);
  assert.deepEqual([...new Set(used.filter(x => !declarations.has(x)))], []);
  const modes = tokens.split(/^\.dark\s*\{/m);
  assert.equal(modes.length, 2);
  for (const mode of modes) {
    for (const key of ["--rail", "--rail-inset", "--control-edge", "--brand-edge", "--paper-highlight", "--chrome-shadow"]) {
      assert.ok(mode.includes(key + ":"), key);
    }
  }
});

test("视觉层不加载独立演示、不触发网络操作", () => {
  assert.doesNotMatch(shared, /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|localStorage)\b|\/api\//);
  assert.doesNotMatch(sheet, /@import|url\(\s*["']?https?:/);
  const home = read("../app.html");
  assert.match(home, /<button[^>]*class="sl-art"[^>]*aria-pressed="false"/);
  assert.match(home, /id="wb-hero-recent-wrap" hidden/);
  assert.doesNotMatch(home, /(?:src|href)="file:|<img[^>]+class="sl-art"/);
  assert.doesNotMatch(shared, /<img\b|<iframe\b|\.innerHTML\s*=\s*["']<canvas/);
});

test("启动、离线页和工作台使用同一份原版 Logo，兼容本地直接打开", () => {
  const appIcon = readFileSync(new URL("../../desktop-wails/assets/icon.png", import.meta.url));
  assert.deepEqual(readFileSync(new URL("../brand/sitelens.png", import.meta.url)), appIcon);
  assert.match(read("../embed.go"), /brand\/sitelens\.png/);
  assert.match(read("./common.js"), /iconLink\.href = "\/brand\/sitelens\.png"/);
  assert.match(sheet, /url\("\/brand\/sitelens\.png"\)/);
  for (const html of [splash, offline]) {
    assert.deepEqual(Array.from(html.matchAll(/<(?:script|img|link)\b[^>]*(?:src|href)="([^"]*)"/gi), m => m[1]), ["icon.png"]);
    assert.doesNotMatch(html, /<noscript\b|https?:\/\/[^"'\s]+\/[^"'\s]*\.(?:jpg|png|js|css)/i);
    assert.match(html, /prefers-reduced-motion:\s*reduce/);
  }
  assert.equal(splash.split("{{VER}}").length, 2);
});

test("启动进度跟随外壳，超时提示、失败和完成状态不受迟到消息覆盖", () => {
  function start() {
    let hint;
    const state = new Set();
    const line = { textContent: "" };
    const ctx = {
      setTimeout(fn, delay) { assert.ok(delay > 0); hint = fn; return 1; },
      clearTimeout(id) { assert.equal(id, 1); hint = null; },
      document: {
        body: {
          classList: { add: key => state.add(key) },
          set className(name) { state.clear(); state.add(name); }
        },
        getElementById(id) { assert.equal(id, "st"); return line; }
      }
    };
    runInNewContext(inlineScripts(splash).join("\n"), ctx);
    return { ctx, state, line, tick: () => hint?.() };
  }
  const warm = start();
  warm.ctx.setStatus("<b>正在加载</b>");
  assert.equal(warm.line.textContent, "<b>正在加载</b>");
  warm.ctx.setReady();
  warm.tick();
  warm.ctx.setStatus("迟到的提示");
  assert.ok(warm.state.has("ready"));
  assert.equal(warm.line.textContent, "工作台已就绪");
  warm.ctx.fadeOut();
  assert.ok(warm.state.has("out"));
  const slow = start();
  slow.tick();
  assert.ok(slow.state.has("slow"));
  assert.doesNotMatch(slow.line.textContent, /已就绪|%/);
  slow.ctx.setError("服务未连接");
  slow.ctx.setStatus("迟到的提示");
  slow.ctx.setReady();
  slow.ctx.fadeOut();
  assert.deepEqual([...slow.state], ["err"]);
  assert.equal(slow.line.textContent, "服务未连接");
});

test("系统与应用可分别请求减少动态效果", () => {
  const motion = read("./motion.js");
  for (const system of [false, true]) for (const manual of [false, true]) {
    const ctx = {
      window: { matchMedia: () => ({ matches: system }) },
      document: { documentElement: { hasAttribute: name => name === "data-reduce-motion" && manual } }
    };
    runInNewContext(motion, ctx);
    assert.equal(ctx.slMotion.prefersReducedMotion(), system || manual);
    assert.equal(ctx.slMotion.respectReducedMotion(), system || manual);
  }
});

test("Turbo 重复挂载与换页各只保留一份页面生命周期", () => {
  const listeners = {};
  function listen(type, fn) { (listeners[type] ||= []).push(fn); }
  let animations = 0;
  const current = () => ({
    dataset: { slPage: "history" },
    querySelector: sel => sel === "main.page" ? { animate() { animations++; } } : null
  });
  const ctx = {
    AbortController,
    window: { addEventListener: listen, matchMedia: () => ({ matches: false }) },
    document: { addEventListener: listen, querySelector: () => null, querySelectorAll: () => [],
      body: current(), readyState: "complete", documentElement: { hasAttribute: () => false } }
  };
  runInNewContext(shared, ctx);
  runInNewContext(shared, ctx);
  const dispatch = event => {
    assert.equal(listeners[event].length, 1, event);
    listeners[event][0]();
  };
  dispatch("turbo:load");
  dispatch("sl:shell-ready");
  assert.equal(animations, 1);
  dispatch("turbo:before-render");
  ctx.document.body = current();
  dispatch("turbo:render");
  dispatch("turbo:load");
  assert.equal(animations, 2);
  dispatch("pagehide");
  dispatch("pageshow");
  assert.equal(animations, 3);
});
