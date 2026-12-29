// 用户区配置的持久化契约（Issue #113「设置每次重启后恢复原状」）：
//   - ensureUserConfig 不再整文件重写（只补缺失的受管段）；
//   - startServe 用固定 config.yml，只更新受管键，用户保存的 scan/dast/
//     loginbrute 等键必须保留；stop 也不再删配置文件。
import { test } from "node:test";
import assert from "node:assert/strict";

import { applyServeOverrides, mergeManagedConfig } from "./engine.mjs";

test("applyServeOverrides 只改受管键，用户配置原样保留", () => {
  const src = [
    "scan:",
    "  rate_interval_ms: 0",
    "  max_hops: 9",
    "dast:",
    "  max_params: 7",
    "loginbrute:",
    "  max_tries: 66",
    "",
  ].join("\n");
  const out = applyServeOverrides(src, { listen: 5099, allowPrivate: true, mlAssets: "/m" });
  assert.match(out, /rate_interval_ms: 0/);
  assert.match(out, /max_hops: 9/);
  assert.match(out, /max_params: 7/);
  assert.match(out, /max_tries: 66/);
  assert.match(out, /listen: "127\.0\.0\.1:5099"/);
  assert.match(out, /allow_private: true/);
  assert.match(out, /assets_dir: "\/m"/);
  // 不产生重复顶层段（yaml.v3 遇重复键直接报错）
  assert.equal(out.split("\n").filter((l) => l === "scan:").length, 1);
  assert.equal(out.split("\n").filter((l) => l === "web:").length, 1);
});

test("applyServeOverrides 幂等：同参数重复调用结果不变", () => {
  const base = "store:\n  data_dir: /x/state\n";
  const once = applyServeOverrides(base, { listen: 5099 });
  const twice = applyServeOverrides(once, { listen: 5099 });
  assert.equal(twice, once);
  // 端口变化时只改 listen 一行
  const moved = applyServeOverrides(once, { listen: 5100 });
  assert.match(moved, /listen: "127\.0\.0\.1:5100"/);
  assert.match(moved, /data_dir: \/x\/state/);
});

test("applyServeOverrides 不再写重复的 listen 键", () => {
  const src = 'web:\n  listen: "127.0.0.1:5000"\n  api_token: abc\nscan:\n  timeout_sec: 5\n';
  const out = applyServeOverrides(src, { listen: 5099 });
  assert.equal(out.split("\n").filter((l) => /^\s+listen:/.test(l)).length, 1);
  assert.match(out, /api_token: abc/, "同段其它键必须保留");
  assert.match(out, /timeout_sec: 5/);
});

test("mergeManagedConfig 只补缺失段，已有段不覆盖", () => {
  const src = "store:\n  data_dir: /custom/state\nscan:\n  max_hops: 9\n";
  const out = mergeManagedConfig(src, {});
  assert.match(out, /data_dir: \/custom\/state/, "用户改过的受管键不得被默认值覆盖");
  assert.match(out, /max_hops: 9/);
  assert.match(out, /wordlist_dir:/, "缺失的受管段应补齐");
  assert.equal(out.split("\n").filter((l) => l === "store:").length, 1, "不得重复 store 段");
});
