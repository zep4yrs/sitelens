// engine.mjs —— 包内引擎二进制解析 + serve 进程托管 + 命令直通。
//
// 解析顺序：SITELENS_ENGINE 环境变量 → 随包平台包（optionalDependencies
// 安装时按 os/cpu 自动落位）→ PATH 中的 sitelens。
// 二进制文件名遵循发版约定 SiteLens_<平台>_engine_<版本>（平台 token：
// win64 / linux64 / linux-arm64 / mac64 / mac-arm64）。
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";

const EXE = process.platform === "win32" ? ".exe" : "";

function selfVersion() {
  return JSON.parse(
    fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "package.json"), "utf8"),
  ).version;
}

// 平台 → 二进制文件名 token（发版约定 SiteLens_<平台>_engine_<版本>）
function platToken(platform, arch) {
  if (platform === "win32") return "win64";
  if (platform === "linux") return arch === "arm64" ? "linux-arm64" : "linux64";
  if (platform === "darwin") return arch === "arm64" ? "mac-arm64" : "mac64";
  return `${platform}-${arch}`;
}

function enginePkgName() {
  return `@fengqiao666/sitelens-${process.platform}-${process.arch}-engine`;
}

/** 是否是「普通文件」（存在、不是目录、不是断链）。 */
function isRegularFile(p) {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

export function resolveEngine() {
  const errs = [];
  const envBin = (process.env.SITELENS_ENGINE || "").trim();
  if (envBin) {
    // D-11：只接受普通文件。旧实现只 existsSync —— 目录（甚至指向目录的
    // 软链）也会被当成引擎，spawn 时才报 EACCES/EISDIR，错误信息离现场很远。
    if (isRegularFile(envBin)) return { bin: envBin, from: "SITELENS_ENGINE" };
    errs.push(`SITELENS_ENGINE 不是可执行文件（不存在或是目录）：${envBin}`);
  }
  let pkgDir = null;
  try {
    const req = createRequire(import.meta.url);
    pkgDir = path.dirname(req.resolve(`${enginePkgName()}/package.json`));
    const bin = path.join(pkgDir, `SiteLens_${platToken(process.platform, process.arch)}_engine_${selfVersion()}${EXE}`);
    if (isRegularFile(bin)) return { bin, from: enginePkgName(), pkgDir };
    errs.push(`平台包已装但二进制缺失：${bin}`);
  } catch (e) {
    errs.push(`平台包未安装（${enginePkgName()}）`);
  }
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    if (!dir) continue;
    const cand = path.join(dir, `sitelens${EXE}`);
    if (isRegularFile(cand)) return { bin: cand, from: "PATH", pkgDir };
  }
  throw new Error(
    `未找到 SiteLens 引擎二进制。\n${errs.map((e) => "  - " + e).join("\n")}\n` +
      `可设 SITELENS_ENGINE=<引擎路径>，或重装本包（npm i @fengqiao666/sitelens-cli）补齐平台包。`,
  );
}

/* =======================================================================
   用户区（npm 线）
   -----------------------------------------------------------------------
   npm 线没有安装目录可写，所有"可再生数据"与状态都落在 ~/.sitelens/：
     ~/.sitelens/config.yml      TUI 管理的配置（数据路径段）
     ~/.sitelens/data/           数据资产（指纹库 / 情报 / 模板池 / 字典 / ML）
     ~/.sitelens/data/state/     扫描历史（store.data_dir）
   与桌面版（%APPDATA%\SiteLens-Wails）互不相干。
   ======================================================================= */

export function userRoot() {
  return path.join(os.homedir(), ".sitelens");
}

export function userDataDir() {
  return path.join(userRoot(), "data");
}

export function userConfigPath() {
  return path.join(userRoot(), "config.yml");
}

const posix = (p) => p.replace(/\\/g, "/");
const yamlQuote = (p) => JSON.stringify(posix(p));

/**
 * 生成用户区配置文本。
 *
 * 分段规则（关键）：**只在这里写 web/target 段**——canonical 配置与 serve 的
 * 每端口配置都由本函数产出，所以两者拼起来不会出现 YAML 重复键（yaml.v3 遇
 * 重复键直接报错）。canonical 不含 web/target，serve 的配置是 canonical
 * 全文 + web 段。
 */
function configText({ listen, allowPrivate, mlAssets } = {}) {
  const data = posix(userDataDir());
  const lines = [
    "store:",
    `  data_dir: ${yamlQuote(`${data}/state`)}`,
    "intel:",
    `  dump_path: ${yamlQuote(`${data}/intel_dump.json.gz`)}`,
    `  ranges_path: ${yamlQuote(`${data}/affected_ranges.json`)}`,
    `  nvd_path: ${yamlQuote(`${data}/nvd_cves.json.gz`)}`,
    `  tpl_intel_path: ${yamlQuote(`${data}/tpl_intel.json.gz`)}`,
    `  technologies_path: ${yamlQuote(`${data}/go/technologies.json`)}`,
    `  overrides_path: ${yamlQuote(`${data}/state/intel_overrides.json`)}`,
    "checks:",
    `  nuclei_dir: ${yamlQuote(`${data}/nuclei`)}`,
    "active:",
    `  wordlist_dir: ${yamlQuote(`${data}/wordlists`)}`,
  ];
  if (listen) lines.push("web:", `  listen: ${yamlQuote(`127.0.0.1:${listen}`)}`);
  if (allowPrivate) lines.push("target:", "  allow_private: true");
  if (mlAssets) lines.push("ml:", `  assets_dir: ${yamlQuote(mlAssets)}`, "  predict: true");
  return lines.join("\n") + "\n";
}

/**
 * 确保用户区配置存在，返回其路径。
 *
 * 旧实现每次调用都**整文件重写**（用户改过的 scan/loginbrute/dast 等键在
 * 下一次命令时被静默抹掉）——这是「设置重启后恢复原状」在 npm 线的根因。
 *
 * 现在的语义：文件不存在才写；已存在则**只补齐缺失的受管段**（store/intel/
 * checks/active 的路径键），其余内容原样保留。受管段的键若已存在也不覆盖
 * （用户显式改过就尊重它）。
 */
export function ensureUserConfig() {
  const root = userRoot();
  fs.mkdirSync(path.join(root, "data", "go"), { recursive: true });
  fs.mkdirSync(path.join(root, "data", "state"), { recursive: true });
  const cfgPath = userConfigPath();
  const mlDir = (process.env.SITELENS_ML_ASSETS || "").trim();
  const mlAssets = mlDir && fs.existsSync(mlDir) ? mlDir : "";
  if (!fs.existsSync(cfgPath)) {
    fs.writeFileSync(cfgPath, configText({ mlAssets }));
    return cfgPath;
  }
  // 已存在：只补缺失的键（文本级 merge，不重建整份文档）。
  let cur = "";
  try {
    cur = fs.readFileSync(cfgPath, "utf8");
  } catch {
    cur = "";
  }
  const merged = mergeManagedConfig(cur, { mlAssets });
  if (merged !== cur) fs.writeFileSync(cfgPath, merged);
  return cfgPath;
}

/**
 * mergeManagedConfig 在原文上补齐受管键（缺失才补，已有则保留）。
 *
 * 只处理受管路径段（store.data_dir / intel.* / checks.nuclei_dir /
 * active.wordlist_dir），其余顶层段（scan / dast / loginbrute / crawler …）
 * 一律原样保留 —— 用户自己改的值不能被覆盖。
 */
export function mergeManagedConfig(src, { mlAssets } = {}) {
  const text = String(src ?? "");
  const defaults = configText({ mlAssets });
  // 按 YAML 顶层段切分默认文本与原文；只把"原文里完全没有"的段追加进去。
  const defaultsLines = defaults.split("\n").filter((l) => l.length > 0);
  const existingSections = new Set();
  for (const line of text.split("\n")) {
    const m = /^([A-Za-z_][\w-]*):\s*(#.*)?$/.exec(line);
    if (m) existingSections.add(m[1]);
  }
  const missing = [];
  let cur = null;
  for (const line of defaultsLines) {
    const m = /^([A-Za-z_][\w-]*):\s*(#.*)?$/.exec(line);
    if (m) {
      cur = m[1];
      if (existingSections.has(cur)) {
        cur = null; // 该段已存在：整段跳过（不覆盖用户值）
        continue;
      }
      missing.push(line);
      continue;
    }
    if (cur) missing.push(line);
  }
  if (!missing.length) return text;
  const base = text.replace(/\s*$/, "");
  return (base ? base + "\n" : "") + missing.join("\n") + "\n";
}

/**
 * 平台包里的只读种子目录（含指纹库 data/go/technologies.json）。
 * 平台包未安装时返回 ""（调用方跳过种子交付）。
 */
export function packageSeedDir() {
  const { pkgDir } = resolveEngine();
  const d = pkgDir ? path.join(pkgDir, "data") : "";
  return d && fs.existsSync(d) ? d : "";
}

/**
 * 首次运行时把平台包里的指纹库交付到用户区。
 *
 * 复用引擎自带的 update-seed（按引擎版本收敛：版本变化才覆盖，同版本 no-op），
 * 与桌面版的"随包只读种子 → 用户数据区"是同一套机制。种子落到
 * <userDir>/data，正好是用户区配置指向的位置。
 */
export async function ensureSeeds(log = () => {}) {
  const seedDir = packageSeedDir();
  if (!seedDir) return false;
  const { bin: binRaw } = resolveEngine();
  const bin = path.resolve(binRaw);
  const root = userRoot();
  fs.mkdirSync(root, { recursive: true });
  const out = await new Promise((resolve) => {
    const child = spawn(bin, ["update-seed", "--seed-dir", seedDir, "--user-dir", root], {
      cwd: path.dirname(bin),
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let buf = "";
    child.stdout.on("data", (d) => (buf += d.toString()));
    child.stderr.on("data", (d) => (buf += d.toString()));
    child.on("exit", (code) => resolve({ code, buf }));
    child.on("error", () => resolve({ code: 1, buf: "" }));
  });
  if (out.code === 0) log("已交付平台包内置指纹库到用户区");
  return out.code === 0;
}

/**
 * 直通引擎二进制执行原生命令：stdio 直通、退出码透传。
 *
 * 用于 audit / correlate / graph-read / regression / migrate-pg / update-*。
 * 用户在 TUI 里看到的输出就是引擎的原始输出，不做二次包装。
 */
export async function passthrough(argv) {
  const { bin: binRaw } = resolveEngine();
  const bin = path.resolve(binRaw);
  const cfg = ensureUserConfig();
  const child = spawn(bin, ["-config", cfg, ...argv], {
    cwd: process.cwd(),
    stdio: "inherit",
    windowsHide: true,
  });
  return await new Promise((resolve) => {
    child.on("exit", (code) => resolve(code ?? 0));
    child.on("error", (e) => {
      console.error("引擎启动失败：" + e.message);
      resolve(1);
    });
  });
}

// sitelens serve 直通：参数原样传递给引擎
export async function passthroughServe(args) {
  const { bin: binRaw } = resolveEngine();
  const bin = path.resolve(binRaw);
  const cfg = ensureUserConfig();
  const child = spawn(bin, ["-config", cfg, "serve", ...args], {
    cwd: process.cwd(),
    stdio: "inherit",
    windowsHide: true,
  });
  return await new Promise((resolve) => {
    child.on("exit", (code) => resolve(code ?? 1));
    child.on("error", (e) => {
      console.error("引擎启动失败：" + e.message);
      resolve(1);
    });
  });
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

/**
 * 杀掉引擎进程树（D-11）。
 *
 * 引擎在扫描时经 chromedp 拉起 Chrome 等子进程；只 kill 直接子进程会让它们
 * 变成孤儿继续驻留（桌面壳侧用 taskkill /T 解决同一问题，见
 * desktop-wails/main.go 的 killEngineTree）。这里按平台分派：
 *   - Windows：taskkill /PID <pid> /T /F
 *   - POSIX：进程组杀（spawn 时 detached:true），失败再退化为 kill 子进程
 */
export function killEngineTree(child) {
  if (!child || !child.pid) return;
  if (process.platform === "win32") {
    try {
      const tk = spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
        windowsHide: true,
        stdio: "ignore",
      });
      tk.on("error", () => {});
    } catch {
      try { child.kill(); } catch {}
    }
    return;
  }
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    try { child.kill(); } catch {}
  }
}

/**
 * applyServeOverrides 在用户配置原文上只更新「本次 serve 需要的受管键」。
 *
 * 受管键：web.listen（本次协商到的端口）、target.allow_private（仅
 * --allow-private 时写 true，否则不动）、ml.assets_dir（仅环境变量给出时）。
 * 其余内容（用户从设置页保存的 scan / crawler / dast / loginbrute / audit …）
 * 一律原样保留 —— 这是「重启后设置不回原状」的关键。
 */
export function applyServeOverrides(src, { listen, allowPrivate, mlAssets } = {}) {
  let text = String(src ?? "");
  if (listen) text = setTopLevelKey(text, "web", "listen", yamlQuote(`127.0.0.1:${listen}`));
  if (allowPrivate) text = setTopLevelKey(text, "target", "allow_private", "true");
  if (mlAssets) {
    text = setTopLevelKey(text, "ml", "assets_dir", yamlQuote(mlAssets));
    // predict 默认 true；用户没设过时才补，已有值不动。
    if (!hasKey(text, "ml", "predict")) text = setTopLevelKey(text, "ml", "predict", "true");
  }
  return text;
}

/** hasKey 判断顶层段里是否已有某个键。 */
function hasKey(text, section, key) {
  let inSec = false;
  for (const line of String(text).split("\n")) {
    const top = /^([A-Za-z_][\w-]*):\s*(#.*)?$/.exec(line);
    if (top) { inSec = top[1] === section; continue; }
    if (!inSec) continue;
    const kv = /^\s+([A-Za-z_][\w-]*):/.exec(line);
    if (kv && kv[1] === key) return true;
  }
  return false;
}

/**
 * setTopLevelKey 在顶层段里设置一个键（已有则原位替换，没有则追加到段尾；
 * 段不存在则整段追加到文件末尾）。只碰这一个键，其余行逐字保留。
 */
function setTopLevelKey(text, section, key, rawValue) {
  const lines = String(text).split("\n");
  const out = [];
  let inSec = false, seenSec = false, seenKey = false;
  for (const line of lines) {
    const top = /^([A-Za-z_][\w-]*):\s*(#.*)?$/.exec(line);
    if (top) {
      if (inSec && !seenKey) { out.push(`  ${key}: ${rawValue}`); seenKey = true; }
      inSec = top[1] === section;
      if (inSec) seenSec = true;
      out.push(line);
      continue;
    }
    if (inSec) {
      const kv = /^(\s+)([A-Za-z_][\w-]*):(.*)$/.exec(line);
      if (kv && kv[2] === key) {
        out.push(`${kv[1]}${key}: ${rawValue}`);
        seenKey = true;
        continue;
      }
    }
    out.push(line);
  }
  if (inSec && !seenKey) { out.push(`  ${key}: ${rawValue}`); seenKey = true; }
  if (!seenSec) {
    if (out.length && out[out.length - 1].trim() !== "") out.push("");
    out.push(`${section}:`, `  ${key}: ${rawValue}`);
  }
  return out.join("\n");
}

// startServe 起一次私有 serve：独立端口 + 用户级 profile（~/.sitelens，
// 历史落 ~/.sitelens/data/state，跨次运行保留）。工作目录指到引擎二进制所在
// 目录——平台包内捆绑的 data/go/technologies.json（指纹库）按引擎默认
// 相对路径就地生效。情报库/NVD/ML 资产不随 npm 分发，serve 按引擎既有
// 语义降级（相应功能跳过），不影响指纹/验证型 check/DAST 主流程。
// 注意：-config 是顶层 flag；5.2（BUG-005）起放子命令前后都生效，
// 但本模块统一用前置写法（"-config", cfg, ...argv）——最稳、且不依赖
// 引擎侧的补扫逻辑。
// allowPrivate=true 时配置 target.allow_private（本机靶场/授权内网）；
// gov.cn 目标的硬保护在引擎侧，不受此开关影响。
export async function startServe(log = () => {}, { allowPrivate = false } = {}) {
  const { bin: binRaw, from } = resolveEngine();
  // 规范成原生绝对路径：Windows 上正斜杠形式的 cwd 会让引擎静默不启动
  //（不报错、不监听），spawn 前必须 resolve
  const bin = path.resolve(binRaw);
  // 首次运行（或引擎版本变化后）把平台包内置的指纹库交付到用户区——
  // 引擎的 update-seed 按版本收敛，同版本二次启动是 no-op（代价约 100ms）。
  await ensureSeeds(log);
  const port = await freePort();
  const profile = userRoot();
  const dataDir = path.join(profile, "data");
  fs.mkdirSync(path.join(dataDir, "state"), { recursive: true });
  fs.mkdirSync(path.join(dataDir, "go"), { recursive: true });
  // 配置落点：**固定的 ~/.sitelens/config.yml**（不再每次起一个 tui-<port>.yml）。
  //
  // 旧实现每次 serve 都写一份新的 tui-<port>.yml，并在 stop() 时删掉——用户在
  // 设置页保存的任何值（「保存后写回配置文件」）都随该文件一起消失，下次启动
  // 又回到默认值。这正是用户反馈的「设置每次重启之后就会恢复原状」。
  // 现在固定一份用户配置：服务启动时只更新 web.listen（受管键），其余键保留；
  // 设置页保存写回的也是它，重启后照旧生效。
  //
  // env 一律 trim：cmd 的 `set VAR=v &&` 链会把尾随空格塞进值里
  const mlDir = (process.env.SITELENS_ML_ASSETS || "").trim();
  const mlAssets = mlDir && fs.existsSync(mlDir) ? mlDir : "";
  const cfgPath = ensureUserConfig();
  const nextCfg = applyServeOverrides(
    fs.readFileSync(cfgPath, "utf8"),
    { listen: port, allowPrivate, mlAssets },
  );
  fs.writeFileSync(cfgPath, nextCfg);
  // SITELENS_DEBUG=1：落一份 serve 装配现场（引擎路径 + 生效配置），
  // 排查"ML 没挂/allow_private 没生效"类问题的第一现场
  if ((process.env.SITELENS_DEBUG || "").trim() === "1") {
    try {
      fs.writeFileSync(
        path.join(profile, "last-serve-debug.txt"),
        [`# ${new Date().toISOString()}`, `engine: ${bin} (${from})`, `cfg: ${cfgPath}`, fs.readFileSync(cfgPath, "utf8")].join("\n"),
      );
    } catch {}
  }
  const child = spawn(bin, ["-config", cfgPath, "serve"], {
    cwd: process.cwd(),
    stdio: ["ignore", "ignore", "pipe"],
    windowsHide: true,
    // POSIX：独立进程组，stop() 时按组杀（引擎会经 chromedp 拉起 Chrome 子进程，
    // 只 kill 直接子进程会留下孤儿；Windows 走 taskkill /T）。
    detached: process.platform !== "win32",
  });
  let errTail = "";
  child.stderr.on("data", (d) => {
    errTail = (errTail + d.toString()).slice(-2000);
  });
  // spawn 本身失败（ENOENT/权限/AV 拦截）：不接 error 事件会静默超时
  let spawnErr = null;
  child.on("error", (e) => {
    spawnErr = e;
  });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 20_000;
  let stopped = false;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${base}/api/version`);
      if (r.ok) {
        return {
          baseUrl: base,
          engineFrom: from,
          // 等子进程真正退出（Windows 上 kill 是异步的，立即 exit 进程
          // 会撞 uv async 断言）
          async stop() {
            if (stopped) return;
            stopped = true;
            // D-11：树杀。引擎扫描时经 chromedp 拉起的 Chrome 等子进程只 kill
            // 直接子进程会变成孤儿继续驻留（桌面壳侧同样问题用 taskkill /T 解决，
            // 见 desktop-wails/main.go 的 killEngineTree）。
            killEngineTree(child);
            // 立刻释放 stderr 管道句柄：Node 退出时若该句柄仍处于 CLOSING
            // 状态，libuv 会抛 "Assertion failed: !(handle->flags &
            // UV_HANDLE_CLOSING)"（Windows 必现）——表现为进程以
            // 0xC0000409 中止，退出码全丢。
            try {
              child.stderr?.destroy();
            } catch {}
            // 等 'close'（进程已退且所有 stdio 流已关闭）而不是 'exit'
            await Promise.race([
              new Promise((r) => child.once("close", r)),
              new Promise((r) => setTimeout(r, 2000)),
            ]);
            try {
              child.unref();
            } catch {}
          },
        };
      }
    } catch {}
    if (child.exitCode !== null || spawnErr) {
      throw new Error(
        `引擎 serve 启动失败${spawnErr ? `（${spawnErr.message}）` : `（退出码 ${child.exitCode}）`}：\n${errTail}`,
      );
    }
    await new Promise((r) => setTimeout(r, 120));
  }
  killEngineTree(child);
  try {
    child.stderr?.destroy();
  } catch {}
  throw new Error(`引擎 serve 启动超时：\n${errTail}`);
}
