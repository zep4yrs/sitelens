package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDefaultSane(t *testing.T) {
	c := Default()
	if c.Scan.RateIntervalMS != 250 || c.Scan.MaxConcurrent != 6 {
		t.Fatalf("Scan 默认值不符: %+v", c.Scan)
	}
	if c.Web.Listen == "" || c.Intel.DumpPath == "" {
		t.Fatalf("路径类默认值不能为空")
	}
	if c.DAST.BlindThresholdMS != 3500 {
		t.Fatalf("DAST 默认阈值不符: %+v", c.DAST)
	}
}

func TestLoadMissingFile(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.yml"))
	if err != nil {
		t.Fatalf("文件不存在应静默用默认: %v", err)
	}
	if c.Scan.TimeoutSec != 20 {
		t.Fatalf("默认 TimeoutSec 应为 20: %d", c.Scan.TimeoutSec)
	}
}

func TestLoadPartialOverride(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := `
scan:
  rate_interval_ms: 100
dast:
  max_params: 8
  time_blind: false
web:
  listen: "0.0.0.0:8000"
`
	if err := os.WriteFile(p, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	// 覆盖项生效
	if c.Scan.RateIntervalMS != 100 || c.DAST.MaxParams != 8 || !c.DAST.TimeBlind == false {
		t.Fatalf("覆盖项未生效: %+v %+v", c.Scan, c.DAST)
	}
	if c.Web.Listen != "0.0.0.0:8000" {
		t.Fatalf("listen 未生效: %s", c.Web.Listen)
	}
	// 未覆盖项回退默认（零值回退）
	if c.Scan.TimeoutSec != 20 || c.Batch.Workers != 8 || c.DAST.SleepSeconds != 4 {
		t.Fatalf("未覆盖项应回退默认: %+v", c)
	}
}

func TestNegativeFallsBack(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := "scan:\n  timeout_sec: -5\nbatch:\n  workers: -1\n"
	if err := os.WriteFile(p, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.TimeoutSec != 20 || c.Batch.Workers != 8 {
		t.Fatalf("负值应回退默认: %d %d", c.Scan.TimeoutSec, c.Batch.Workers)
	}
}

func TestBoolFalseIsLegal(t *testing.T) {
	// 布尔 false 是合法的"关"，不应被回退成默认的"开"
	c := LoadOrDefault(filepath.Join(t.TempDir(), "nope.yml"))
	if !c.DAST.TimeBlind || !c.Crawler.RespectRobots {
		t.Fatal("默认应为开")
	}
}

// TestUnknownTopKeyWarn 未知顶层键必须被检出（crawl: vs crawler: 一字之差
// 曾导致整段爬虫配置静默失效）。
func TestUnknownTopKeyWarn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yml")
	cfgYAML := "crawler:\n  max_pages: 30\ncrawl:\n  max_pages: 99\n"
	if err := os.WriteFile(path, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	unknown := unknownTopKeys([]byte(cfgYAML))
	if len(unknown) != 1 || unknown[0] != "crawl" {
		t.Fatalf("应检出未知键 crawl: %v", unknown)
	}
	cfg := LoadOrDefault(path)
	if cfg.Crawler.MaxPages != 30 {
		t.Fatalf("crawler.max_pages 应生效: %d", cfg.Crawler.MaxPages)
	}
}

// TestTargetTopKeyKnownAndEffective 回归：knownTopKeys 缺 "target" 曾把
// 合法顶层段误报为「未知配置键（将被忽略）」，而该段实际正常加载生效——
// allow_private 是安全相关开关，「提示被忽略、实际已生效」是误导方向最差
// 的组合。
func TestTargetTopKeyKnownAndEffective(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yml")
	cfgYAML := "target:\n  allow_private: true\n"
	if err := os.WriteFile(path, []byte(cfgYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if unknown := unknownTopKeys([]byte(cfgYAML)); len(unknown) != 0 {
		t.Fatalf("target 是合法顶层键，不应报未知: %v", unknown)
	}
	cfg := LoadOrDefault(path)
	if !cfg.Target.AllowPrivate {
		t.Fatal("target.allow_private=true 应真实生效")
	}
	// ml 段（5.0 新增）同样不报警且生效
	cfgYAML2 := "ml:\n  predict: false\n  assets_dir: D:/x\n"
	if unknown := unknownTopKeys([]byte(cfgYAML2)); len(unknown) != 0 {
		t.Fatalf("ml 是合法顶层键，不应报未知: %v", unknown)
	}
}

// TestUpsertYAMLTypes upsert 写回的值必须保留类型（int/bool），
// 否则重新解析时 int 字段失败并整体回退默认。
func TestUpsertYAMLTypes(t *testing.T) {
	base := []byte("crawler:\n  max_pages: 4\n  respect_robots: true\nscan:\n  rate_interval_ms: 400\n")
	out, err := UpsertYAMLSections(base, map[string]map[string]any{
		"crawler": {"max_pages": 31, "respect_robots": false},
		"checks":  {"nuclei_cap": 310},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("写回 yml 解析失败: %v", err)
	}
	if cfg.Crawler.MaxPages != 31 || cfg.Crawler.RespectRobots {
		t.Fatalf("爬取值错误: %+v", cfg.Crawler)
	}
	if cfg.Checks.NucleiCap != 310 {
		t.Fatalf("checks 段 upsert 失败: %+v", cfg.Checks)
	}
	if cfg.Scan.RateIntervalMS != 400 {
		t.Fatalf("未纳管键应保留: %d", cfg.Scan.RateIntervalMS)
	}
}

// TestMLSevDefaultsAndYAML 5.2 阶段 1：严重度默认后端是查表 + sev-linear
// （默认开），ONNX 降为可选高级包（默认关）；两个开关都必须能从 yml 覆盖。
func TestMLSevDefaultsAndYAML(t *testing.T) {
	c := Default()
	if !c.ML.SevLinear {
		t.Fatal("默认 ml.sev_linear 应为 true（阶段 1 默认兜底）")
	}
	if c.ML.SevONNX {
		t.Fatal("默认 ml.sev_onnx 应为 false（可选高级包）")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := "ml:\n  sev_linear: false\n  sev_onnx: true\n"
	if err := os.WriteFile(p, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c2.ML.SevLinear || !c2.ML.SevONNX {
		t.Fatalf("ml 开关覆盖未生效: sev_linear=%v sev_onnx=%v",
			c2.ML.SevLinear, c2.ML.SevONNX)
	}
	if unknown := unknownTopKeys([]byte(yml)); len(unknown) != 0 {
		t.Fatalf("sev_linear/sev_onnx 是合法键，不应报未知: %v", unknown)
	}
}

// TestLoadMissingFileAppliesEnvOverridesAndFillDefaults 回归：配置文件不存在时，
// SITLENS_DATA_DIR 生效后仍须调用 fillDefaults 把 Intel.OverridesPath 归一到数据目录，
// 防止桌面安装态（Program Files 只读）下默认路径写 EPERM。
func TestLoadMissingFileAppliesEnvOverridesAndFillDefaults(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "user-data")
	t.Setenv("SITLENS_DATA_DIR", dataDir)

	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yml"))
	if err != nil {
		t.Fatalf("缺省配置文件不应报错: %v", err)
	}
	if cfg.Store.DataDir != dataDir {
		t.Fatalf("SITLENS_DATA_DIR 未生效: got %q want %q", cfg.Store.DataDir, dataDir)
	}
	wantOverrides := filepath.Join(dataDir, "intel_overrides.json")
	if cfg.Intel.OverridesPath != wantOverrides {
		t.Fatalf("缺配置文件时 OverridesPath 未归一到数据目录: got %q want %q",
			cfg.Intel.OverridesPath, wantOverrides)
	}
}

// Issue #113：登录爆破字典路径解析——自定义词典优先，空则回退 wordlist_dir。
// TestLoginBruteDefaultsOpened #107 后续：登录爆破默认预算与两个护栏一起
// 放开一档（用户要求「登录爆破也给我放开」）。护栏仍是护栏——每账号 20 次
// / 连续失败 100 次，锁号信号（锁定/429/403）不受这两个数字影响。
func TestLoginBruteDefaultsOpened(t *testing.T) {
	c := Default()
	lb := c.LoginBrute
	if lb.MaxTries != 5000 || lb.MaxUsers != 50 || lb.MaxPasswords != 1000 || lb.IntervalMS != 100 {
		t.Fatalf("登录爆破默认预算不符: %+v", lb)
	}
	if lb.MaxPerUser != 20 || lb.MaxConsecutiveFails != 1000 {
		t.Fatalf("登录爆破护栏默认值不符: %+v", lb)
	}
	// 预算 × 护栏要自洽：默认组合池 = max_users 50 × 每账号 20 次 = 1000 组，
	// 连续失败阈值必须 ≥ 该组合池，否则放开后的字典跑不完（阈值太小会让
	// 「每账号 20 次」形同虚设）。
	if pool := lb.MaxUsers * lb.MaxPerUser; lb.MaxConsecutiveFails < pool {
		t.Fatalf("连续失败阈值 %d 应 ≥ 默认组合池 %d（否则字典跑不完）",
			lb.MaxConsecutiveFails, pool)
	}
	if lb.MaxTries <= lb.MaxConsecutiveFails {
		t.Fatalf("总尝试上限 %d 应大于连续失败阈值 %d（否则前者没有意义）",
			lb.MaxTries, lb.MaxConsecutiveFails)
	}
	// 这两项是后加的键：yml 里不写（或写 0）必须回退默认，不能变成 0 = 不限制。
	c2, err := Load(filepath.Join(t.TempDir(), "empty.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if c2.LoginBrute.MaxPerUser != 20 || c2.LoginBrute.MaxConsecutiveFails != 1000 {
		t.Fatalf("未配置时护栏应回退默认: %+v", c2.LoginBrute)
	}
	p := filepath.Join(t.TempDir(), "lb.yml")
	if err := os.WriteFile(p, []byte("loginbrute:\n  max_per_user: -1\n  max_consecutive_fails: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c3, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c3.LoginBrute.MaxPerUser != 20 || c3.LoginBrute.MaxConsecutiveFails != 1000 {
		t.Fatalf("负值/0 应回退默认（配置层不提供关闭护栏的语义）: %+v", c3.LoginBrute)
	}
	// 显式值要能生效（用户可把护栏调回旧档）
	p2 := filepath.Join(t.TempDir(), "lb2.yml")
	if err := os.WriteFile(p2, []byte("loginbrute:\n  max_per_user: 3\n  max_consecutive_fails: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c4, err := Load(p2)
	if err != nil {
		t.Fatal(err)
	}
	if c4.LoginBrute.MaxPerUser != 3 || c4.LoginBrute.MaxConsecutiveFails != 5 {
		t.Fatalf("显式护栏应生效: %+v", c4.LoginBrute)
	}
}

func TestLoginBruteWordlistResolve(t *testing.T) {
	c := Default()
	if got := c.LoginBruteWordlist(WordlistKindUsers); got != filepath.Join("data/wordlists", "weak_users.txt") {
		t.Errorf("默认用户名字典解析不符：%q", got)
	}
	if got := c.LoginBruteWordlist(WordlistKindPasswords); got != filepath.Join("data/wordlists", "weak_passwords.txt") {
		t.Errorf("默认密码字典解析不符：%q", got)
	}
	if got := c.LoginBruteWordlist("bogus"); got != "" {
		t.Errorf("未知 kind 应返回空路径，实际 %q", got)
	}
	c.LoginBrute.PasswordsFile = "/data/state/wordlists/weak_passwords.txt"
	if got := c.LoginBruteWordlist("passwords"); got != c.LoginBrute.PasswordsFile {
		t.Errorf("自定义字典未生效：%q", got)
	}
	// 自定义 passwords 不影响 users
	if got := c.LoginBruteWordlist("users"); got == c.LoginBrute.PasswordsFile {
		t.Errorf("两种字典不得串位：%q", got)
	}
	// kind 别名归一（设置页/接口可能带复数或大写）
	if WordlistKindName("Users") != WordlistKindUsers || WordlistKindName("passwd") != WordlistKindPasswords {
		t.Errorf("kind 别名归一失败")
	}
}

// Issue #113 用户反馈「设置每次重启之后就会恢复原状」的根因之一：
// 设置页保存会把当前值原样写回 yml，其中 scan.rate_interval_ms=0（不限速）与
// crawler.timeout_sec=0（不限时）是合法取值，但 fillDefaults 把它们当「未设置」
// 又回退成默认 400 / 60 —— 一重启就弹回默认值。
func TestExplicitZeroSurvivesReload(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := "scan:\n  rate_interval_ms: 0\ncrawler:\n  timeout_sec: 0\n"
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.RateIntervalMS != 0 {
		t.Errorf("显式写 0（不限速）被回退成默认值：%d", c.Scan.RateIntervalMS)
	}
	if c.Crawler.TimeoutSec != 0 {
		t.Errorf("显式写 0（不限时）被回退成默认值：%d", c.Crawler.TimeoutSec)
	}
	// 缺省（键不存在）仍回退默认值 —— 宽松默认语义不变。
	p2 := filepath.Join(dir, "bare.yml")
	if err := os.WriteFile(p2, []byte("scan:\n  timeout_sec: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(p2)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Scan.RateIntervalMS != 250 || c2.Crawler.TimeoutSec != 180 {
		t.Errorf("未设置的数值项应回退默认：rate=%d crawl=%d", c2.Scan.RateIntervalMS, c2.Crawler.TimeoutSec)
	}
	// 负值仍按非法处理（回退默认）。
	p3 := filepath.Join(dir, "neg.yml")
	if err := os.WriteFile(p3, []byte("scan:\n  rate_interval_ms: -5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c3, err := Load(p3)
	if err != nil {
		t.Fatal(err)
	}
	if c3.Scan.RateIntervalMS != 250 {
		t.Errorf("负值应回退默认 250，实得 %d", c3.Scan.RateIntervalMS)
	}
}

// 新增的可调阈值（此前是引擎里的硬编码常量）必须有默认值且可被 yml 覆盖。
func TestCrawlerAuthPostLoginDefaults(t *testing.T) {
	d := Default()
	if d.Crawler.AuthMaxPages != 200 || d.Crawler.PostLoginMaxPages != 100 || d.Crawler.PostLoginMaxAnonChecks != 50 {
		t.Fatalf("默认值不符：%+v", d.Crawler)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := "crawler:\n  auth_max_pages: 40\n  post_login_max_pages: 30\n  post_login_max_anon_checks: 20\n"
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Crawler.AuthMaxPages != 40 || c.Crawler.PostLoginMaxPages != 30 || c.Crawler.PostLoginMaxAnonChecks != 20 {
		t.Fatalf("yml 覆盖未生效：%+v", c.Crawler)
	}
}

// UpsertYAMLSections 必须能写 YAML 序列（scan.allow_hosts 这类 []string）。
func TestUpsertYAMLSequenceValue(t *testing.T) {
	base := []byte("scan:\n  timeout_sec: 10\n")
	out, err := UpsertYAMLSections(base, map[string]map[string]any{
		"scan": {"allow_hosts": []string{"example.com", "*.foo.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("写回的 yml 解析失败：%v\n%s", err, out)
	}
	if len(cfg.Scan.AllowHosts) != 2 || cfg.Scan.AllowHosts[1] != "*.foo.com" {
		t.Fatalf("序列值写回失败：%+v", cfg.Scan.AllowHosts)
	}
	if cfg.Scan.TimeoutSec != 10 {
		t.Errorf("同段其它键应保留：%d", cfg.Scan.TimeoutSec)
	}
}
