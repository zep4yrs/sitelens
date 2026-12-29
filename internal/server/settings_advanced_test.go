package server

// Issue #113：设置页此前只覆盖十几个键，crawler.max_depth / dast.max_params /
// batch.workers / audit.max_files / active.dir_max_paths 等几十个同样影响扫描
// 行为的键只能手改 yml。以下断言钉住「高级设置」白名单通道：
//  1) GET /api/settings 回传 advanced（当前值）+ advanced_fields（字段元数据）；
//  2) PUT 的 advanced 段按白名单校验：未知键/越界/类型不符整单 400 且不落盘；
//  3) 合法值热生效并写回 yml，重载（等价重启）后仍在。

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// advBody 在 settingsBody 基础上带 advanced 段。
func advBody(t *testing.T, adv map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(settingsBody("")), &m); err != nil {
		t.Fatal(err)
	}
	m["advanced"] = adv
	b, _ := json.Marshal(m)
	return string(b)
}

func TestSettingsExposeAdvancedFields(t *testing.T) {
	_, api := newServer(t)
	code, body := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	fields, ok := body["advanced_fields"].([]any)
	if !ok || len(fields) < 40 {
		t.Fatalf("advanced_fields 应回传完整字段表，实际 %v", body["advanced_fields"])
	}
	adv, ok := body["advanced"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺 advanced 段：%v", body)
	}
	// 抽查几个此前只能手改 yml 的键必须在内且有默认值。
	for _, key := range []string{
		"crawler.max_depth", "dast.max_params", "batch.workers",
		"audit.max_files", "active.dir_max_paths", "scan.max_hops",
		"crawler.auth_max_pages", "crawler.post_login_max_pages",
	} {
		if _, exist := adv[key]; !exist {
			t.Errorf("advanced 段缺 %s（该键设置页应可调）", key)
		}
	}
	if adv["batch.workers"] != float64(8) || adv["scan.max_hops"] != float64(10) {
		t.Errorf("高级设置默认值不符：workers=%v max_hops=%v", adv["batch.workers"], adv["scan.max_hops"])
	}
	// 字段元数据必须带 kind（前端按它选控件），且不含取值。
	first, _ := fields[0].(map[string]any)
	if first == nil || first["key"] == nil || first["kind"] == nil {
		t.Errorf("字段元数据缺 key/kind：%v", fields[0])
	}
}

func TestSettingsSaveAdvancedHotAppliesAndPersists(t *testing.T) {
	s, api := newServer(t)
	code, resp := putJSONReq(t, api.URL+"/api/settings", advBody(t, map[string]any{
		"crawler.max_depth":            5,
		"dast.max_params":              9,
		"batch.workers":                7,
		"audit.max_files":              123,
		"scan.max_hops":                11,
		"dast.time_blind":              false,
		"scan.user_agent":              "MyScanner/1.0",
		"crawler.auth_max_pages":       40,
		"crawler.post_login_max_pages": 30,
		"scan.allow_hosts":             []string{"example.com", "*.foo.com"},
	}))
	if code != 200 {
		t.Fatalf("保存高级设置失败 %d: %v", code, resp)
	}
	cfg := s.cfgSnap()
	if cfg.Crawler.MaxDepth != 5 || cfg.DAST.MaxParams != 9 || cfg.Batch.Workers != 7 ||
		cfg.Audit.MaxFiles != 123 || cfg.Scan.MaxHops != 11 || cfg.DAST.TimeBlind {
		t.Fatalf("高级设置未热生效：%+v / %+v", cfg.Crawler, cfg.DAST)
	}
	if cfg.Scan.UserAgent != "MyScanner/1.0" {
		t.Errorf("user_agent 未热生效：%q", cfg.Scan.UserAgent)
	}
	if cfg.Crawler.AuthMaxPages != 40 || cfg.Crawler.PostLoginMaxPages != 30 {
		t.Errorf("认证态/复扫页数上限未热生效：%+v", cfg.Crawler)
	}
	if len(cfg.Scan.AllowHosts) != 2 || cfg.Scan.AllowHosts[0] != "example.com" {
		t.Errorf("allow_hosts 未热生效：%v", cfg.Scan.AllowHosts)
	}
	// 引擎快照同步（下一次扫描读引擎侧配置）。
	if got := s.eng.Config(); got.Batch.Workers != 7 || got.Crawler.MaxDepth != 5 {
		t.Errorf("引擎快照未同步：%+v", got)
	}
	// 写回 yml 且能重新解析（等价重启后仍在）。
	raw, err := os.ReadFile(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"max_depth: 5", "workers: 7", "max_files: 123",
		"user_agent: MyScanner/1.0", "auth_max_pages: 40", "allow_hosts:"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("yml 未写回 %q：\n%s", want, raw)
		}
	}
}

func TestSettingsRejectsBadAdvancedValues(t *testing.T) {
	s, api := newServer(t)
	before := s.cfgSnap().Batch.Workers
	cases := []struct {
		key string
		val any
	}{
		{"no.such.key", 1},                            // 未知键（白名单外）
		{"batch.workers", 999},                        // 越界
		{"batch.workers", -1},                         // 越界
		{"batch.workers", "7"},                        // 类型不符（字符串发来代替数字）
		{"dast.time_blind", "yes"},                    // 类型不符（布尔位）
		{"scan.rate_mode", "turbo"},                   // 未知枚举
		{"scan.user_agent", strings.Repeat("x", 600)}, // 过长
	}
	for _, c := range cases {
		code, body := putJSONReq(t, api.URL+"/api/settings", advBody(t, map[string]any{c.key: c.val}))
		if code != 400 {
			t.Errorf("非法 %s=%v 应 400，实际 %d %v", c.key, c.val, code, body)
			continue
		}
		if _, ok := body["error"]; !ok {
			t.Errorf("拒绝时应带 error 字段：%v", body)
		}
		if got := s.cfgSnap().Batch.Workers; got != before {
			t.Errorf("拒绝后配置不得被改写：%d → %d", before, got)
		}
	}
	if _, err := os.Stat(s.cfgPath); err == nil {
		raw, _ := os.ReadFile(s.cfgPath)
		if strings.Contains(string(raw), "no.such.key") {
			t.Errorf("未知键不应落到 yml：%s", raw)
		}
	}
}

// 整单一趟里混一个非法值：合法项也不能半生效（不落 yml、不改内存）。
func TestSettingsAdvancedAllOrNothing(t *testing.T) {
	s, api := newServer(t)
	code, _ := putJSONReq(t, api.URL+"/api/settings", advBody(t, map[string]any{
		"batch.workers":  7,
		"batch.max_urls": 99999, // 越界
	}))
	if code != 400 {
		t.Fatalf("混入越界值应整单 400，实际 %d", code)
	}
	if got := s.cfgSnap().Batch.Workers; got != 8 {
		t.Errorf("整单拒绝时合法项也不得生效：workers=%d", got)
	}
}

// Issue #113「设置每次重启之后就会恢复原状」的端到端回归：
// 保存 → 写盘 → 重载（等价重启）后，这次保存的值必须还在。
// 旧实现里 crawler.timeout_sec=0 与 scan.rate_interval_ms=0 会被 fillDefaults
// 回退成 60 / 400，batch.max_urls=0 更会把 yml 里的既有值抹成 0。
func TestSettingsSurviveRestart(t *testing.T) {
	s, api := newServer(t)
	// 页面提交「0 = 不限」以及一批高级设置。
	body := advBody(t, map[string]any{
		"crawler.max_depth": 4,
		"batch.workers":     6,
	})
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	cr := m["crawler"].(map[string]any)
	cr["timeout_sec"] = 0 // 不限爬取总时长
	sc := m["scan"].(map[string]any)
	sc["rate_interval_ms"] = 0 // 不限速
	b, _ := json.Marshal(m)
	if code, resp := putJSONReq(t, api.URL+"/api/settings", string(b)); code != 200 {
		t.Fatalf("保存失败 %d: %v", code, resp)
	}
	// 重启：用写回的 yml 重新 Load（与引擎重启时的路径一致）。
	cfg := config.LoadOrDefault(s.cfgPath)
	if cfg.Crawler.TimeoutSec != 0 {
		t.Errorf("crawler.timeout_sec=0（不限）重启后变成 %d", cfg.Crawler.TimeoutSec)
	}
	if cfg.Scan.RateIntervalMS != 0 {
		t.Errorf("scan.rate_interval_ms=0（不限）重启后变成 %d", cfg.Scan.RateIntervalMS)
	}
	if cfg.Crawler.MaxDepth != 4 || cfg.Batch.Workers != 6 {
		t.Errorf("高级设置在重启后丢失：max_depth=%d workers=%d", cfg.Crawler.MaxDepth, cfg.Batch.Workers)
	}
	// 非 0 的常规键同样要活过重启。
	if cfg.Crawler.MaxPages != 200 || cfg.Checks.NucleiCap != 100 {
		t.Errorf("常规设置在重启后丢失：max_pages=%d nuclei_cap=%d", cfg.Crawler.MaxPages, cfg.Checks.NucleiCap)
	}
}

// GET 出来的 advanced 必须能原样 PUT 回去（页面"读取→回填→保存"的完整回路）。
// 旧实现里空列表回成 JSON null，回传时被类型校验判成"非字符串列表"→ 整单 400，
// 用户一保存就报错 / 什么都改不了。
func TestSettingsAdvancedRoundTripFromGet(t *testing.T) {
	_, api := newServer(t)
	_, got := getJSON(t, api.URL+"/api/settings")
	adv, _ := got["advanced"].(map[string]any)
	if adv == nil {
		t.Fatalf("GET 应回传 advanced：%v", got)
	}
	body := advBody(t, adv)
	if code, resp := putJSONReq(t, api.URL+"/api/settings", body); code != 200 {
		t.Fatalf("把 GET 出来的 advanced 原样回传应 200，实际 %d: %v", code, resp)
	}
	// 空列表必须是 []（不是 null），否则客户端回传会踩类型校验。
	hosts, ok := adv["scan.allow_hosts"]
	if !ok {
		t.Fatalf("advanced 应含 scan.allow_hosts：%v", adv)
	}
	if list, ok := hosts.([]any); ok && list == nil {
		t.Errorf("空列表应是 []，不能是 null")
	}
}

// 白名单自身的回归：每个字段的默认值必须落在它自己声明的范围内，且
// 「GET 到的 advanced（JSON 形态）原样回传」必须能过校验。这条不变量一旦
// 破了，用户打开设置页点保存就 400（默认值越界/形态不符）。
func TestAdvancedFieldDefaultsRoundTrip(t *testing.T) {
	cfg := config.Default()
	for _, f := range advFields() {
		v := advValue(f, cfg)
		switch f.Kind {
		case advKindInt:
			n := 0
			switch x := v.(type) {
			case int:
				n = x
			case int64:
				n = int(x)
			}
			if n < f.Min || n > f.Max {
				t.Errorf("%s 默认值 %d 越界 [%d,%d]", f.Key, n, f.Min, f.Max)
			}
		case advKindEnum:
			s, _ := v.(string)
			if s == "" {
				continue // 空 = 未设置，引擎按默认档处理
			}
			ok := false
			for _, e := range f.Enum {
				if s == e {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s 默认枚举值 %q 不在 %v", f.Key, s, f.Enum)
			}
		}
	}
	raw, err := json.Marshal(advancedState(cfg))
	if err != nil {
		t.Fatal(err)
	}
	var state map[string]any
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if _, err := validateAdvanced(state); err != nil {
		t.Errorf("GET 到的 advanced 原样回传校验失败：%v", err)
	}
}

// 「0 是合法取值」与「字段缺省 = 不修改」必须能区分（指针语义）。
// 旧实现用 int + `> 0` 判定：页面填 0（不限速 / 不限时）永远存不进去，
// 旧缓存前端不回传该键时又会被写成 0。
func TestSettingsZeroValuesNotLostNorOverwritten(t *testing.T) {
	s, api := newServer(t)

	// ① 显式提交 0 → 存成 0 并写回 yml（0 是不限，不是"没填"）。
	body := `{"web":{"listen":"127.0.0.1:5000"},"crawler":{"max_pages":10,"respect_robots":true,` +
		`"max_links_per_page":80,"timeout_sec":0},"scan":{"rate_interval_ms":0,"timeout_sec":15},` +
		`"checks":{"nuclei_cap":100},"exploit":{"enabled":false},"intel":{"overrides_path":""},` +
		`"ml":{"predict":true}}`
	if code, resp := putJSONReq(t, api.URL+"/api/settings", body); code != 200 {
		t.Fatalf("提交 0 应 200，实际 %d: %v", code, resp)
	}
	if got := s.cfgSnap().Crawler.TimeoutSec; got != 0 {
		t.Errorf("crawler.timeout_sec=0（不限）未生效：%d", got)
	}
	if got := s.cfgSnap().Scan.RateIntervalMS; got != 0 {
		t.Errorf("scan.rate_interval_ms=0（不限速）未生效：%d", got)
	}

	// ② 字段缺省（老缓存前端不回传）→ 保持原值，不得被写成 0。
	body2 := `{"web":{"listen":"127.0.0.1:5000"},"crawler":{"max_pages":10,"respect_robots":true,` +
		`"max_links_per_page":80},"scan":{"timeout_sec":15},` +
		`"checks":{"nuclei_cap":100},"exploit":{"enabled":false},"intel":{"overrides_path":""},` +
		`"ml":{"predict":true}}`
	// 先把两个 0 值改成非 0，再看缺省时是否被清成 0。
	body3 := `{"web":{"listen":"127.0.0.1:5000"},"crawler":{"max_pages":10,"respect_robots":true,` +
		`"max_links_per_page":80,"timeout_sec":30},"scan":{"rate_interval_ms":250,"timeout_sec":15},` +
		`"checks":{"nuclei_cap":100},"exploit":{"enabled":false},"intel":{"overrides_path":""},` +
		`"ml":{"predict":true}}`
	if code, _ := putJSONReq(t, api.URL+"/api/settings", body3); code != 200 {
		t.Fatalf("设置非 0 值失败：%d", code)
	}
	if code, resp := putJSONReq(t, api.URL+"/api/settings", body2); code != 200 {
		t.Fatalf("缺省提交应 200，实际 %d: %v", code, resp)
	}
	if got := s.cfgSnap().Crawler.TimeoutSec; got != 30 {
		t.Errorf("字段缺省时 crawler.timeout_sec 被改：%d", got)
	}
	if got := s.cfgSnap().Scan.RateIntervalMS; got != 250 {
		t.Errorf("字段缺省时 scan.rate_interval_ms 被改：%d", got)
	}
}

// TestAdvancedFieldsTiered 档位契约（Issue #113 分档设计）：
//  1. 每个白名单字段都必须显式标档（1/2/3），且档位表里不许多出未知键；
//  2. 危险项必须全在 T3 —— 放宽安全闸 / 主动外发的东西不许挂在人人可见的档位；
//  3. 每个字段必须带 default（设置页「恢复默认」的数据来源），且不带当前值；
//  4. 三档都要有内容（T1 平铺、T2 折叠、T3 默认隐藏）。
func TestAdvancedFieldsTiered(t *testing.T) {
	fields := advFields()
	if len(fields) == 0 {
		t.Fatal("advFields 为空")
	}
	var t1, t2, t3, danger int
	for _, f := range fields {
		if f.Tier != 1 && f.Tier != 2 && f.Tier != 3 {
			t.Errorf("%s 未标档（tier=%d）", f.Key, f.Tier)
		}
		if f.Danger {
			danger++
			if f.Tier != 3 {
				t.Errorf("%s 标了 danger 却不在 T3（tier=%d）", f.Key, f.Tier)
			}
		}
		if f.Default == nil {
			t.Errorf("%s 缺 default", f.Key)
		}
		switch f.Tier {
		case 1:
			t1++
		case 2:
			t2++
		case 3:
			t3++
		}
	}
	if t1 == 0 || t2 == 0 || t3 == 0 {
		t.Errorf("三档都要有内容：T1=%d T2=%d T3=%d", t1, t2, t3)
	}
	if danger == 0 {
		t.Error("danger 项一个都没有，档位表可疑")
	}
	// 档位表键集合必须与白名单完全一致（多一个键 = 表写错了没人发现）。
	keys := map[string]bool{}
	for _, f := range fields {
		keys[f.Key] = true
	}
	for k := range advTiers {
		if !keys[k] {
			t.Errorf("advTiers 含白名单里不存在的键：%s", k)
		}
	}
	for k := range advDanger {
		if !keys[k] {
			t.Errorf("advDanger 含白名单里不存在的键：%s", k)
		}
	}
}

// TestAdvancedSchemaCarriesTierAndDefault GET /api/settings 的字段元数据要带
// tier/danger/default，前端分档与「恢复默认」全靠它；且不得把当前值塞进元数据。
func TestAdvancedSchemaCarriesTierAndDefault(t *testing.T) {
	_, api := newServer(t)
	code, body := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	fields, _ := body["advanced_fields"].([]any)
	seen := map[string]bool{}
	for _, raw := range fields {
		f, _ := raw.(map[string]any)
		key, _ := f["key"].(string)
		if key == "" {
			t.Errorf("字段元数据缺 key：%v", raw)
			continue
		}
		seen[key] = true
		tier, ok := f["tier"].(float64)
		if !ok || tier < 1 || tier > 3 {
			t.Errorf("%s 元数据 tier 非法：%v", key, f["tier"])
		}
		if _, ok := f["default"]; !ok {
			t.Errorf("%s 元数据缺 default", key)
		}
		// 元数据不该带当前值（当前值在 advanced 段）。
		if _, bad := f["value"]; bad {
			t.Errorf("%s 元数据不应带 value", key)
		}
	}
	if !seen["crawler.max_depth"] || !seen["dast.idor"] || !seen["scan.resolve"] {
		t.Errorf("字段表缺关键键：%v", seen)
	}
}
