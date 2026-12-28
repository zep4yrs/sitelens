package server

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/target"
)

// 设置页 allow_private 开关：默认关、保存后热生效并落盘、关闭后立刻恢复拦截；
// gov.cn 与云元数据端点在任何姿态下都不放行。
func TestSettingsAllowPrivateToggle(t *testing.T) {
	old := target.AllowPrivate()
	defer target.SetAllowPrivate(old)

	s, api := newServer(t)
	// newServer 默认 Resolve=false，本用例只需验证全局闸门热生效。
	target.SetAllowPrivate(false)

	body := func(allow bool) string {
		m := map[string]any{}
		_ = json.Unmarshal([]byte(settingsBody("")), &m)
		m["target"] = map[string]any{"allow_private": allow}
		b, _ := json.Marshal(m)
		return string(b)
	}

	// 默认关：GET 回显 false，内网目标被拒。
	code, got := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	tgt, _ := got["target"].(map[string]any)
	if tgt["allow_private"] != false {
		t.Fatalf("默认 allow_private 应为 false: %v", tgt)
	}
	if _, _, _, err := target.Validate("http://127.0.0.1:8080/", true); err == nil ||
		!strings.Contains(err.Error(), "已拦截") {
		t.Fatalf("默认应拦截内网目标，实得 %v", err)
	}

	// 开启：热生效（全局闸门 + 配置快照）并写回 yml。
	code, _ = putJSONReq(t, api.URL+"/api/settings", body(true))
	if code != 200 {
		t.Fatalf("PUT /api/settings(allow_private=true) = %d", code)
	}
	if !target.AllowPrivate() || !s.cfgSnap().Target.AllowPrivate {
		t.Fatal("开启后应热生效：全局闸门与配置快照均需为 true")
	}
	if _, _, _, err := target.Validate("http://127.0.0.1:8080/", true); err != nil {
		t.Fatalf("开启后本机目标应放行：%v", err)
	}
	if raw, err := os.ReadFile(s.cfgPath); err != nil || !strings.Contains(string(raw), "allow_private: true") {
		t.Fatalf("allow_private 未写回 yml：%q, %v", raw, err)
	}
	// 硬保护不随开关放宽。
	if _, _, _, err := target.Validate("http://169.254.169.254/latest/meta-data/", true); err == nil {
		t.Fatal("开启后云元数据端点仍必须拒绝")
	}
	if _, _, _, err := target.Validate("https://www.gov.cn/", true); err == nil {
		t.Fatal("开启后 gov.cn 仍必须拒绝")
	}

	// 关闭：立刻恢复拦截并写回 false。
	code, _ = putJSONReq(t, api.URL+"/api/settings", body(false))
	if code != 200 {
		t.Fatalf("PUT /api/settings(allow_private=false) = %d", code)
	}
	if target.AllowPrivate() || s.cfgSnap().Target.AllowPrivate {
		t.Fatal("关闭后应热生效：全局闸门与配置快照均需为 false")
	}
	if _, _, _, err := target.Validate("http://127.0.0.1:8080/", true); err == nil {
		t.Fatal("关闭后本机目标应重新被拒")
	}
	if raw, err := os.ReadFile(s.cfgPath); err != nil || !strings.Contains(string(raw), "allow_private: false") {
		t.Fatalf("allow_private=false 未写回 yml：%q, %v", raw, err)
	}
}
