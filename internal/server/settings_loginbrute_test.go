package server

// Issue #113：登录爆破（loginbrute.*）的配置项与字典文件从未出现在设置页里，
// 只能手改 .sitelens.yml。以下断言钉住新增的三条链路：
//  1) GET/PUT /api/settings 的 loginbrute 段（尝试上限、字典截取上限、验证码参数）；
//  2) 自定义字典上传（POST /api/loginbrute/wordlist，multipart）→ 落数据目录 →
//     热生效（下次爆破 LoadList 读到新词表）；
//  3) 清除自定义字典 → 回退 wordlist_dir 下的内置词表。

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// lbSettingsBody 在 settingsBody 基础上带 loginbrute 段。
func lbSettingsBody(t *testing.T, lb map[string]any) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(settingsBody("")), &m); err != nil {
		t.Fatal(err)
	}
	m["loginbrute"] = lb
	b, _ := json.Marshal(m)
	return string(b)
}

// uploadWordlist 走 multipart 上传一份字典。
func uploadWordlist(t *testing.T, url, kind, name, content string) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	mw.Close()
	req, err := http.NewRequest(http.MethodPost, url+"/api/loginbrute/wordlist?kind="+kind, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestSettingsExposeLoginBruteSection(t *testing.T) {
	_, api := newServer(t)
	code, body := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	lb, ok := body["loginbrute"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺 loginbrute 段（设置页登录爆破配置无从回填）：%v", body)
	}
	// 默认值来自 config.Default()（#107 后续放开：5000/50/1000/100 + 护栏 20/1000）
	if lb["max_tries"] != float64(5000) || lb["max_users"] != float64(50) ||
		lb["max_passwords"] != float64(1000) || lb["interval_ms"] != float64(100) {
		t.Fatalf("loginbrute 默认值不符：%v", lb)
	}
	// 护栏项要能被设置页读到（用户看得见才会去调；缺了就是「页面上看不到
	// 每账号上限，只能猜」）。
	if lb["max_per_user"] != float64(20) || lb["max_consecutive_fails"] != float64(1000) {
		t.Fatalf("loginbrute 护栏默认值不符：%v", lb)
	}
	if _, ok := lb["captcha_replay"]; !ok {
		t.Fatalf("loginbrute 段缺 captcha_replay：%v", lb)
	}
	wls, _ := lb["wordlists"].([]any)
	if len(wls) != 2 {
		t.Fatalf("应回传 users / passwords 两种字典状态，实际 %v", lb["wordlists"])
	}
}

func TestSettingsSaveLoginBruteHotApplies(t *testing.T) {
	s, api := newServer(t)
	body := lbSettingsBody(t, map[string]any{
		"max_tries": 66, "max_users": 3, "max_passwords": 12, "interval_ms": 250,
		"max_per_user": 7, "max_consecutive_fails": 15,
		"captcha_ocr_url": " http://127.0.0.1:9898 ", "captcha_type": "calc",
		"captcha_replay": false,
	})
	if code, resp := putJSONReq(t, api.URL+"/api/settings", body); code != 200 {
		t.Fatalf("保存 loginbrute 段失败 %d: %v", code, resp)
	}
	cfg := s.cfgSnap()
	if cfg.LoginBrute.MaxTries != 66 || cfg.LoginBrute.MaxUsers != 3 ||
		cfg.LoginBrute.MaxPasswords != 12 || cfg.LoginBrute.IntervalMS != 250 {
		t.Fatalf("loginbrute 数值未热生效：%+v", cfg.LoginBrute)
	}
	if cfg.LoginBrute.MaxPerUser != 7 || cfg.LoginBrute.MaxConsecutiveFails != 15 {
		t.Fatalf("loginbrute 护栏未热生效：%+v", cfg.LoginBrute)
	}
	if cfg.LoginBrute.CaptchaOCRURL != "http://127.0.0.1:9898" ||
		cfg.LoginBrute.CaptchaType != "calc" || cfg.LoginBrute.CaptchaReplay {
		t.Fatalf("验证码参数未热生效：%+v", cfg.LoginBrute)
	}
	// 引擎快照必须同步（下一次扫描/爆破读引擎侧配置）
	if got := s.eng.Config(); got.LoginBrute.MaxTries != 66 {
		t.Fatalf("引擎快照未同步：%+v", got.LoginBrute)
	}
	// 写回 yml：重载后仍在
	raw, err := os.ReadFile(s.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"max_tries: 66", "max_passwords: 12", "captcha_type: calc",
		"max_per_user: 7", "max_consecutive_fails: 15"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("yml 未写回 %q：\n%s", want, raw)
		}
	}
}

func TestSettingsRejectsBadLoginBruteValues(t *testing.T) {
	_, api := newServer(t)
	for name, lb := range map[string]map[string]any{
		"max_tries 超上限":      {"max_tries": 99999},
		"max_users 负数":       {"max_users": -1},
		"interval_ms 负数":     {"interval_ms": -5},
		"max_per_user 超上限":   {"max_per_user": 999},
		"连续失败阈值超上限":          {"max_consecutive_fails": 99999},
		"captcha_type 非法":    {"captcha_type": "ocr-magic"},
		"captcha_ocr_url 非法": {"captcha_ocr_url": "file:///etc/passwd"},
	} {
		code, body := putJSONReq(t, api.URL+"/api/settings", lbSettingsBody(t, lb))
		if code != 400 {
			t.Errorf("%s 应 400，实际 %d %v", name, code, body)
		}
		if _, ok := body["error"]; !ok {
			t.Errorf("%s 拒绝时应带 error：%v", name, body)
		}
	}
}

func TestLoginBruteWordlistUploadHotApplies(t *testing.T) {
	s, api := newServer(t)
	code, resp := uploadWordlist(t, api.URL, "passwords", "p.txt", "one\ntwo\n\n  two  \nthree\r\n")
	if code != 200 {
		t.Fatalf("上传字典失败 %d: %v", code, resp)
	}
	if resp["entries"] != float64(3) {
		t.Fatalf("去重/去空行后应为 3 条，实际 %v", resp["entries"])
	}
	cfg := s.cfgSnap()
	want := filepath.Join(cfg.Store.DataDir, "wordlists", "weak_passwords.txt")
	if got := cfg.LoginBruteWordlist("passwords"); got != want {
		t.Fatalf("自定义字典应生效并落在数据目录：got %q want %q", got, want)
	}
	data, err := os.ReadFile(want)
	if err != nil {
		t.Fatalf("字典未落盘: %v", err)
	}
	if string(data) != "one\ntwo\nthree\n" {
		t.Fatalf("归一后的字典内容不符：%q", data)
	}
	// 引擎侧快照同步：弱口令审计用同一份
	if got := s.eng.Config().LoginBruteWordlist("passwords"); got != want {
		t.Fatalf("引擎快照未拿到自定义字典：%q", got)
	}
	// 用户名字典不受影响（仍是内置）
	if got := cfg.LoginBruteWordlist("users"); !strings.HasSuffix(got, filepath.Join("wordlists", "weak_users.txt")) ||
		strings.HasPrefix(got, cfg.Store.DataDir) {
		t.Fatalf("用户名字典应仍为内置词表：%q", got)
	}

	// 清除自定义 → 回退内置
	req, _ := http.NewRequest(http.MethodDelete, api.URL+"/api/loginbrute/wordlist?kind=passwords", nil)
	dresp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer dresp.Body.Close()
	if dresp.StatusCode != 200 {
		t.Fatalf("清除自定义字典应 200，实际 %d", dresp.StatusCode)
	}
	if got := s.cfgSnap().LoginBruteWordlist("passwords"); got != cfg.Active.WordlistDir+string(filepath.Separator)+"weak_passwords.txt" {
		t.Fatalf("清除后应回退内置词表：%q", got)
	}
	if _, err := os.Stat(want); !os.IsNotExist(err) {
		t.Errorf("清除后数据目录里的自定义字典应被删除: %v", err)
	}
}

func TestLoginBruteWordlistUploadRejectsBadInput(t *testing.T) {
	_, api := newServer(t)
	if code, _ := uploadWordlist(t, api.URL, "magic", "x.txt", "a\n"); code != 400 {
		t.Errorf("非法 kind 应 400，实际 %d", code)
	}
	if code, _ := uploadWordlist(t, api.URL, "users", "x.txt", "  \n\n"); code != 400 {
		t.Errorf("空字典应 400，实际 %d", code)
	}
	// 超 1MB
	big := strings.Repeat("word\n", (1<<20)/5+10)
	if code, _ := uploadWordlist(t, api.URL, "users", "x.txt", big); code != 400 {
		t.Errorf("超过 1MB 的字典应 400，实际 %d", code)
	}
	// GET 预览
	code, body := getJSON(t, api.URL+"/api/loginbrute/wordlist?kind=users")
	if code != 200 {
		t.Fatalf("GET 字典状态 = %d", code)
	}
	if _, ok := body["items"].([]any); !ok {
		t.Fatalf("预览应返回 items 数组：%v", body)
	}
}

// TestSettingsExposeHeadlessAndPortScan Issue #113 连带补齐：无头渲染开关与
// 网络层端口探测此前也只能手改 yml。
func TestSettingsExposeHeadlessAndPortScan(t *testing.T) {
	s, api := newServer(t)
	code, body := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	crawler, _ := body["crawler"].(map[string]any)
	if _, ok := crawler["headless"]; !ok {
		t.Fatalf("crawler 段缺 headless：%v", crawler)
	}
	if _, ok := crawler["headless_timeout_sec"]; !ok {
		t.Fatalf("crawler 段缺 headless_timeout_sec：%v", crawler)
	}
	netsec, _ := body["netsec"].(map[string]any)
	if _, ok := netsec["port_scan"]; !ok {
		t.Fatalf("响应缺 netsec.port_scan：%v", body)
	}

	// 保存 → 热生效 + 写回 yml
	var payload map[string]any
	if err := json.Unmarshal([]byte(settingsBody("")), &payload); err != nil {
		t.Fatal(err)
	}
	payload["crawler"].(map[string]any)["headless"] = true
	payload["crawler"].(map[string]any)["headless_timeout_sec"] = 35
	payload["netsec"] = map[string]any{"port_scan": true}
	b, _ := json.Marshal(payload)
	if code, resp := putJSONReq(t, api.URL+"/api/settings", string(b)); code != 200 {
		t.Fatalf("保存失败 %d: %v", code, resp)
	}
	cfg := s.cfgSnap()
	if !cfg.Crawler.Headless || cfg.Crawler.HeadlessTimeoutSec != 35 || !cfg.Netsec.PortScan {
		t.Fatalf("未热生效：headless=%v timeout=%d port_scan=%v",
			cfg.Crawler.Headless, cfg.Crawler.HeadlessTimeoutSec, cfg.Netsec.PortScan)
	}
	raw, _ := os.ReadFile(s.cfgPath)
	for _, want := range []string{"headless: true", "headless_timeout_sec: 35", "port_scan: true"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("yml 未写回 %q：\n%s", want, raw)
		}
	}

	// D-04 缺省不修改：老前端不提交这两个键时，已保存的值不能被抹掉
	legacy := settingsBody("") // 无 headless / netsec 段
	if code, resp := putJSONReq(t, api.URL+"/api/settings", legacy); code != 200 {
		t.Fatalf("旧前端保存失败 %d: %v", code, resp)
	}
	if !s.cfgSnap().Crawler.Headless || !s.cfgSnap().Netsec.PortScan {
		t.Fatal("缺省提交不得把已保存的 headless / port_scan 改回 false")
	}
}

func TestNormalizeWordlistKeepsOrderAndDedupes(t *testing.T) {
	items, truncated := normalizeWordlist("admin\n\nroot\nadmin\n zzz \n", 10)
	if truncated {
		t.Errorf("未超限不应标记截断")
	}
	if len(items) != 3 || items[0] != "admin" || items[1] != "root" || items[2] != "zzz" {
		t.Fatalf("归一结果不符：%v", items)
	}
	items, truncated = normalizeWordlist("a\nb\nc\n", 2)
	if !truncated || len(items) != 2 {
		t.Fatalf("超限应截断并标记：%v %v", items, truncated)
	}
}

// TestLoginBruteDefaultsRoundTripFromGet 设置页「GET → 原样回传」必须 200：
// 默认值一旦高出 validateLoginBrute 的范围，页面一保存就 400（高级设置白名单
// 那边踩过同一个坑）。新默认 5000/50/1000/50/20/100 都要能原样回传。
func TestLoginBruteDefaultsRoundTripFromGet(t *testing.T) {
	s, api := newServer(t)
	code, body := getJSON(t, api.URL+"/api/settings")
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	lb, ok := body["loginbrute"].(map[string]any)
	if !ok {
		t.Fatalf("响应缺 loginbrute 段：%v", body)
	}
	// 只挖 GET 回来的那一份（回传 settingsBody 的其它键不在这里测）。
	for _, k := range []string{"max_tries", "max_users", "max_passwords", "interval_ms",
		"max_per_user", "max_consecutive_fails", "captcha_ocr_url", "captcha_type", "captcha_replay"} {
		if _, exist := lb[k]; !exist {
			t.Fatalf("loginbrute 段缺 %s，页面无法回填：%v", k, lb)
		}
	}
	if code, resp := putJSONReq(t, api.URL+"/api/settings", lbSettingsBody(t, lb)); code != 200 {
		t.Fatalf("GET 到的 loginbrute 段原样回传应 200，实际 %d: %v", code, resp)
	}
	cfg := s.cfgSnap()
	if cfg.LoginBrute.MaxTries != 5000 || cfg.LoginBrute.MaxPerUser != 20 ||
		cfg.LoginBrute.MaxConsecutiveFails != 1000 {
		t.Fatalf("原样回传后默认值被改动：%+v", cfg.LoginBrute)
	}
}
