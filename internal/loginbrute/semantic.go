// 登录响应语义判定（加厚命中判定）。
//
// 此前命中判定只有「不在登录页 + 偏离失败基线」这条启发式（isSuccess）：
// JSON 模式更是只认 200 + 偏离。启发式的两处弱点：
//   - 误报：失败响应体比基线多吐了个错误码/多了一行提示，尺寸偏差超 15%
//     就被判成「登录成功」；
//   - 漏报：JSON 登录接口成功/失败都返回 200，仅差一个字段（success 或
//     token），尺寸差异极小，偏离基线判不出来。
//
// 这里补一层「看响应语义」：
//   - JSON 字段：success/ok、error、code/status、token/access_token 等；
//   - Set-Cookie 变动：命中响应新增了失败基线没有的 Cookie 名（会话建立的
//     最直接信号）；
//   - 都没有时回退既有启发式 isSuccess（既有行为不变）。
//
// 语义明确判失败（success=false / error 非空 / code>=400 / 登录失败文案）
// 时**否决**命中——误报压下去；语义明确成功时直接采信。
package loginbrute

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// loginBaseline 失败基线的可比较形态（语义判定用）。
type loginBaseline struct {
	Status      int
	Size        int
	CookieNames map[string]bool
}

// newLoginBaseline 由失败基线的响应构造比较基准。
func newLoginBaseline(status int, body string, header http.Header) loginBaseline {
	return loginBaseline{Status: status, Size: len(body),
		CookieNames: headerCookieNames(header)}
}

// headerCookieNames Set-Cookie 头里的 Cookie 名集合（小写）。
func headerCookieNames(h http.Header) map[string]bool {
	out := map[string]bool{}
	if h == nil {
		return out
	}
	for _, raw := range h.Values("Set-Cookie") {
		if n := cookieNameOf(raw); n != "" {
			out[strings.ToLower(n)] = true
		}
	}
	return out
}

// cookieNameOf 单条 Set-Cookie 的 name（首个 name=value 段）。
func cookieNameOf(raw string) string {
	head := strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
	kv := strings.SplitN(head, "=", 2)
	if len(kv) != 2 {
		return ""
	}
	return strings.TrimSpace(kv[0])
}

// newCookieNames 命中响应新增的 Cookie 名（失败基线里没有的）。
func newCookieNames(h http.Header, base map[string]bool) []string {
	if h == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, raw := range h.Values("Set-Cookie") {
		n := cookieNameOf(raw)
		key := strings.ToLower(n)
		if n == "" || base[key] || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, n)
	}
	return out
}

// JSON 语义字段名（比较时统一小写）。
var (
	jsonSuccessKeys = []string{"success", "ok", "succeeded", "issuccess", "result"}
	jsonErrorKeys   = []string{"error", "err", "errmsg", "err_msg", "error_msg", "error_message", "failreason"}
	jsonTokenKeys   = []string{"token", "access_token", "accesstoken", "accesstoken", "refresh_token",
		"jwt", "id_token", "session_id", "sessionid", "session_token"}
	jsonCodeKeys  = []string{"code", "errcode", "err_no", "errno", "statuscode", "status_code"}
	jsonStateKeys = []string{"status", "state", "result_status"}
	jsonTextKeys  = []string{"msg", "message", "detail", "errmsg", "error_description", "info"}
)

// jsonSemanticVerdict 从 JSON 响应体读语义：+1 明确成功，-1 明确失败，0 无信号。
func jsonSemanticVerdict(body string) (int, string) {
	obj := parseJSONObject(body)
	if obj == nil {
		return 0, ""
	}
	// 1) 显式失败优先：success=false / error 非空 / code>=400 / 失败文案
	for _, k := range jsonSuccessKeys {
		v, ok := lookupFold(obj, k)
		if !ok {
			continue
		}
		switch tv := v.(type) {
		case bool:
			if !tv {
				return -1, k + "=false"
			}
		case float64:
			if tv == 0 {
				return -1, k + "=0"
			}
		case string:
			s := strings.ToLower(strings.TrimSpace(tv))
			if s == "false" || s == "0" || s == "no" || s == "fail" || s == "failed" {
				return -1, k + "=" + s
			}
		}
	}
	for _, k := range jsonErrorKeys {
		v, ok := lookupFold(obj, k)
		if !ok || emptyJSONVal(v) {
			continue
		}
		if s := strings.ToLower(strings.TrimSpace(jsonValText(v))); s != "" && s != "false" && s != "null" && s != "0" {
			return -1, k + " 非空"
		}
	}
	for _, k := range jsonCodeKeys {
		if v, ok := lookupFold(obj, k); ok {
			if n, isNum := jsonValInt(v); isNum && n >= 400 {
				return -1, k + "=" + strconv.Itoa(n)
			}
		}
	}
	for _, k := range jsonTextKeys {
		v, ok := lookupFold(obj, k)
		if !ok {
			continue
		}
		low := strings.ToLower(jsonValText(v))
		if anySubstr(low, classifyInvalidPasswordKeywords) || anySubstr(low, classifyInvalidUserKeywords) {
			return -1, k + " 含登录失败文案"
		}
	}
	// 2) 明确成功信号
	for _, k := range jsonSuccessKeys {
		v, ok := lookupFold(obj, k)
		if !ok {
			continue
		}
		switch tv := v.(type) {
		case bool:
			if tv {
				return 1, k + "=true"
			}
		case float64:
			if tv != 0 {
				return 1, k + "≠0"
			}
		case string:
			s := strings.ToLower(strings.TrimSpace(tv))
			if s == "true" || s == "1" || s == "ok" || s == "success" {
				return 1, k + "=" + s
			}
		}
	}
	for _, k := range jsonTokenKeys {
		v, ok := lookupFold(obj, k)
		if !ok {
			continue
		}
		if s := strings.TrimSpace(jsonValText(v)); len(s) >= 4 && s != "null" {
			return 1, k + " 非空（会话凭证）"
		}
	}
	for _, k := range jsonCodeKeys {
		if v, ok := lookupFold(obj, k); ok {
			if n, isNum := jsonValInt(v); isNum && (n == 0 || n == 200) {
				return 1, k + "=" + strconv.Itoa(n)
			}
		}
	}
	for _, k := range jsonStateKeys {
		v, ok := lookupFold(obj, k)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(jsonValText(v))) {
		case "ok", "success", "succeeded", "true", "pass", "passed":
			return 1, k + "=" + jsonValText(v)
		}
	}
	return 0, ""
}

// parseJSONObject 解析 JSON 对象（数组取首个对象元素）；非 JSON 返回 nil。
func parseJSONObject(body string) map[string]any {
	s := strings.TrimSpace(body)
	if s == "" {
		return nil
	}
	if s[0] == '{' {
		var obj map[string]any
		if json.Unmarshal([]byte(s), &obj) == nil {
			return obj
		}
		return nil
	}
	if s[0] == '[' {
		var arr []map[string]any
		if json.Unmarshal([]byte(s), &arr) == nil && len(arr) > 0 {
			return arr[0]
		}
	}
	return nil
}

// lookupFold 大小写不敏感取键（JSON 键命名风格各异：success/Success/isSuccess）。
func lookupFold(obj map[string]any, key string) (any, bool) {
	for k, v := range obj {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// emptyJSONVal 值是否「空」（nil / 空串 / false / 空对象）。
func emptyJSONVal(v any) bool {
	switch tv := v.(type) {
	case nil:
		return true
	case string:
		s := strings.TrimSpace(tv)
		return s == "" || s == "false" || s == "null"
	case bool:
		return !tv
	case map[string]any:
		return len(tv) == 0
	case []any:
		return len(tv) == 0
	}
	return false
}

// jsonValText 值转文本（数值/布尔也转，便于关键字判定）。
func jsonValText(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case bool:
		if tv {
			return "true"
		}
		return "false"
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case nil:
		return ""
	}
	return ""
}

// jsonValInt 值转整数（数值或数字串）。
func jsonValInt(v any) (int, bool) {
	switch tv := v.(type) {
	case float64:
		return int(tv), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(tv))
		return n, err == nil
	}
	return 0, false
}

// judgeLoginSuccess 命中判定（语义优先，启发式兜底）。
// 返回 (是否命中, 命中/否决依据)。
//
// 否决条件：4xx/5xx/网络错误；响应仍是登录页（含密码框）；JSON 语义明确失败。
// 采信条件：JSON 语义明确成功；命中响应新增会话 Cookie；回退 isSuccess 启发式。
func judgeLoginSuccess(status int, body string, header http.Header, base loginBaseline) (bool, string) {
	if status == 0 || status >= 400 {
		return false, ""
	}
	low := strings.ToLower(body)
	if strings.Contains(low, `type="password"`) || strings.Contains(low, "type='password'") {
		return false, "响应仍是登录页（含密码框）"
	}
	if v, why := jsonSemanticVerdict(body); v < 0 {
		return false, "响应语义为失败（" + why + "）"
	} else if v > 0 {
		return true, "响应语义为成功（" + why + "）"
	}
	if names := newCookieNames(header, base.CookieNames); len(names) > 0 {
		return true, "登录后新增会话 Cookie（" + strings.Join(names, "、") + "）"
	}
	if isSuccess(status, body, base.Status, base.Size) {
		if status == 302 || status == 303 || status == 307 || status == 308 {
			return true, "登录后重定向（HTTP " + strconv.Itoa(status) + "）"
		}
		return true, "响应偏离失败基线"
	}
	return false, ""
}

// judgeJSONSuccess JSON 模式的命中判定（语义优先，启发式兜底）。
// 调用方已保证「状态 200 且响应偏离失败基线」这一前提；这里只做语义裁决：
// 语义明确失败 → 否决；语义明确成功 / 新增会话 Cookie → 采信；无信号 → 采信（既有行为）。
func judgeJSONSuccess(body string, header http.Header, base loginBaseline) (bool, string) {
	if v, why := jsonSemanticVerdict(body); v < 0 {
		return false, ""
	} else if v > 0 {
		return true, "响应语义为成功（" + why + "）"
	}
	if names := newCookieNames(header, base.CookieNames); len(names) > 0 {
		return true, "登录后新增会话 Cookie（" + strings.Join(names, "、") + "）"
	}
	return true, "响应偏离失败基线"
}

// LooksLikeLoginPath 跳转目标是否仍指向登录页（登录后复扫的「需认证」判定复用）。
func LooksLikeLoginPath(u string) bool { return isLoginPath(strings.ToLower(u)) }
