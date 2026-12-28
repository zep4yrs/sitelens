// Package authn 登录流认证：用配置的凭证对登录端点做一次表单提交，
// 捕获会话 Cookie 供整次扫描复用（认证态爬虫/DAST/目录探测共用）。
// 凭证只从配置读取，不写日志、不落证据。
package authn

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/htmlx"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// FormSig 登录表单签名（调用方从各自 HTML 解析类型映射，authn 不耦合解析器）。
type FormSig struct {
	Action      string
	HasPassword bool
	Inputs      []InputSig
}

// InputSig 表单输入字段签名。
type InputSig struct{ Name, Type, Value string }

// Login 执行一次登录流：POST user_field/pass_field → 校验成功标记 →
// 提取会话 Cookie。返回 (cookie, 是否成功, 说明)。
// 判定优先级：HTTP 客户端已带会话（Set-Cookie 捕获成功）或响应含成功标记。
func Login(client *httpx.Client, cfg config.AuthConfig) (string, bool, string) {
	if cfg.LoginURL == "" {
		return "", false, "未配置 login_url"
	}
	if cfg.UserField == "" {
		cfg.UserField = "username"
	}
	if cfg.PassField == "" {
		cfg.PassField = "password"
	}
	client.SetTimeout(15 * time.Second)
	var pageCookie string
	formMsg := ""
	// 先读取登录页，保留隐藏 CSRF 字段和页面建立的会话 Cookie；
	// 许多本地靶场需要这两项，直接向 URL POST 用户名/密码会被登录框拒绝。
	if page, err := client.GetFollow(cfg.LoginURL); err == nil && page != nil {
		pageCookie = captureSetCookie(page)
		if pageCookie != "" {
			client.SetCookie(pageCookie)
		}
		formPageURL := page.FinalURL
		if formPageURL == "" {
			formPageURL = cfg.LoginURL
		}
		if sameOriginURL(cfg.LoginURL, formPageURL) {
			for _, form := range htmlx.Parse(page.Body).Forms {
				if !form.HasPassword {
					continue
				}
				inputs := make([]InputSig, 0, len(form.Inputs))
				for _, in := range form.Inputs {
					inputs = append(inputs, InputSig{Name: in.Name, Type: in.Type, Value: in.Value})
				}
				cookie, ok, msg := LoginForm(client, form.Action, formPageURL, inputs, cfg)
				if ok {
					return mergeCookies(pageCookie, cookie), true, msg
				}
				formMsg = msg
			}
		}
	}
	resp, err := client.PostForm(cfg.LoginURL, map[string]string{
		cfg.UserField: cfg.Username,
		cfg.PassField: cfg.Password,
	})
	if err != nil {
		if formMsg != "" {
			return "", false, "表单登录失败（" + formMsg + "）：" + err.Error()
		}
		return "", false, "登录请求失败: " + err.Error()
	}
	if resp == nil {
		return "", false, "登录响应为空"
	}
	responseCookie := captureSetCookie(resp)
	cookie := mergeCookies(pageCookie, responseCookie)
	marker := strings.TrimSpace(cfg.SuccessMarker)
	if marker != "" {
		if strings.Contains(resp.Body, marker) {
			return cookie, true, "成功标记命中"
		}
		return "", false, fmt.Sprintf("成功标记未命中（HTTP %d）", resp.Status)
	}
	if loginRedirectedAway(resp, cfg.LoginURL) {
		return cookie, true, "登录后收到站内跳转"
	}
	if resp.Status < 200 || resp.Status >= 400 {
		return "", false, fmt.Sprintf("登录端点返回 HTTP %d", resp.Status)
	}
	if htmlx.Parse(resp.Body).HasPassword {
		return "", false, fmt.Sprintf("登录响应仍显示密码表单（HTTP %d）", resp.Status)
	}
	if responseCookie != "" {
		return cookie, true, "Set-Cookie 捕获"
	}
	if pageCookie != "" {
		return pageCookie, true, "登录响应已离开密码表单"
	}
	if formMsg != "" {
		return "", false, "未确认登录成功（" + formMsg + "; " + fmt.Sprintf("HTTP %d，无 Cookie 且成功标记未命中）", resp.Status)
	}
	return "", false, fmt.Sprintf("未确认登录成功（HTTP %d，无 Cookie 且成功标记未命中）", resp.Status)
}

// captureSetCookie 从响应提取会话 Cookie（k=v 对，去掉属性位）。
//
// httpx 把 Set-Cookie 从 Headers 里摘出、逐条放进 SetCookies（多 Cookie 场景
// 一条头一行）；只读 Headers 会永远拿到空串 → 登录成功后会话 Cookie 丢失。
func captureSetCookie(resp *httpx.Response) string {
	if resp == nil {
		return ""
	}
	raws := resp.SetCookies
	if len(raws) == 0 {
		// 兼容仅填 Headers 的响应（旧构造/测试桩）
		if h := strings.TrimSpace(resp.Header("Set-Cookie")); h != "" {
			raws = strings.Split(h, "\n")
		}
	}
	order := make([]string, 0, len(raws))
	values := map[string]string{}
	for _, raw := range raws {
		// 单条 Set-Cookie 只有首段是 name=value，其余是 Path/Expires 等属性位
		head := strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
		kv := strings.SplitN(head, "=", 2)
		if len(kv) != 2 {
			continue
		}
		name := strings.TrimSpace(kv[0])
		if name == "" {
			continue
		}
		key := strings.ToLower(name)
		if _, ok := values[key]; !ok {
			order = append(order, name)
		}
		values[key] = strings.TrimSpace(kv[1])
	}
	pairs := make([]string, 0, len(order))
	for _, name := range order {
		pairs = append(pairs, name+"="+values[strings.ToLower(name)])
	}
	return strings.Join(pairs, "; ")
}

func mergeCookies(existing, updated string) string {
	values := map[string]string{}
	order := []string{}
	for _, raw := range []string{existing, updated} {
		for _, pair := range strings.Split(raw, ";") {
			pair = strings.TrimSpace(pair)
			parts := strings.SplitN(pair, "=", 2)
			if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" {
				continue
			}
			name := strings.TrimSpace(parts[0])
			if _, ok := values[name]; !ok {
				order = append(order, name)
			}
			values[name] = strings.TrimSpace(parts[1])
		}
	}
	out := make([]string, 0, len(order))
	for _, name := range order {
		out = append(out, name+"="+values[name])
	}
	return strings.Join(out, "; ")
}

func loginRedirectedAway(resp *httpx.Response, pageURL string) bool {
	if resp == nil || resp.Status < 300 || resp.Status >= 400 {
		return false
	}
	location := strings.TrimSpace(resp.Header("Location"))
	if location == "" {
		return false
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return false
	}
	ref, err := url.Parse(location)
	if err != nil {
		return false
	}
	resolved := base.ResolveReference(ref)
	if !sameOriginURL(pageURL, resolved.String()) {
		return false
	}
	return resolved.EscapedPath() != base.EscapedPath()
}

// AutoDetect 自动发现登录表单并登录：在已爬取页面解析出的表单里找
// 含 password 输入框的表单，按字段名语义填入凭证后提交。
// 会话失败判定与 Login 一致（Set-Cookie 捕获或成功标记）。
func AutoDetect(client *httpx.Client, forms []FormSig, pageURL string,
	cfg config.AuthConfig) (string, bool, string) {
	if cfg.Username == "" || cfg.Password == "" {
		return "", false, "未配置凭证（auth.username/password）"
	}
	for _, f := range forms {
		if !f.HasPassword {
			continue
		}
		return LoginForm(client, f.Action, pageURL, f.Inputs, cfg)
	}
	return "", false, "页面中未发现登录表单"
}

// LoginForm 对单个表单提交凭证：字段按名/类型语义分配
// （password 型或含 pass → 密码；含 user/email/login/account → 用户名；
// hidden 保留原值）。字段名无法辨认的非关键输入留空。
func LoginForm(client *httpx.Client, action, pageURL string, inputs []InputSig,
	cfg config.AuthConfig) (string, bool, string) {
	postURL := pageURL
	if action != "" {
		base, err := url.Parse(pageURL)
		ref, rerr := url.Parse(action)
		if err != nil || rerr != nil {
			return "", false, "表单 action 解析失败"
		}
		resolved := base.ResolveReference(ref)
		if !sameOriginURL(pageURL, resolved.String()) {
			return "", false, "表单 action 跨域，已阻止发送凭据"
		}
		postURL = resolved.String()
	}
	data := map[string]string{}
	userSet, passSet := false, false
	for _, in := range inputs {
		if in.Name == "" || in.Type == "submit" || in.Type == "button" || in.Type == "image" {
			continue
		}
		low := strings.ToLower(in.Name)
		switch {
		case in.Type == "password" || strings.Contains(low, "pass") ||
			(cfg.PassField != "" && in.Name == cfg.PassField):
			data[in.Name] = cfg.Password
			passSet = true
		case strings.Contains(low, "user") || strings.Contains(low, "email") ||
			strings.Contains(low, "login") || strings.Contains(low, "account") ||
			(cfg.UserField != "" && in.Name == cfg.UserField):
			data[in.Name] = cfg.Username
			userSet = true
		case in.Type == "hidden":
			data[in.Name] = in.Value
		default:
			data[in.Name] = in.Value
		}
	}
	if !passSet || !userSet {
		return "", false, "表单字段无法辨认用户名/密码输入"
	}
	client.SetTimeout(15 * time.Second)
	resp, err := client.PostForm(postURL, data)
	if err != nil || resp == nil {
		return "", false, "登录提交失败"
	}
	cookie := captureSetCookie(resp)
	marker := strings.TrimSpace(cfg.SuccessMarker)
	if marker != "" {
		if strings.Contains(resp.Body, marker) {
			return cookie, true, "成功标记命中"
		}
		return "", false, fmt.Sprintf("成功标记未命中（HTTP %d）", resp.Status)
	}
	if loginRedirectedAway(resp, postURL) {
		return cookie, true, "登录后收到站内跳转"
	}
	if resp.Status < 200 || resp.Status >= 400 {
		return "", false, fmt.Sprintf("登录端点返回 HTTP %d", resp.Status)
	}
	if htmlx.Parse(resp.Body).HasPassword {
		return "", false, fmt.Sprintf("登录响应仍显示密码表单（HTTP %d）", resp.Status)
	}
	if cookie != "" {
		return cookie, true, "Set-Cookie 捕获"
	}
	return "", true, "登录响应已离开密码表单"
}

func sameOriginURL(left, right string) bool {
	a, errA := url.Parse(strings.TrimSpace(left))
	b, errB := url.Parse(strings.TrimSpace(right))
	if errA != nil || errB != nil || a == nil || b == nil || a.User != nil || b.User != nil ||
		a.Hostname() == "" || b.Hostname() == "" {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}
