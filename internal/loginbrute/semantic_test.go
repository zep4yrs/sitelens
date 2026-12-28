// 登录响应语义判定回归：JSON 字段 / Set-Cookie 变动 / 语义否决。
package loginbrute

import (
	"net/http"
	"strings"
	"testing"
)

// TestJSONSemanticVerdict JSON 语义字段判定。
func TestJSONSemanticVerdict(t *testing.T) {
	cases := []struct {
		body string
		want int
	}{
		{`{"success":true,"token":"abc"}`, 1},
		{`{"success":false,"msg":"invalid credentials"}`, -1},
		{`{"ok":1}`, 1},
		{`{"ok":0}`, -1},
		{`{"error":"bad credentials"}`, -1},
		{`{"error":""}`, 0},
		{`{"code":401,"msg":"unauth"}`, -1},
		{`{"code":0,"data":{}}`, 1},
		{`{"status":"success"}`, 1},
		{`{"status":"fail"}`, 0},
		{`{"msg":"用户名或密码错误"}`, -1},
		{`{"token":"eyJhbGciOi..."}`, 1},
		{`<html>not json</html>`, 0},
		{``, 0},
	}
	for _, c := range cases {
		got, _ := jsonSemanticVerdict(c.body)
		if got != c.want {
			t.Errorf("jsonSemanticVerdict(%q) = %d，期望 %d", c.body, got, c.want)
		}
	}
}

// TestJudgeLoginSuccessSemanticRejectsFalsePositive 失败响应比基线大但语义
// 明确失败（success=false / error 非空）→ 否决命中（压误报）。
func TestJudgeLoginSuccessSemanticRejectsFalsePositive(t *testing.T) {
	base := newLoginBaseline(200, `{"success":false,"msg":"bad"}`, nil)
	// 比基线多出 200 字节的错误详情，尺寸差分会被判「偏离基线」
	body := `{"success":false,"msg":"bad password","detail":"` + strings.Repeat("x", 200) + `"}`
	if ok, _ := judgeLoginSuccess(200, body, nil, base); ok {
		t.Fatal("语义明确失败应否决命中")
	}
}

// TestJudgeLoginSuccessSemanticAcceptsSmallDiff 成功响应与基线尺寸几乎一致，
// 但 semantic 明确成功（success=true + token）→ 采信（压漏报）。
func TestJudgeLoginSuccessSemanticAcceptsSmallDiff(t *testing.T) {
	base := newLoginBaseline(200, `{"success":false,"msg":"bad"}`, nil)
	body := `{"success":true,"msg":"ok","token":"abc"}`
	ok, why := judgeLoginSuccess(200, body, nil, base)
	if !ok || !strings.Contains(why, "语义为成功") {
		t.Fatalf("语义明确成功应命中：ok=%v why=%q", ok, why)
	}
}

// TestJudgeLoginSuccessNewSessionCookie 新增会话 Cookie 也是命中信号。
func TestJudgeLoginSuccessNewSessionCookie(t *testing.T) {
	baseH := http.Header{}
	baseH.Add("Set-Cookie", "csrf=x; Path=/")
	base := newLoginBaseline(200, "fail page", baseH)
	h := http.Header{}
	h.Add("Set-Cookie", "csrf=y; Path=/")
	h.Add("Set-Cookie", "SESSION=s1; Path=/; HttpOnly")
	ok, why := judgeLoginSuccess(200, "login ok", h, base)
	if !ok || !strings.Contains(why, "SESSION") {
		t.Fatalf("新增会话 Cookie 应命中：ok=%v why=%q", ok, why)
	}
	// 只是同一 Cookie 换了值：不算新增（回退启发式）
	base2 := newLoginBaseline(200, strings.Repeat("a", 1000), h)
	ok2, _ := judgeLoginSuccess(200, strings.Repeat("a", 1000), h, base2)
	if ok2 {
		t.Fatal("Cookie 名没新增且响应与基线一致时不应命中")
	}
}

// TestJSONBruteSemanticHit JSON 模式：成功/失败都 200，仅字段不同也要判出命中。
func TestJSONBruteSemanticHit(t *testing.T) {
	p := &semanticJSONPoster{}
	hits, err := JSONBrute(p, Options{
		PageURL:      "https://x.com/api/login",
		JSONEndpoint: "https://x.com/api/login",
		JSONTemplate: `{"username":"{user}","password":"{pass}"}`,
		Users:        []string{"admin"},
		Passwords:    []string{"letmein"},
		MaxTries:     10,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("JSON 语义成功应命中：%+v", hits)
	}
	if !strings.Contains(hits[0].Evidence, "语义为成功") {
		t.Fatalf("证据应带语义判定依据：%q", hits[0].Evidence)
	}
}

// semanticJSONPoster 成功/失败都返回 200，只差 success 字段。
type semanticJSONPoster struct{}

func (s *semanticJSONPoster) GetSmall(string) (int, string, error) {
	return 200, `<html>login</html>`, nil
}

func (s *semanticJSONPoster) PostForm(string, map[string]string) (int, string, error) {
	return 200, "", nil
}

func (s *semanticJSONPoster) PostJSON(_ string, body string) (int, string, error) {
	if strings.Contains(body, "letmein") {
		return 200, `{"success":true,"token":"t-123"}`, nil
	}
	return 200, `{"success":false,"msg":"bad"}`, nil
}
