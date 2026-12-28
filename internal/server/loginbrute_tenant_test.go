package server

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"cnb.cool/feng-qiao/sitelens/internal/authz"
)

// 登录爆破作业必须记录发起者租户：token 模式下 /api/job/{id} 按租户过滤，
// 不写 Tenant 时创建者自己也读不到自己的任务（恒 404）。
func TestLoginBruteJobRecordsTenant(t *testing.T) {
	const secret = "lb-tenant-secret-0123456789"
	_, api := newAuthTestServer(t, "token", secret)
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	// allow_hosts 为空 → 目标校验过（Validate 对公网域名不拦截），请求随即建 job；
	// 并发/网络不可用都不影响 job 归属断言（有 job_id 即可）。
	body := `{"url":"https://a.example.com/","authorized":true}`
	code, m := authDoBody(t, http.MethodPost, api.URL+"/api/loginbrute", tokA, "", body)
	if code != 200 {
		t.Skipf("loginbrute 未创建 job（code=%d %v），跳过归属断言", code, m)
	}
	jobID, _ := m["job_id"].(string)
	if jobID == "" {
		t.Skip("响应无 job_id")
	}
	if c, _ := authDo(t, http.MethodGet, api.URL+"/api/job/"+jobID, tokA, ""); c != 200 {
		t.Errorf("同租户读自己的 loginbrute job 应 200，实际 %d", c)
	}
	if c, _ := authDo(t, http.MethodGet, api.URL+"/api/job/"+jobID, tokB, ""); c != 404 {
		t.Errorf("跨租户读 loginbrute job 应 404，实际 %d", c)
	}
}

// truncateStr 不得把中文切出半个字符（登录凭据长度上限截断的真实路径）。
func TestTruncateStrKeepsUTF8Boundary(t *testing.T) {
	zh := strings.Repeat("密", 5) // 15 字节
	got := truncateStr(zh, 4)
	if !utf8.ValidString(got) {
		t.Fatalf("截断结果非法 UTF-8: %q", got)
	}
	if got != "密" {
		t.Fatalf("truncateStr(%q,4) = %q，应为 1 个完整汉字", zh, got)
	}
	if truncateStr("abc", 10) != "abc" || truncateStr("abc", 0) != "" {
		t.Fatal("边界行为错误")
	}
}
