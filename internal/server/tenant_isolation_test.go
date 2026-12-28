package server

// 全仓复审（ISSUE #103）追加的跨租户/越权与鲁棒性回归。
//
// 每条都对应一个已实测可复现的缺陷：
//  1. batch 状态跨租户：/api/batch/jobs 无租户过滤；/api/batch/{id}/resume
//     的租户检查排在 deleteBatchState 之后，别租户能删掉状态文件；
//  2. 定时批量任务（schedules.json）完全没有租户字段：跨租户可读/可改/可删/可跑；
//  3. /api/proof/plan 的显式 scan_id 不做租户校验（别租户的图可直接被规划）；
//  4. RBAC 的 DELETE 动作此前与 POST 同为 write，operator 的 Deny
//     "scan:delete" 永远不生效 → operator 能删任意扫描记录。

import (
	"encoding/json"
	"net/http"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/authz"
	"cnb.cool/feng-qiao/sitelens/internal/engine"
	"cnb.cool/feng-qiao/sitelens/internal/intel"
	"cnb.cool/feng-qiao/sitelens/internal/model"
)

// engineResultWithVerified 造一条带可重建请求证据的扫描结果。
func engineResultWithVerified() *engine.Result {
	return &engine.Result{
		URL: "https://har.example/", Host: "har.example", Status: 200,
		ScannedAt:    "2026-01-02T03:04:05Z",
		Technologies: []engine.Tech{}, Vulnerabilities: []intel.Finding{},
		Verified: []map[string]any{{
			"check": "x", "url": "https://har.example/a",
			"request": "GET /a HTTP/1.1\r\nHost: har.example\r\nAuthorization: Bearer SECRET\r\n\r\n",
		}},
		Pages: []engine.PageInfo{},
	}
}

// TestBatchJobsFilteredByTenant 跨租户不得列出别人的批量状态。
func TestBatchJobsFilteredByTenant(t *testing.T) {
	const secret = "tenant-batch-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	st := newBatchState("jobA", []batchItem{{URL: "https://a-secret.example"}})
	st.Tenant = "tenant-a"
	if err := s.saveBatchState(st); err != nil {
		t.Fatal(err)
	}
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	_, bodyB := authDo(t, http.MethodGet, api.URL+"/api/batch/jobs", tokB, "")
	rawB, _ := json.Marshal(bodyB)
	if jobs, _ := bodyB["jobs"].([]any); len(jobs) != 0 {
		t.Fatalf("tenant-b 不应看到 tenant-a 的批量状态：%s", rawB)
	}
	_, bodyA := authDo(t, http.MethodGet, api.URL+"/api/batch/jobs", tokA, "")
	if jobs, _ := bodyA["jobs"].([]any); len(jobs) != 1 {
		t.Fatalf("tenant-a 应看到自己的批量状态：%v", bodyA)
	}
}

// TestBatchResumeCrossTenantKeepsState 跨租户续跑不得删除别人的状态文件。
func TestBatchResumeCrossTenantKeepsState(t *testing.T) {
	const secret = "tenant-resume-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	st := newBatchState("jobA", []batchItem{{URL: "https://a-secret.example"}})
	st.Tenant = "tenant-a"
	st.Items[0].Status = "done" // 无待续跑项：旧实现会在此分支直接删状态文件
	if err := s.saveBatchState(st); err != nil {
		t.Fatal(err)
	}
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")
	code, _ := authDo(t, http.MethodPost, api.URL+"/api/batch/jobA/resume", tokB, "")
	if code != 404 {
		t.Fatalf("跨租户续跑应 404，实际 %d", code)
	}
	if s.loadBatchState("jobA") == nil {
		t.Fatal("跨租户续跑不应删除 tenant-a 的批量状态文件")
	}
}

// TestSchedulesTenantIsolation 定时批量任务全程租户隔离（列表/改/删/手动执行）。
func TestSchedulesTenantIsolation(t *testing.T) {
	const secret = "tenant-sched-secret-0123456789"
	_, api := newAuthTestServer(t, "token", secret)
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	// tenant-a 建任务（请求体里塞 tenant 字段也不能改归属）
	code, created := authDoBody(t, http.MethodPost, api.URL+"/api/batch/schedules", tokA, "",
		`{"every_minutes":60,"enabled":false,"tenant":"tenant-b","entries":[{"url":"https://a-secret.example"}]}`)
	if code != 200 {
		t.Fatalf("创建定时任务失败 %d: %v", code, created)
	}
	sc, _ := created["schedule"].(map[string]any)
	id, _ := sc["id"].(string)
	if id == "" {
		t.Fatalf("缺 schedule id：%v", created)
	}
	if sc["tenant"] != "tenant-a" {
		t.Fatalf("定时任务归属应为请求租户 tenant-a：%v", sc["tenant"])
	}

	// tenant-b 列表看不到、改不动、删不掉、跑不了
	_, listB := authDo(t, http.MethodGet, api.URL+"/api/batch/schedules", tokB, "")
	if arr, _ := listB["schedules"].([]any); len(arr) != 0 {
		t.Fatalf("tenant-b 不应看到 tenant-a 的定时任务：%v", listB)
	}
	if code, _ := authDoBody(t, http.MethodPatch, api.URL+"/api/batch/schedules/"+id, tokB, "",
		`{"every_minutes":5}`); code != 404 {
		t.Fatalf("跨租户改定时任务应 404，实际 %d", code)
	}
	if code, _ := authDo(t, http.MethodDelete, api.URL+"/api/batch/schedules/"+id, tokB, ""); code != 404 {
		t.Fatalf("跨租户删定时任务应 404，实际 %d", code)
	}
	if code, _ := authDoBody(t, http.MethodPost, api.URL+"/api/batch/schedules/"+id+"/run", tokB, "", `{}`); code != 404 {
		t.Fatalf("跨租户执行定时任务应 404，实际 %d", code)
	}

	// tenant-a 自己能读到
	_, listA := authDo(t, http.MethodGet, api.URL+"/api/batch/schedules", tokA, "")
	if arr, _ := listA["schedules"].([]any); len(arr) != 1 {
		t.Fatalf("tenant-a 应看到自己的定时任务：%v", listA)
	}
}

// TestProofPlanRejectsCrossTenantScanID 显式 scan_id 必须归属当前租户。
func TestProofPlanRejectsCrossTenantScanID(t *testing.T) {
	const secret = "tenant-proof-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	res := wave3TenantResult("secret-a.example")
	res.Graph = &model.ScanGraph{
		Schema:      "scan-graph/v1",
		ChainNodes:  []model.ChainNode{{ID: "n1", Kind: "entry", RefID: "ep1"}},
		EntryPoints: []model.EntryPoint{{ID: "ep1", URL: "https://secret-a.example/admin"}},
	}
	id := s.st.SaveForTenant(res, nil, "tenant-a")
	if id <= 0 {
		t.Fatal("seed 记录失败")
	}
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")
	_, created := authDoBody(t, http.MethodPost, api.URL+"/api/proof/goals", tokB, "",
		`{"target":"secret-a.example","level":"reach"}`)
	goal, _ := created["goal"].(map[string]any)
	gid, _ := goal["id"].(string)
	code, body := authDoBody(t, http.MethodPost, api.URL+"/api/proof/plan", tokB, "",
		`{"goal_id":"`+gid+`","scan_id":`+itoa64(id)+`}`)
	if code != 404 {
		t.Fatalf("跨租户 scan_id 规划应 404，实际 %d: %v", code, body)
	}
}

// TestOperatorCannotDeleteHistory RBAC：operator 的 Deny scan:delete 必须生效。
func TestOperatorCannotDeleteHistory(t *testing.T) {
	const secret = "rbac-delete-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	id := s.st.SaveForTenant(wave3TenantResult("a.example"), nil, "tenant-a")
	op := issueAuthToken(t, secret, authz.RoleOperator, "tenant-a")
	admin := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")

	if code, _ := authDo(t, http.MethodDelete, api.URL+"/api/history/"+itoa64(id), op, ""); code != 403 {
		t.Fatalf("operator 删历史应 403（scan:delete 属 Deny），实际 %d", code)
	}
	if s.st.GetForTenant(id, "tenant-a") == nil {
		t.Fatal("operator 的删除请求不应真的删掉记录")
	}
	if code, _ := authDo(t, http.MethodDelete, api.URL+"/api/history/"+itoa64(id), admin, ""); code != 200 {
		t.Fatalf("admin 删历史应放行，实际 %d", code)
	}
}

// TestProofGoalsAndChainsTenantIsolation 证明链目标/链列表按租户隔离。
func TestProofGoalsAndChainsTenantIsolation(t *testing.T) {
	const secret = "tenant-proof-list-secret-0123456789"
	_, api := newAuthTestServer(t, "token", secret)
	tokA := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	tokB := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-b")

	code, created := authDoBody(t, http.MethodPost, api.URL+"/api/proof/goals", tokA, "",
		`{"target":"a-only.example","level":"reach"}`)
	if code != 201 {
		t.Fatalf("创建目标失败 %d: %v", code, created)
	}
	goal, _ := created["goal"].(map[string]any)
	gid, _ := goal["id"].(string)
	if goal["tenant"] != "tenant-a" {
		t.Fatalf("目标应记录请求租户：%v", goal["tenant"])
	}
	// tenant-b 看不到、也规划不了
	_, listB := authDo(t, http.MethodGet, api.URL+"/api/proof/goals", tokB, "")
	if n, _ := listB["count"].(float64); n != 0 {
		t.Fatalf("tenant-b 不应看到 tenant-a 的目标：%v", listB)
	}
	if code, _ := authDoBody(t, http.MethodPost, api.URL+"/api/proof/plan", tokB, "",
		`{"goal_id":"`+gid+`"}`); code != 404 {
		t.Fatalf("跨租户规划应 404，实际 %d", code)
	}
	// tenant-a 自己看得见
	_, listA := authDo(t, http.MethodGet, api.URL+"/api/proof/goals", tokA, "")
	if n, _ := listA["count"].(float64); n != 1 {
		t.Fatalf("tenant-a 应看到自己的目标：%v", listA)
	}
}

// TestExportHARRawRequiresAdmin ?raw=1 会把 Cookie/Authorization 原值写进
// 导出文件（文档口径「仅限本机审计」）。token 模式下 viewer 也有 report:read，
// 不设闸就能把会话凭据读走。判据与 V-11 同口径（admin 视角），none 模式不变。
func TestExportHARRawRequiresAdmin(t *testing.T) {
	const secret = "tenant-har-raw-secret-0123456789"
	s, api := newAuthTestServer(t, "token", secret)
	id := s.st.SaveForTenant(engineResultWithVerified(), nil, "tenant-a")
	viewer := issueAuthToken(t, secret, authz.RoleViewer, "tenant-a")
	admin := issueAuthToken(t, secret, authz.RoleAdmin, "tenant-a")
	if code, _ := authDo(t, http.MethodGet, api.URL+"/api/export/"+itoa64(id)+"?fmt=har&raw=1", viewer, ""); code != 403 {
		t.Fatalf("viewer + raw=1 应 403，实际 %d", code)
	}
	if code, body := authDo(t, http.MethodGet, api.URL+"/api/export/"+itoa64(id)+"?fmt=har&raw=1", admin, ""); code != 200 {
		t.Fatalf("admin + raw=1 应 200，实际 %d %v", code, body)
	}
	if code, _ := authDo(t, http.MethodGet, api.URL+"/api/export/"+itoa64(id)+"?fmt=har", viewer, ""); code != 200 {
		t.Fatalf("viewer 默认（脱敏）HAR 应 200，实际 %d", code)
	}
}
