package server

// 图接口在「后端不提供图」时的降级回归（ISSUE #103 复审追加）。
//
// 缺陷：hGraph / hGraphChain / hGraphPaths / hProofPlan 只看 GraphWithStatus
// 的 "absent"/"corrupt" 两个分支，其余状态直接解引用返回的图指针。SQL 后端
// 固定返回 (nil, "unsupported") → 直接 nil 解引用 panic（net/http 按连接
// recover，该请求连接被重置）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/engine"
)

// newSQLiteTestServer 构造一个用 SQLite 历史后端的服务（driver 编译在
// 主模块内，无需外部依赖）。
func newSQLiteTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	t.Chdir("../..")
	cfg := config.Default()
	cfg.Scan.Resolve = false
	cfg.Scan.RateIntervalMS = 0
	cfg.Store.DataDir = t.TempDir()
	cfg.Store.Driver = "sqlite"
	cfg.Store.DSN = "file:" + filepath.Join(t.TempDir(), "hist.db") + "?_pragma=busy_timeout(5000)"
	s, err := New(cfg, filepath.Join(t.TempDir(), "cfg.yml"))
	if err != nil {
		t.Fatalf("New(sqlite): %v", err)
	}
	api := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		api.Close()
		// 测试结束前关掉底层 SQLite 连接，否则 Windows 上 TempDir 清理会报文件被占用。
		if a, ok := s.st.(*sqlScanStore); ok {
			if c, ok := a.db.DB().(interface{ Close() error }); ok {
				_ = c.Close()
			}
		}
	})
	return s, api
}

// TestGraphEndpointsUnsupportedBackendNoPanic SQL 后端下四个图端点必须
// 给出明确错误响应，绝不能 panic 炸连接。
func TestGraphEndpointsUnsupportedBackendNoPanic(t *testing.T) {
	s, api := newSQLiteTestServer(t)
	id := s.st.Save(&engine.Result{
		URL: "https://sql-backend.example", Host: "sql-backend.example",
		Status: 200, ScannedAt: "2026-01-01 00:00:00",
	}, nil)
	if id <= 0 {
		t.Fatal("SQL 后端保存失败")
	}
	paths := []string{
		"/api/graph/" + itoa64(id),
		"/api/graph/" + itoa64(id) + "/chain",
		"/api/graph/paths?scan_id=" + itoa64(id),
	}
	for _, p := range paths {
		resp, err := http.Get(api.URL + p)
		if err != nil {
			t.Fatalf("%s 请求被重置（handler panic）：%v", p, err)
		}
		body := readAllBody(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("%s 应 501（后端不支持图），实际 %d：%s", p, resp.StatusCode, body)
		}
		if !strings.Contains(body, "不支持") {
			t.Fatalf("%s 错误文案应说明能力边界：%s", p, body)
		}
	}
}

// TestProofPlanUnsupportedBackendNoPanic 证明链规划同样不能解引用 nil 图。
func TestProofPlanUnsupportedBackendNoPanic(t *testing.T) {
	s, api := newSQLiteTestServer(t)
	id := s.st.Save(&engine.Result{
		URL: "https://sql-proof.example", Host: "sql-proof.example",
		Status: 200, ScannedAt: "2026-01-01 00:00:00",
	}, nil)
	if id <= 0 {
		t.Fatal("SQL 后端保存失败")
	}
	_, created := postJSON(t, api.URL+"/api/proof/goals",
		`{"target":"sql-proof.example","level":"reach"}`)
	goal, _ := created["goal"].(map[string]any)
	gid, _ := goal["id"].(string)
	resp, err := http.Post(api.URL+"/api/proof/plan", "application/json",
		strings.NewReader(`{"goal_id":"`+gid+`","scan_id":`+itoa64(id)+`}`))
	if err != nil {
		t.Fatalf("请求被重置（handler panic）：%v", err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("应 501，实际 %d：%v", resp.StatusCode, m)
	}
}

func readAllBody(resp *http.Response) string {
	b := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	for {
		n, err := resp.Body.Read(tmp)
		b = append(b, tmp[:n]...)
		if err != nil {
			break
		}
	}
	return string(b)
}
