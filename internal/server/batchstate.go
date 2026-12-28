package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cnb.cool/feng-qiao/sitelens/internal/store"
)

// batchStateItem 单条目标的持久化状态（断点续跑用）。
type batchStateItem struct {
	URL       string `json:"url"`
	Level     string `json:"level,omitempty"`
	Status    string `json:"status"` // queued|running|done|failed|skipped
	Attempts  int    `json:"attempts,omitempty"`
	Findings  int    `json:"findings,omitempty"`
	Techs     int    `json:"techs,omitempty"`
	ElapsedMS int64  `json:"elapsed_ms,omitempty"`
	Error     string `json:"error,omitempty"`
}

// batchState 一个批量任务的可恢复状态（落盘到 <dataDir>/batches/<job>.json）。
type batchState struct {
	JobID     string           `json:"job_id"`
	CreatedAt string           `json:"created_at"`
	UpdatedAt string           `json:"updated_at"`
	Finished  bool             `json:"finished"`
	Cancelled bool             `json:"cancelled"`
	Items     []batchStateItem `json:"items"`
	// Tenant（BL-5）：批量任务归属租户；空 = legacy/单机（认证关闭）。
	Tenant string `json:"tenant,omitempty"`
}

// batchStateDir 批量状态目录（与 history.json 同级的 batches/）。
func (s *Server) batchStateDir() string {
	cfg := s.cfgSnap() // A-09：读配置快照（一次请求/操作内一致）
	return filepath.Join(cfg.Store.DataDir, "batches")
}

// validBatchID 批量任务 ID 只允许 [A-Za-z0-9_-]：ID 来自 URL 路径参数
// （/api/batch/{id}/resume），不校验时 "..%2F.." 可越出 batches 目录读写/删除
// 任意 .json 文件。
func validBatchID(jobID string) bool {
	if jobID == "" || len(jobID) > 128 {
		return false
	}
	for i := 0; i < len(jobID); i++ {
		c := jobID[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// batchStatePath 状态文件路径；jobID 非法（含路径分隔符/.. 等）返回空串。
func (s *Server) batchStatePath(jobID string) string {
	if !validBatchID(jobID) {
		return ""
	}
	return filepath.Join(s.batchStateDir(), jobID+".json")
}

// saveBatchState 原子写状态文件（临时文件 + rename；Windows 目标存在时先删）。
func (s *Server) saveBatchState(st *batchState) error {
	if st == nil || st.JobID == "" {
		return nil
	}
	dir := s.batchStateDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	st.UpdatedAt = time.Now().Format(time.RFC3339)
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, st.JobID+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	dst := s.batchStatePath(st.JobID)
	if dst == "" {
		return fmt.Errorf("批量任务 ID 非法")
	}
	_ = os.Remove(dst) // Windows rename 不覆盖已存在文件
	return os.Rename(tmpName, dst)
}

// loadBatchState 读取状态文件；不存在/损坏返回 nil。
func (s *Server) loadBatchState(jobID string) *batchState {
	p := s.batchStatePath(jobID)
	if p == "" {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var st batchState
	if json.Unmarshal(data, &st) != nil || st.JobID == "" {
		return nil
	}
	return &st
}

// deleteBatchState 删除状态文件（完成/放弃后）。
func (s *Server) deleteBatchState(jobID string) {
	if p := s.batchStatePath(jobID); p != "" {
		_ = os.Remove(p)
	}
}

// listBatchStates 列出未完成（可续跑）的批量状态（legacy：不过滤租户）。
func (s *Server) listBatchStates() []*batchState { return s.listBatchStatesForTenant("") }

// listBatchStatesForTenant 同 listBatchStates，但只返回归属该租户的状态（BL-5）：
// 批量状态含目标 URL 与失败原因，不能跨租户列出。
func (s *Server) listBatchStatesForTenant(tenant string) []*batchState {
	entries, err := os.ReadDir(s.batchStateDir())
	if err != nil {
		return nil
	}
	now := time.Now()
	tenant = strings.TrimSpace(tenant)
	var out []*batchState
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		jobID := strings.TrimSuffix(name, ".json")
		st := s.loadBatchState(jobID)
		if st == nil {
			continue
		}
		if tenant != "" && strings.TrimSpace(st.Tenant) != tenant {
			continue
		}
		if st.Finished {
			s.deleteBatchState(jobID)
			continue
		}
		if ts, err := time.Parse(time.RFC3339, st.UpdatedAt); err == nil && now.Sub(ts) > 7*24*time.Hour {
			s.deleteBatchState(jobID)
			continue
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	return out
}

// pendingBatchItems 断点续跑选择：未完成的目标（done 跳过；failed 默认重试）。
func pendingBatchItems(st *batchState, retryFailed bool) []batchItem {
	if st == nil {
		return nil
	}
	var out []batchItem
	for _, it := range st.Items {
		switch it.Status {
		case "done":
			continue
		case "failed":
			if !retryFailed {
				continue
			}
		}
		if strings.TrimSpace(it.URL) == "" {
			continue
		}
		out = append(out, batchItem{URL: it.URL, Level: it.Level})
	}
	return out
}

// newBatchState 由目标列表构造初始状态。
func newBatchState(jobID string, items []batchItem) *batchState {
	st := &batchState{JobID: jobID, CreatedAt: time.Now().Format(time.RFC3339)}
	st.Items = make([]batchStateItem, len(items))
	for i, it := range items {
		st.Items[i] = batchStateItem{URL: it.URL, Level: it.Level, Status: "queued"}
	}
	return st
}

// hBatchJobs 列出可断点续跑的批量任务（未完成状态文件）。
func (s *Server) hBatchJobs(w http.ResponseWriter, r *http.Request) {
	sts := s.listBatchStatesForTenant(tenantFromRequest(r))
	writeJSON(w, 200, map[string]any{"jobs": sts})
}

// hBatchResume 从状态文件续跑：done 跳过，failed 默认重试（?retry_failed=0 可关）。
// 旧状态文件删除，新任务只包含待续跑目标（已完成结果已在历史里）。
func (s *Server) hBatchResume(w http.ResponseWriter, r *http.Request) {
	oldID := r.PathValue("id")
	if !validBatchID(oldID) {
		writeJSON(w, 400, map[string]any{"error": "批量任务 ID 非法"})
		return
	}
	st := s.loadBatchState(oldID)
	if st == nil {
		writeJSON(w, 404, map[string]any{"error": "批量状态不存在或已完成"})
		return
	}
	// BL-5：租户归属必须在任何写入/删除之前判定——此前该检查排在
	// 「没有待续跑目标 → deleteBatchState」之后，跨租户调用可以删掉别人的状态文件。
	// 与 /api/history 的 BL-5 口径一致：token 模式下 legacy（空租户）状态
	// 同样不可见，只有归属本租户的状态才可续跑。
	tenant := tenantFromRequest(r)
	if tenant != "" && strings.TrimSpace(st.Tenant) != tenant {
		writeJSON(w, 404, map[string]any{"error": "批量状态不存在或已完成"})
		return
	}
	retryFailed := r.URL.Query().Get("retry_failed") != "0"
	items := pendingBatchItems(st, retryFailed)
	if len(items) == 0 {
		s.deleteBatchState(oldID)
		writeJSON(w, 400, map[string]any{"error": "没有待续跑目标"})
		return
	}
	if tenant == "" {
		tenant = st.Tenant
	}
	newJobID := newID()
	nst := newBatchState(newJobID, items)
	nst.Tenant = tenant
	if err := s.saveBatchState(nst); err != nil {
		writeJSON(w, 500, map[string]any{"error": "保存批量状态失败：" + err.Error()})
		return
	}
	s.deleteBatchState(oldID)
	urls := make([]string, len(items))
	for i, it := range items {
		urls[i] = it.URL
	}
	s.jobs.Create(newJobID, "batch", map[string]any{"urls": urls, "items": items, "resumed_from": oldID}, len(items))
	if tenant != "" {
		s.jobs.Update(newJobID, func(j *store.Job) { j.Tenant = tenant })
	}
	go s.runBatch(newJobID, items, nst)
	writeJSON(w, 200, map[string]any{"job_id": newJobID, "total": len(items), "resumed_from": oldID})
}
