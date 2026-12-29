// 设置页「登录爆破」配置项与字典文件管理。
//
// 在此之前 loginbrute.* 全部只能手改 .sitelens.yml：尝试上限、每账号字典
// 截取上限、验证码 OCR 地址、字典文件都没有 UI 入口，设置页「引擎配置」
// 里看不到这些键（Issue #113）。
//
// 字典文件为什么不直接写 data/wordlists：桌面端安装目录只读（Program
// Files），随包词表升级时由种子交付整体替换——用户上传的字典必须落在可写
// 数据目录（store.data_dir 下的 wordlists/），并用 loginbrute.users_file /
// passwords_file 指向它；清空自定义后回退 wordlist_dir 下的内置词表。
package server

import (
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

const (
	// maxWordlistBytes 上传字典体积硬上限（1MB）：纯文本词表，够用且可控。
	maxWordlistBytes = 1 << 20
	// maxWordlistEntries 归一后词条上限（防超长词表把爆破预算吃满）。
	maxWordlistEntries = 5000
	// wordlistPreviewN 预览返回的词条数（pages 只看前若干条）。
	wordlistPreviewN = 200
)

// normalizeWordlist 归一字典文本：按行切分、去首尾空白、丢空行、去重（保序）、
// 截断到上限。返回词条与是否发生截断。
func normalizeWordlist(text string, limit int) (items []string, truncated bool) {
	if limit <= 0 {
		limit = maxWordlistEntries
	}
	seen := make(map[string]bool)
	for _, line := range strings.Split(text, "\n") {
		w := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if w == "" || seen[w] {
			continue
		}
		if len(items) >= limit {
			truncated = true
			break
		}
		seen[w] = true
		items = append(items, w)
	}
	return items, truncated
}

// wordlistCustomPath 自定义字典落点（数据目录内，桌面端可写）。
func wordlistCustomPath(cfg *config.Config, kind string) string {
	return filepath.Join(cfg.Store.DataDir, "wordlists", config.LoginBruteWordlistName(kind))
}

// wordlistState 某种字典的当前状态（设置页展示用）。
type wordlistState struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`    // weak_users.txt / weak_passwords.txt
	Source  string `json:"source"`  // builtin | custom | missing
	Count   int    `json:"count"`   // 归一后可用的词条数
	Entries int    `json:"entries"` // 文件里的原始非空行数
	Limit   int    `json:"limit"`   // 本次爆破实际截取的上限
}

// wordlistStateOf 读当前生效的字典并统计。
func wordlistStateOf(cfg *config.Config, kind string) wordlistState {
	st := wordlistState{Kind: kind, Name: config.LoginBruteWordlistName(kind)}
	switch kind {
	case config.WordlistKindUsers:
		st.Limit = cfg.LoginBrute.MaxUsers
	default:
		st.Limit = cfg.LoginBrute.MaxPasswords
	}
	path := cfg.LoginBruteWordlist(kind)
	if path == "" {
		st.Source = "missing"
		return st
	}
	st.Source = "builtin"
	if strings.EqualFold(path, wordlistCustomPath(cfg, kind)) {
		st.Source = "custom"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		st.Source = "missing"
		return st
	}
	items, _ := normalizeWordlist(string(data), maxWordlistEntries)
	st.Count = len(items)
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) != "" {
			st.Entries++
		}
	}
	return st
}

// loginbruteState 设置页「登录爆破」段（GET /api/settings 的 loginbrute 键）。
type loginbruteState struct {
	MaxTries            int             `json:"max_tries"`
	MaxUsers            int             `json:"max_users"`
	MaxPasswords        int             `json:"max_passwords"`
	IntervalMS          int             `json:"interval_ms"`
	MaxPerUser          int             `json:"max_per_user"`
	MaxConsecutiveFails int             `json:"max_consecutive_fails"`
	CaptchaOCRURL       string          `json:"captcha_ocr_url"`
	CaptchaType         string          `json:"captcha_type"`
	CaptchaReplay       bool            `json:"captcha_replay"`
	Wordlists           []wordlistState `json:"wordlists"`
}

// mergeWordlistText 上传内容归一（单独抽出便于单测）。
func mergeWordlistText(raw string) (out string, n int, truncated bool) {
	items, truncated := normalizeWordlist(raw, maxWordlistEntries)
	return strings.Join(items, "\n") + "\n", len(items), truncated
}

// loginbruteSettingsOf 把词表容量与自定义字典结果并入 loginbrute 段。
func (s *Server) loginbruteStateOf(cfg *config.Config) loginbruteState {
	return loginbruteState{
		MaxTries:            cfg.LoginBrute.MaxTries,
		MaxUsers:            cfg.LoginBrute.MaxUsers,
		MaxPasswords:        cfg.LoginBrute.MaxPasswords,
		IntervalMS:          cfg.LoginBrute.IntervalMS,
		MaxPerUser:          cfg.LoginBrute.MaxPerUser,
		MaxConsecutiveFails: cfg.LoginBrute.MaxConsecutiveFails,
		CaptchaOCRURL:       cfg.LoginBrute.CaptchaOCRURL,
		CaptchaType:         cfg.LoginBrute.CaptchaType,
		CaptchaReplay:       cfg.LoginBrute.CaptchaReplay,
		Wordlists: []wordlistState{
			wordlistStateOf(cfg, config.WordlistKindUsers),
			wordlistStateOf(cfg, config.WordlistKindPasswords),
		},
	}
}

// validateLoginBrute 校验设置页提交的登录爆破段；非法值整单拒绝。
func validateLoginBrute(v settingsConfig) error {
	lb := v.LoginBrute
	if lb == nil {
		return nil
	}
	// 该段一旦出现，四个数值项都是必填（0 = 页面上留空，静默沿用旧值会
	// 让用户以为改成功了）。
	if lb.MaxTries < 1 || lb.MaxTries > 20000 {
		return fmt.Errorf("登录爆破总尝试次数应在 1 到 20000 之间")
	}
	if lb.MaxUsers < 1 || lb.MaxUsers > 500 {
		return fmt.Errorf("用户名字典截取上限应在 1 到 500 之间")
	}
	if lb.MaxPasswords < 1 || lb.MaxPasswords > 5000 {
		return fmt.Errorf("密码字典截取上限应在 1 到 5000 之间")
	}
	if lb.IntervalMS < 1 || lb.IntervalMS > 60000 {
		return fmt.Errorf("尝试间隔应在 1 到 60000 毫秒之间")
	}
	// 两个护栏项是后加的：0 = 本次未提交（老缓存前端/老脚本不带这两个键
	// 时不能被判成非法），提交了才校验范围。其余四项沿用「必填」口径。
	if lb.MaxPerUser != 0 && (lb.MaxPerUser < 1 || lb.MaxPerUser > 200) {
		return fmt.Errorf("每账号尝试上限应在 1 到 200 之间")
	}
	if lb.MaxConsecutiveFails != 0 && (lb.MaxConsecutiveFails < 1 || lb.MaxConsecutiveFails > 10000) {
		return fmt.Errorf("连续失败阈值应在 1 到 10000 之间")
	}
	switch strings.ToLower(strings.TrimSpace(lb.CaptchaType)) {
	case "", "digits", "calc":
	default:
		return fmt.Errorf("验证码形态只能是 digits 或 calc")
	}
	if URL := strings.TrimSpace(lb.CaptchaOCRURL); URL != "" {
		if !strings.HasPrefix(URL, "http://") && !strings.HasPrefix(URL, "https://") {
			return fmt.Errorf("验证码 OCR 地址需以 http:// 或 https:// 开头")
		}
		if len(URL) > 256 {
			return fmt.Errorf("验证码 OCR 地址过长")
		}
	}
	return nil
}

// applyLoginBrute 把登录爆破段写入新快照（0/缺省 = 不修改）。
func applyLoginBrute(newCfg *config.Config, lb *loginbrutePatch) {
	if lb == nil {
		return
	}
	if lb.MaxTries > 0 {
		newCfg.LoginBrute.MaxTries = lb.MaxTries
	}
	if lb.MaxUsers > 0 {
		newCfg.LoginBrute.MaxUsers = lb.MaxUsers
	}
	if lb.MaxPasswords > 0 {
		newCfg.LoginBrute.MaxPasswords = lb.MaxPasswords
	}
	if lb.IntervalMS > 0 {
		newCfg.LoginBrute.IntervalMS = lb.IntervalMS
	}
	if lb.MaxPerUser > 0 {
		newCfg.LoginBrute.MaxPerUser = lb.MaxPerUser
	}
	if lb.MaxConsecutiveFails > 0 {
		newCfg.LoginBrute.MaxConsecutiveFails = lb.MaxConsecutiveFails
	}
	newCfg.LoginBrute.CaptchaOCRURL = strings.TrimSpace(lb.CaptchaOCRURL)
	newCfg.LoginBrute.CaptchaType = strings.ToLower(strings.TrimSpace(lb.CaptchaType))
	if lb.CaptchaReplay != nil {
		newCfg.LoginBrute.CaptchaReplay = *lb.CaptchaReplay
	}
}

// loginbrutePatch 设置页提交的登录爆破段（指针/零值表达「未提交」）。
type loginbrutePatch struct {
	MaxTries            int    `json:"max_tries"`
	MaxUsers            int    `json:"max_users"`
	MaxPasswords        int    `json:"max_passwords"`
	IntervalMS          int    `json:"interval_ms"`
	MaxPerUser          int    `json:"max_per_user"`
	MaxConsecutiveFails int    `json:"max_consecutive_fails"`
	CaptchaOCRURL       string `json:"captcha_ocr_url"`
	CaptchaType         string `json:"captcha_type"`
	CaptchaReplay       *bool  `json:"captcha_replay,omitempty"`
}

// loginbruteYAML 登录爆破段写回 yml 的键值。
// 数值 0 = 「本次未提交」→ 不写该键（避免把 0 落进 yml，下次加载又回退默认，
// 出现「页面上填了值但 yml 里是 0」的自相矛盾）。
func loginbruteYAML(lb *loginbrutePatch, custom map[string]string) map[string]any {
	out := map[string]any{}
	if lb != nil {
		if lb.MaxTries > 0 {
			out["max_tries"] = lb.MaxTries
		}
		if lb.MaxUsers > 0 {
			out["max_users"] = lb.MaxUsers
		}
		if lb.MaxPasswords > 0 {
			out["max_passwords"] = lb.MaxPasswords
		}
		if lb.IntervalMS > 0 {
			out["interval_ms"] = lb.IntervalMS
		}
		if lb.MaxPerUser > 0 {
			out["max_per_user"] = lb.MaxPerUser
		}
		if lb.MaxConsecutiveFails > 0 {
			out["max_consecutive_fails"] = lb.MaxConsecutiveFails
		}
		out["captcha_ocr_url"] = strings.TrimSpace(lb.CaptchaOCRURL)
		if t := strings.ToLower(strings.TrimSpace(lb.CaptchaType)); t != "" {
			out["captcha_type"] = t
		}
		if lb.CaptchaReplay != nil {
			out["captcha_replay"] = *lb.CaptchaReplay
		}
	}
	for k, v := range custom {
		out[k] = v
	}
	return out
}

// hLoginBruteWordlistGet 查看某种字典的生效状态 + 前 200 条预览。
func (s *Server) hLoginBruteWordlistGet(w http.ResponseWriter, r *http.Request) {
	kind := config.WordlistKindName(r.URL.Query().Get("kind"))
	if kind == "" {
		writeJSON(w, 400, map[string]any{"error": "kind 需为 users 或 passwords"})
		return
	}
	cfg := s.cfgSnap()
	if cfg == nil {
		writeJSON(w, 500, map[string]any{"error": "配置未初始化"})
		return
	}
	st := wordlistStateOf(cfg, kind)
	resp := map[string]any{"state": st, "items": []string{}}
	if data, err := os.ReadFile(cfg.LoginBruteWordlist(kind)); err == nil {
		items, _ := normalizeWordlist(string(data), wordlistPreviewN)
		resp["items"] = items
	}
	writeJSON(w, 200, resp)
}

// hLoginBruteWordlistPut 上传自定义字典（multipart，字段 file 或 files）。
func (s *Server) hLoginBruteWordlistPut(w http.ResponseWriter, r *http.Request) {
	kind := config.WordlistKindName(r.URL.Query().Get("kind"))
	if kind == "" {
		writeJSON(w, 400, map[string]any{"error": "kind 需为 users 或 passwords"})
		return
	}
	cfg := s.cfgSnap()
	if cfg == nil {
		writeJSON(w, 500, map[string]any{"error": "配置未初始化"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWordlistBytes+8<<10)
	if err := r.ParseMultipartForm(maxWordlistBytes); err != nil {
		writeJSON(w, 400, map[string]any{"error": "上传解析失败（字典需为 ≤1MB 的纯文本）：" + err.Error()})
		return
	}
	var fh *multipart.FileHeader
	if r.MultipartForm != nil {
		if h := r.MultipartForm.File["file"]; len(h) > 0 {
			fh = h[0]
		} else if h := r.MultipartForm.File["files"]; len(h) > 0 {
			fh = h[0]
		}
	}
	if fh == nil {
		writeJSON(w, 400, map[string]any{"error": "缺少 file 上传字段"})
		return
	}
	f, err := fh.Open()
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "无法读取上传文件"})
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxWordlistBytes+1))
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": "读取上传文件失败"})
		return
	}
	if len(raw) > maxWordlistBytes {
		writeJSON(w, 400, map[string]any{"error": "字典超过 1MB 上限"})
		return
	}
	text, n, truncated := mergeWordlistText(string(raw))
	if n == 0 {
		writeJSON(w, 400, map[string]any{"error": "字典内容为空（每行一个词条）"})
		return
	}
	dst := wordlistCustomPath(cfg, kind)
	if err := writeFileAtomic(dst, []byte(text)); err != nil {
		writeJSON(w, 500, map[string]any{"error": "字典写盘失败：" + err.Error()})
		return
	}
	key := "users_file"
	if kind == config.WordlistKindPasswords {
		key = "passwords_file"
	}
	if err := s.saveLoginBruteKeys(map[string]string{key: dst}); err != nil {
		writeJSON(w, 500, map[string]any{"error": "写回配置失败：" + err.Error()})
		return
	}
	s.swapLoginBruteWordlist(kind, dst)
	cur := s.cfgSnap()
	note := fmt.Sprintf("已保存 %d 条词条（本次爆破最多取 %d 条，总量上限 %d 次尝试）",
		n, wordlistStateOf(cur, kind).Limit, cur.LoginBrute.MaxTries)
	resp := map[string]any{
		"ok": true, "kind": kind, "entries": n,
		"state": wordlistStateOf(cur, kind),
		"note":  note,
	}
	if truncated {
		resp["truncated"] = true
		resp["note"] = fmt.Sprintf("已保存前 %d 条词条（超出 %d 条上限的部分已丢弃）", n, maxWordlistEntries)
	}
	writeJSON(w, 200, resp)
}

// hLoginBruteWordlistDelete 清除自定义字典，回退内置词表。
func (s *Server) hLoginBruteWordlistDelete(w http.ResponseWriter, r *http.Request) {
	kind := config.WordlistKindName(r.URL.Query().Get("kind"))
	if kind == "" {
		writeJSON(w, 400, map[string]any{"error": "kind 需为 users 或 passwords"})
		return
	}
	cfg := s.cfgSnap()
	if cfg == nil {
		writeJSON(w, 500, map[string]any{"error": "配置未初始化"})
		return
	}
	key := "users_file"
	if kind == config.WordlistKindPasswords {
		key = "passwords_file"
	}
	if err := s.saveLoginBruteKeys(map[string]string{key: ""}); err != nil {
		writeJSON(w, 500, map[string]any{"error": "写回配置失败：" + err.Error()})
		return
	}
	_ = os.Remove(wordlistCustomPath(cfg, kind))
	s.swapLoginBruteWordlist(kind, "")
	writeJSON(w, 200, map[string]any{
		"ok": true, "kind": kind, "state": wordlistStateOf(s.cfgSnap(), kind),
		"note": "已恢复内置词表",
	})
}

// saveLoginBruteKeys 把 loginbrute 段的键写回用户 yml（保留其余键）。
func (s *Server) saveLoginBruteKeys(kv map[string]string) error {
	if s.cfgPath == "" {
		return nil
	}
	data, err := os.ReadFile(s.cfgPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(data) == 0 {
		data = []byte("{}\n")
	}
	updates := map[string]map[string]any{"loginbrute": {}}
	for k, v := range kv {
		updates["loginbrute"][k] = v
	}
	out, err := config.UpsertYAMLSections(data, updates)
	if err != nil {
		return err
	}
	if err := os.WriteFile(s.cfgPath, out, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(s.cfgPath, 0o600)
	return nil
}

// swapLoginBruteWordlist 原子换枪：把自定义字典路径（或空 = 内置）写入新快照。
func (s *Server) swapLoginBruteWordlist(kind, path string) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	newCfg := cloneConfig(s.cfgSnap())
	if newCfg == nil {
		newCfg = config.Default()
	}
	if kind == config.WordlistKindUsers {
		newCfg.LoginBrute.UsersFile = path
	} else {
		newCfg.LoginBrute.PasswordsFile = path
	}
	s.cfgPtr.Store(newCfg)
	if s.eng != nil {
		s.eng.SetConfig(newCfg)
	}
}

// writeFileAtomic 原子写文件（同目录临时文件 + rename），失败不留半截。
func writeFileAtomic(dst string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".wordlist-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, dst)
}

// boolPtr 取布尔值指针（JSON 里区分「未提交」与「提交 false」）。
func boolPtr(b bool) *bool { return &b }
