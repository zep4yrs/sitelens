package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/audit"
	"cnb.cool/feng-qiao/sitelens/internal/config"
)

// Artificial source text and pre-existing records only. Never execute code
// from the fixtures or contact a network service.
func remediationFixture() *audit.Report {
	return &audit.Report{
		Files: 3, Lines: 22, BySeverity: map[string]int{"high": 2, "medium": 2, "low": 1},
		Sources: []string{"library/catalog.py", "library/Reader.java", "ui/dashboard.ts"},
		Contents: map[string]string{
			"library/catalog.py":  "import yaml\n\n\ndef read_catalog(stream):\n    settings = yaml.load(stream)\n    return settings.get('books', [])\n\n\ndef restore_archive(data):\n    return pickle.loads(data)\n",
			"library/Reader.java": "import java.util.Random;\n\nclass Reader {\n    private final Random generator = new Random();\n}\n",
			"ui/dashboard.ts":     "const root = window.document;\nconst sample = Math.random();\n\nfunction readData(jsonText) {\n  const data = eval(jsonText);\n  return data;\n}\n",
		},
		Findings: []audit.Finding{
			{Rule: "PY-PICKLE", Severity: "high", Title: "图书目录配置的读取方式", File: "library/catalog.py", Line: 5, Snippet: "settings = yaml.load(stream)", Match: "yaml.load("},
			{Rule: "PY-PICKLE", Severity: "high", Title: "历史归档的数据来源需确认", File: "library/catalog.py", Line: 10, Snippet: "return pickle.loads(data)", Match: "pickle.loads("},
			{Rule: "JAVA-WEAKRAND", Severity: "medium", Title: "读者服务的随机数来源", File: "library/Reader.java", Line: 4, Snippet: "private final Random generator = new Random();", Match: "new Random("},
			{Rule: "TS-WEAKRAND", Severity: "medium", Title: "浏览器随机值的生成方式", File: "ui/dashboard.ts", Line: 2, Snippet: "const sample = Math.random();", Match: "Math.random("},
			{Rule: "TS-EVAL", Severity: "low", Title: "阅读面板的数据解析", File: "ui/dashboard.ts", Line: 5, Snippet: "const data = eval(jsonText);", Match: "eval("},
		},
	}
}

func TestAutoFixWebResponse(t *testing.T) {
	for _, tc := range []struct {
		name, query           string
		enabled, expect, html bool
	}{
		{"default", "?review_html=true", false, false, false}, {"request disabled", "?autofix=false", true, false, false},
		{"api", "", true, true, false}, {"viewer", "?review_html=true", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/audit"+tc.query, nil)
			w := httptest.NewRecorder()
			rep := remediationFixture()
			clean, _ := json.Marshal(rep)
			cfg := config.Default().AutoFix
			cfg.Enabled = tc.enabled
			writeAuditResult(w, r, rep, cfg)
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response contract")
			}
			var decoded struct {
				audit.Report
				HTML string `json:"review_html"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
				t.Fatal(err)
			}
			if (decoded.AutoFix != nil) != tc.expect || (decoded.HTML != "") != tc.html {
				t.Fatal("gate mismatch")
			}
			if !tc.expect && strings.TrimSpace(w.Body.String()) != string(clean) {
				t.Fatal("disabled response changed")
			}
			if tc.expect {
				if decoded.AutoFix.Patches != 4 || decoded.AutoFix.Manual != 1 || len(decoded.AutoFix.Fingerprints) != 5 {
					t.Fatalf("unexpected counts: %+v", decoded.AutoFix)
				}
				if len(decoded.Suggestions) != 5 || len(decoded.Contents) != 3 {
					t.Fatal("missing viewer data")
				}
			}
			if !tc.html {
				return
			}
			for _, wanted := range []string{"源码复核记录", "library/catalog.py", "第 5 行", "补丁建议 · 未验证", "人工判断", "复核步骤", "审计线索", "review-options"} {
				if !strings.Contains(decoded.HTML, wanted) {
					t.Errorf("missing %q", wanted)
				}
			}
			for _, bad := range []string{"原始记录合并为", "已验证发现", "安全响应头", "识别技术", "settings = yaml.load(stream)", "--- a/", "return pickle.loads(data)", "<script src=", "ZgotmplZ"} {
				if strings.Contains(decoded.HTML, bad) {
					t.Errorf("private or wrong content %q", bad)
				}
			}
			if dir := os.Getenv("SITELENS_REPORT_SAMPLES"); dir != "" {
				for n, data := range map[string][]byte{"audit-view.json": w.Body.Bytes(), "audit-review.html": []byte(decoded.HTML), "audit-test.diff": []byte(decoded.AutoFix.Patch)} {
					if err := os.WriteFile(filepath.Join(dir, n), data, 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
		})
	}
}

func TestAutoFixSettingsRoundTrip(t *testing.T) {
	s := &Server{cfgPath: filepath.Join(t.TempDir(), "settings.yml")}
	cfg := config.Default()
	s.cfgPtr.Store(cfg)
	view := s.settingsCfg()
	if view.AutoFix == nil || view.AutoFix.Enabled || !view.AutoFix.SARIFFixes || view.AutoFix.MaxSuggestions != 200 {
		t.Fatal("unexpected initial options")
	}
	view.AutoFix.Enabled = true
	view.AutoFix.MaxSuggestions = 7
	view.AutoFix.SARIFFixes = false
	if cfg.AutoFix.Enabled {
		t.Fatal("settings changed the previous snapshot")
	}
	if err := s.persistSettings(view); err != nil {
		t.Fatal(err)
	}
	s.applySettings(view)
	next, err := config.Load(s.cfgPath)
	if err != nil || next.AutoFix != *view.AutoFix || s.cfgSnap().AutoFix != next.AutoFix || s.cfgSnap() == cfg {
		t.Fatalf("not persisted: %v", err)
	}
	view.AutoFix = nil
	if err := s.persistSettings(view); err != nil {
		t.Fatal(err)
	}
	s.applySettings(view)
	last, err := config.Load(s.cfgPath)
	if err != nil || last.AutoFix != next.AutoFix || s.cfgSnap().AutoFix != next.AutoFix {
		t.Fatal("legacy settings disabled AutoFix")
	}
}

func TestAutoFixSettingsRejectOutOfRange(t *testing.T) {
	s := &Server{cfgPath: filepath.Join(t.TempDir(), "settings.yml")}
	s.cfgPtr.Store(config.Default())
	view := s.settingsCfg()
	view.AutoFix.MaxSuggestions = 501
	data, _ := json.Marshal(view)
	req := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(string(data)))
	response := httptest.NewRecorder()
	s.hSettingsPut(response, req)
	if response.Code != 400 || !strings.Contains(response.Body.String(), "AutoFix") {
		t.Fatalf("invalid settings not rejected: %v", response.Code)
	}
	if _, err := os.Stat(s.cfgPath); !os.IsNotExist(err) {
		t.Fatal("invalid settings stored")
	}
}
