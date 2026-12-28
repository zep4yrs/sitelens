package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/config"
)

func reviewExample() *Report {
	return &Report{Files: 1, Lines: 5, Findings: []Finding{
		{Rule: "PY-PICKLE", File: "book list/目录.py", Line: 2, Snippet: "first = yaml.load(a)", Match: "yaml.load(", Title: "目录一"},
		{Rule: "PY-PICKLE", File: "book list/目录.py", Line: 3, Snippet: "second = yaml.load(b)", Match: "yaml.load(", Title: "目录二"},
		{Rule: "PY-PICKLE", File: "book list/目录.py", Line: 4, Snippet: "older = pickle.loads(data)", Match: "pickle.loads(", Title: "旧版"},
	}, Contents: map[string]string{"book list/目录.py": "import yaml\r\nfirst = yaml.load(a)\r\nsecond = yaml.load(b)\r\nolder = pickle.loads(data)\r\n"}}
}

func TestAutoFixOutputAndSARIF(t *testing.T) {
	r := reviewExample()
	cfg := config.Default().AutoFix
	before, _ := json.Marshal(r)
	base, err := ToSARIF(r, "test")
	if err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(r.Findings[0])
	AddSuggestions(r, "", cfg)
	after, _ := json.Marshal(r)
	if !bytes.Equal(before, after) {
		t.Fatal("default disabled report changed")
	}
	cfg.Enabled = true
	cfg.SARIFFixes = false
	AddSuggestions(r, "", cfg)
	html := ReviewHTML(r, "example")
	if !strings.Contains(html, "线索总数") || !strings.Contains(html, "人工处理步骤") || !strings.Contains(html, "迁移与回退计划") || strings.Contains(html, "older = pickle.loads") {
		t.Fatal("manual review steps were not exported safely")
	}
	noSARIF, _ := ToSARIF(r, "test")
	if !bytes.Equal(base, noSARIF) {
		t.Fatal("SARIF fixes gate changed the original report")
	}
	if r.AutoFix.Patches != 2 || r.AutoFix.Manual != 1 || fp != Fingerprint(r.Findings[0]) || fp != r.Suggestions[0].Fingerprint {
		t.Fatal("proposal counts or identities drifted")
	}
	cfg.SARIFFixes = true
	AddSuggestions(r, "", cfg)
	data, err := ToSARIF(r, "test")
	if err != nil {
		t.Fatal(err)
	}
	if out := os.Getenv("SITELENS_REPORT_SAMPLES"); out != "" {
		if err := os.WriteFile(filepath.Join(out, "audit-fixes.sarif"), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var doc sarifLog
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 3 || doc.Version != "2.1.0" {
		t.Fatal("SARIF shape")
	}
	for n, result := range doc.Runs[0].Results {
		if result.PartialFingerprints[sarifFingerprintKey] != Fingerprint(r.Findings[n]) {
			t.Fatal("unstable fingerprint")
		}
		if n == 2 {
			if len(result.Fixes) != 0 || result.Properties != nil {
				t.Fatal("manual proposal leaked into SARIF fixes")
			}
			continue
		}
		if result.Properties["autofix"] != "unverified" || len(result.Fixes) != 1 || len(result.Fixes[0].ArtifactChanges) != 1 {
			t.Fatal("unverified marker or action missing")
		}
		change := result.Fixes[0].ArtifactChanges[0]
		if change.Location.URI != "book%20list/%E7%9B%AE%E5%BD%95.py" || len(change.Replacements) != 1 {
			t.Fatalf("artifact mismatch %+v", change)
		}
		mod := change.Replacements[0]
		if mod.Deleted.StartLine != n+2 || mod.Deleted.StartLine != mod.Deleted.EndLine || mod.Deleted.StartColumn != 1 ||
			mod.Deleted.EndColumn != len(r.Findings[n].Snippet)+1 || !strings.Contains(mod.Inserted.Text, "safe_load") {
			t.Fatalf("invalid SARIF region: %+v", mod)
		}
	}
	// An imported report can be compared but cannot inject an actionable code fix.
	serialized, _ := json.Marshal(r)
	var loaded Report
	if err := json.Unmarshal(serialized, &loaded); err != nil {
		t.Fatal(err)
	}
	untrusted, _ := ToSARIF(&loaded, "test")
	if !bytes.Equal(base, untrusted) {
		t.Fatal("imported JSON produced trusted edit actions")
	}
	r.Suggestions[0].Verified = true
	r.Suggestions[1].Fingerprint = "wrong"
	if len(r.allowedFixes()) != 0 {
		t.Fatal("invalid instructions should never become actions")
	}
}

func TestAutoFixPatchAppliesToDisposableCopy(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("Git not installed")
	}
	dir := t.TempDir()
	r := reviewExample()
	for file, data := range r.Contents {
		dest := filepath.Join(dir, filepath.FromSlash(file))
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dest, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default().AutoFix
	cfg.Enabled = true
	AddSuggestions(r, "", cfg)
	patch := r.AutoFix.Patch
	if strings.Count(patch, "@@ -") != 1 {
		t.Fatal("overlapping edits must merge")
	}
	for _, mode := range []string{"--check", "--apply"} {
		cmd := exec.Command(git, "-c", "core.autocrlf=false", "apply", mode, "--whitespace=nowarn", "-")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(patch)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git apply %s %v: %s", mode, err, out)
		}
	}
	for fname, data := range r.Contents {
		copyData, err := os.ReadFile(filepath.Join(dir, fname))
		if err != nil || string(copyData) != strings.ReplaceAll(data, "yaml.load", "yaml.safe_load") {
			t.Fatal("difference did not match the preview, including line endings")
		}
	}
}

func TestAutoFixReadBoundaryAndStaleFiles(t *testing.T) {
	d := t.TempDir()
	one := filepath.Join(d, "reader.py")
	data := "import yaml\ncfg = yaml.load(document)\n"
	if err := os.WriteFile(one, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().AutoFix
	cfg.Enabled = true
	report := &Report{Findings: []Finding{{Rule: "PY-PICKLE", File: "reader.py", Line: 2, Snippet: "cfg = yaml.load(document)"}}}
	AddSuggestions(report, one, cfg)
	if report.AutoFix.Patches != 1 || report.Contents != nil {
		t.Fatal("single-file handling or unexpected source retention")
	}
	if err := os.WriteFile(one, []byte("import yaml\ncfg = yaml.load(another)\n"), 0600); err != nil {
		t.Fatal(err)
	}
	AddSuggestions(report, d, cfg)
	if report.AutoFix.Patches != 0 || report.AutoFix.Patch != "" {
		t.Fatal("stale suggestion")
	}
	root := t.TempDir()
	rel, err := filepath.Rel(root, one)
	if err != nil {
		t.Fatal(err)
	}
	report.Findings[0].File = filepath.ToSlash(rel)
	AddSuggestions(report, root, cfg)
	if report.AutoFix.Patches != 0 {
		t.Fatal("outside root")
	}
	unchanged, err := os.ReadFile(one)
	if err != nil || string(unchanged) != "import yaml\ncfg = yaml.load(another)\n" {
		t.Fatal("source modified")
	}
}

func TestAutoFixPrivateReview(t *testing.T) {
	r := reviewExample()
	r.Diff = &DiffResult{New: 1, Fixed: 1}
	cfg := config.Default().AutoFix
	cfg.Enabled = true
	cfg.MaxSuggestions = 1
	AddSuggestions(r, "", cfg)
	h := ReviewHTML(r, "test")
	if len(r.AutoFix.Fingerprints) != 3 || r.AutoFix.Omitted != 2 || !strings.Contains(h, "另有 2 项") || !strings.Contains(h, "本次未再出现 1 项") {
		t.Fatal("review missing counts or delta")
	}
	if strings.Contains(h, "first = yaml") || strings.Contains(h, "pickle.loads") || strings.Contains(h, "--- a/") {
		t.Fatal("raw evidence escaped presentation allowlist")
	}
}
