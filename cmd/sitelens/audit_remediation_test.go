package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/audit"
	"cnb.cool/feng-qiao/sitelens/internal/config"
)

func TestAutoFixCLIOptions(t *testing.T) {
	args, err := parseAuditArgsFull([]string{"--fix-json=true", "src", "--fix-out=review.diff", "--fix-report", "notes.html", "--sarif", "x.sarif"})
	if err != nil || !args.FixJSON || args.Root != "src" || args.FixOut != "review.diff" || args.FixReport != "notes.html" || args.SarifPath != "x.sarif" {
		t.Fatalf("parsed %+v %v", args, err)
	}
	if err := checkFixOutputs(config.Default(), args); err == nil {
		t.Fatal("disabled gate")
	}
	for _, options := range [][]string{{"--fix-out"}, {"--fix-out="}, {"--fix-report", "--sarif"}, {"--fix-json=never"}} {
		if _, err := parseAuditArgsFull(options); err == nil {
			t.Fatalf("accepted incomplete flag %v", options)
		}
	}
	cfg := config.Default()
	cfg.AutoFix.Enabled = true
	if a, err := parseAuditArgsFull([]string{"src", "--fix-json=false"}); err != nil || a.withFixes() {
		t.Fatal("false flag should not change normal output")
	}
	d := t.TempDir()
	taken := filepath.Join(d, "report.diff")
	if err := os.WriteFile(taken, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, a := range []auditCLIArgs{
		{FixOut: taken}, {FixReport: filepath.Join(d, "x.go")}, {FixOut: filepath.Join(d, "a.ts")},
		{FixReport: filepath.Join(d, "a.html"), SarifPath: filepath.Join(d, "a.html")},
		{FixOut: filepath.Join(d, "a.patch"), SarifPath: taken},
	} {
		if checkFixOutputs(cfg, a) == nil {
			t.Errorf("unsafe output path allowed %+v", a)
		}
	}
	if err := writeReviewFile(taken, "replacement"); err == nil {
		t.Fatal("existing file was replaced")
	}
	if data, _ := os.ReadFile(taken); string(data) != "original" {
		t.Fatal("source file was modified")
	}
}

func TestAutoFixCLIReview(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "catalog.py")
	source := []byte("import yaml\nconfig = yaml.load(document)\n")
	if err := os.WriteFile(filename, source, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Scan.Graph = false
	cfg.Store.DataDir = t.TempDir()
	plain, _ := runAuditJSON(t, cfg, auditCLIArgs{Root: dir})
	cfg.AutoFix.Enabled = true
	defaultReport, _ := runAuditJSON(t, cfg, auditCLIArgs{Root: dir})
	original, _ := json.Marshal(plain)
	other, _ := json.Marshal(defaultReport)
	if !bytes.Equal(original, other) || plain.AutoFix != nil {
		t.Fatal("default JSON changed")
	}
	dest := t.TempDir()
	legacy := filepath.Join(dest, "legacy.sarif")
	jsonOnly := filepath.Join(dest, "json-only.sarif")
	runAuditJSON(t, cfg, auditCLIArgs{Root: dir, SarifPath: legacy})
	runAuditJSON(t, cfg, auditCLIArgs{Root: dir, SarifPath: jsonOnly, FixJSON: true})
	baseSARIF, errBase := os.ReadFile(legacy)
	jsonSARIF, errJSON := os.ReadFile(jsonOnly)
	if errBase != nil || errJSON != nil || len(jsonSARIF) == 0 || !bytes.Equal(baseSARIF, jsonSARIF) {
		t.Fatal("requesting only JSON suggestions changed the existing SARIF export")
	}
	args := auditCLIArgs{
		Root: dir, FixJSON: true, FixOut: filepath.Join(dest, "catalog.diff"),
		FixReport: filepath.Join(dest, "review.html"), SarifPath: filepath.Join(dest, "catalog.sarif"),
	}
	report, log := runAuditJSON(t, cfg, args)
	if report.AutoFix == nil || report.AutoFix.Patches != 1 || len(report.Suggestions) != 1 || report.Suggestions[0].Verified || !strings.Contains(log, "未写回源码") {
		t.Fatalf("invalid CLI output: %v", log)
	}
	if patch, err := os.ReadFile(args.FixOut); err != nil || string(patch) != report.AutoFix.Patch || !bytes.Contains(patch, []byte("yaml.safe_load")) {
		t.Fatal("patch diverged from JSON")
	}
	if file, err := os.ReadFile(args.FixReport); err != nil || !bytes.Contains(file, []byte("源码复核记录")) || bytes.Contains(file, []byte("config = yaml.load")) {
		t.Fatal("incomplete or unsafe HTML report")
	}
	if file, err := os.ReadFile(args.SarifPath); err != nil || !bytes.Contains(file, []byte("unverified")) || !bytes.Contains(file, []byte("artifactChanges")) {
		t.Fatal("SARIF fix missing")
	}
	if now, err := os.ReadFile(filename); err != nil || !bytes.Equal(source, now) {
		t.Fatal("source was changed")
	}
	base := filepath.Join(dest, "before.json")
	data, _ := json.Marshal(report)
	if err := os.WriteFile(base, data, 0600); err != nil {
		t.Fatal(err)
	}
	compared, _ := runAuditJSON(t, cfg, auditCLIArgs{Root: dir, FixJSON: true, DiffPath: base})
	if compared.Diff == nil || compared.Diff.New != 0 || compared.Diff.Fixed != 0 {
		t.Fatal("fingerprints changed after adding suggestions")
	}
	old := audit.NewBaseline(report)
	baseline := filepath.Join(dest, "baseline.json")
	if err := old.Save(baseline); err != nil {
		t.Fatal(err)
	}
	silent, _ := runAuditJSON(t, cfg, auditCLIArgs{Root: dir, FixJSON: true, BaselinePath: baseline, FixOut: filepath.Join(dest, "empty.diff")})
	if silent.AutoFix == nil || len(silent.Suggestions) != 0 || silent.AutoFix.Patches != 0 {
		t.Fatal("filtered findings received a patch")
	}
	if _, err := os.Stat(filepath.Join(dest, "empty.diff")); !os.IsNotExist(err) {
		t.Fatal("empty diff exported")
	}
}
