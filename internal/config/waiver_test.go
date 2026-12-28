package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestAuditWaiversYAML audit.waivers 从 .sitelens.yml 解析（规则/文件/理由/条数）。
func TestAuditWaiversYAML(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sitelens.yml")
	yml := `
audit:
  waivers:
    - rule: GO-TLS
      file: internal/netsec/netsec.go
      reason: 扫描器语义，编译期显式开关
    - rule: "GO-*"
      count: 2
`
	if err := os.WriteFile(p, []byte(yml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Audit.Waivers) != 2 {
		t.Fatalf("应解析 2 条豁免，实得 %+v", c.Audit.Waivers)
	}
	w := c.Audit.Waivers[0]
	if w.Rule != "GO-TLS" || w.File != "internal/netsec/netsec.go" || w.Reason == "" {
		t.Fatalf("首条豁免字段异常: %+v", w)
	}
	if c.Audit.Waivers[1].Rule != "GO-*" || c.Audit.Waivers[1].Count != 2 || c.Audit.Waivers[1].File != "" {
		t.Fatalf("通配豁免字段异常: %+v", c.Audit.Waivers[1])
	}
}

// TestAuditWaiversDefaultEmpty 默认无豁免（零值 = 老行为，输出逐字节不变）。
func TestAuditWaiversDefaultEmpty(t *testing.T) {
	if w := Default().Audit.Waivers; len(w) != 0 {
		t.Fatalf("默认不应带豁免: %+v", w)
	}
}
