package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAutoFixConfiguration(t *testing.T) {
	if got := unknownTopKeys([]byte("autofix:\n  enabled: false\n")); len(got) != 0 {
		t.Fatal(got)
	}
	d := t.TempDir()
	file := filepath.Join(d, "test.yml")
	for _, tc := range []struct {
		data    string
		enabled bool
		limit   int
		sarif   bool
	}{
		{"{}", false, 200, true},
		{"autofix:\n  enabled: true\n  max_suggestions: 610\n  sarif_fixes: false\n", true, 500, false},
		{"autofix:\n  enabled: true\n  max_suggestions: -1\n", true, 200, true},
		{"autofix:\n  enabled: false\n  max_suggestions: 12\n", false, 12, true},
	} {
		if err := os.WriteFile(file, []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(file)
		if err != nil || cfg.AutoFix.Enabled != tc.enabled || cfg.AutoFix.SARIFFixes != tc.sarif || cfg.AutoFix.MaxSuggestions != tc.limit {
			t.Errorf("settings %+v %v", cfg.AutoFix, err)
		}
	}
}
