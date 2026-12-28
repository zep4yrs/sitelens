package main

import (
	"os"
	"path/filepath"
	"testing"

	"sitelens-wails/internal/usercfg"
)

func TestPreserveLegacyOverrides(t *testing.T) {
	userData := t.TempDir()
	m := usercfg.Resolve(userData, filepath.Join(userData, "install", "engine"))
	if err := os.MkdirAll(filepath.Dir(m.LegacyOverridesPath), 0o700); err != nil {
		t.Fatal(err)
	}
	want := "{\"example\":\"keep me\"}\n"
	if err := os.WriteFile(m.LegacyOverridesPath, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preserveLegacyOverrides(m.LegacyOverridesPath, m.OverridesPath); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{m.LegacyOverridesPath, m.OverridesPath} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want old contents preserved", path, got)
		}
	}
}

func TestPreserveLegacyOverridesDoesNotReplaceNewData(t *testing.T) {
	root := t.TempDir()
	oldPath := filepath.Join(root, "data", "intel_overrides.json")
	newPath := filepath.Join(root, "state", "intel_overrides.json")
	if err := os.MkdirAll(filepath.Dir(oldPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(newPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldPath, []byte("legacy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newPath, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := preserveLegacyOverrides(oldPath, newPath); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(newPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "current" {
		t.Fatalf("new file overwritten: %q", got)
	}
}
