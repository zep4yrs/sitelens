package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestScanRejectsNestedTargetOverride 验证 options.url / options.auth_login /
// options.preflight_id 等嵌套覆盖字段在 confirm_action（preflightScope）与
// scanTool 两层均被拒绝，无法绕过 allow_hosts 白名单。
func TestScanRejectsNestedTargetOverride(t *testing.T) {
	f := newFakeAPI(t)
	s := newConfirmServer(t, f.srv.URL, []string{"allowed.example"})

	cases := []struct {
		name   string
		params map[string]any
	}{
		{
			name: "options.url 覆盖目标",
			params: map[string]any{
				"url":     "https://allowed.example/",
				"options": map[string]any{"url": "https://forbidden.example/"},
			},
		},
		{
			name: "options.auth_login 注入",
			params: map[string]any{
				"url":     "https://allowed.example/",
				"options": map[string]any{"auth_login": map[string]any{"url": "https://allowed.example/login"}},
			},
		},
		{
			name: "options.preflight_id 注入",
			params: map[string]any{
				"url":     "https://allowed.example/",
				"options": map[string]any{"preflight_id": "pf_other"},
			},
		},
		{
			name: "深层嵌套 target 键",
			params: map[string]any{
				"url":     "https://allowed.example/",
				"options": map[string]any{"dast": map[string]any{"url": "https://forbidden.example/"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 1) confirm_action 阶段 preflightScope 必须拒绝。
			text, isErr := toolResult(t, runRPC(t, s, toolCallReq(1, "confirm_action", map[string]any{
				"tool": "scan", "params": tc.params,
			}))[0])
			if !isErr {
				t.Fatalf("confirm_action 应拒绝 %s，实得: %s", tc.name, text)
			}

			// 2) 直接调用 scanTool handler（纵深防御）同样必须拒绝 disallowed options key。
			raw, _ := json.Marshal(tc.params)
			scanTool := s.findTool("scan")
			if scanTool == nil {
				t.Fatal("未找到 scan 工具")
			}
			if _, err := scanTool.Handler(t.Context(), raw); err == nil {
				// 仅在 options 顶层有非白名单键时 handler 必报错；dast 合法但内层由 preflightScope 拦。
				if _, ok := tc.params["options"].(map[string]any)["dast"]; !ok {
					t.Fatalf("scanTool Handler 应拒绝非白名单 options 字段: %s", tc.name)
				}
			}
		})
	}

	// 3) 明确禁止 options.level（须通过顶层受控 level 字段传递）。
	scanTool := s.findTool("scan")
	rawLevel, _ := json.Marshal(map[string]any{
		"url":     "https://allowed.example/",
		"options": map[string]any{"level": "exhaustive"},
	})
	if _, err := scanTool.Handler(t.Context(), rawLevel); err == nil || !strings.Contains(err.Error(), "level") {
		t.Fatalf("scanTool 应拒绝 options.level，实际 err=%v", err)
	}
}

// TestResolveSpecPathBlocksSymlinkEscape 验证 SITELENS_SPEC_ROOT 内的符号链接
// 指向根目录外部文件时，resolveSpecPath 必须拒绝（EvalSymlinks 后校验）。
func TestResolveSpecPathBlocksSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.json")
	if err := os.WriteFile(secretFile, []byte(`{"openapi":"3.0.0"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(root, "escape.json")
	if err := os.Symlink(secretFile, linkPath); err != nil {
		t.Skipf("当前系统环境不支持创建符号链接（跳过）: %v", err)
	}
	t.Setenv("SITELENS_SPEC_ROOT", root)
	if got, err := resolveSpecPath(linkPath); err == nil {
		t.Fatalf("指向根目录外部的符号链接必须被拒绝，却返回 %q", got)
	}
}
