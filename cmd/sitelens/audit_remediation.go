package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/audit"
	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/server"
)

func (a auditCLIArgs) withFixes() bool { return a.FixJSON || a.FixOut != "" || a.FixReport != "" }

func checkFixOutputs(cfg *config.Config, a auditCLIArgs) error {
	if !a.withFixes() {
		return nil
	}
	if !cfg.AutoFix.Enabled {
		return errors.New("请在设置中开启生成修复建议，或将 autofix.enabled 设为 true")
	}
	if a.FixOut != "" && a.SarifPath != "" {
		if _, err := os.Lstat(a.SarifPath); err == nil {
			return fmt.Errorf("SARIF 文件已存在，请另选路径 %s", a.SarifPath)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	for _, dest := range []struct {
		name, path string
		allowed    []string
	}{
		{"fix-out", a.FixOut, []string{".diff", ".patch"}}, {"fix-report", a.FixReport, []string{".html", ".htm"}},
	} {
		if dest.path == "" {
			continue
		}
		ext := strings.ToLower(filepath.Ext(dest.path))
		if ext != dest.allowed[0] && ext != dest.allowed[1] {
			return fmt.Errorf("--%s 需要 %s 文件", dest.name, strings.Join(dest.allowed, " 或 "))
		}
		if _, err := os.Lstat(dest.path); err == nil {
			return fmt.Errorf("文件已存在，请另选路径 %s", dest.path)
		} else if !os.IsNotExist(err) {
			return err
		}
		abs, err := filepath.Abs(dest.path)
		if err != nil {
			return err
		}
		for _, other := range []string{a.SarifPath, a.UpdateBaselinePath, a.BaselinePath, a.DiffPath, a.Root} {
			if other == "" {
				continue
			}
			otherAbs, err := filepath.Abs(other)
			if err != nil {
				return err
			}
			if strings.EqualFold(abs, otherAbs) {
				return fmt.Errorf("--%s 与其他输入输出路径重复", dest.name)
			}
		}
	}
	return nil
}

func writeReviewFile(dest string, content string) error {
	// Do not truncate an existing path, even if a different process creates a
	// file or symlink between preflight and export.
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(content)
	return errors.Join(writeErr, f.Close())
}

func exportFixes(cfg *config.Config, a auditCLIArgs, rep *audit.Report) error {
	options := cfg.AutoFix
	// A reader requesting only JSON or HTML must not silently enable edits
	// in a pre-existing SARIF export pipeline.
	options.SARIFFixes = options.SARIFFixes && a.FixOut != ""
	audit.AddSuggestions(rep, a.Root, options)
	stats := rep.AutoFix
	if stats == nil {
		return errors.New("修复建议未启用")
	}
	if a.FixOut != "" {
		if stats.Patch != "" {
			if err := writeReviewFile(a.FixOut, stats.Patch); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "补丁已导出，可能包含相邻源码，分享前请复核。", a.FixOut)
		} else {
			fmt.Fprintln(os.Stderr, "没有满足条件的补丁，未创建差异文件。")
		}
	}
	if a.FixReport != "" {
		if err := writeReviewFile(a.FixReport, audit.ReviewHTML(rep, server.Version)); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "离线复核报告已导出。", a.FixReport)
	}
	fmt.Fprintf(os.Stderr, "AutoFix · 建议且未验证。补丁 %d 项，人工判断 %d 项，限额外 %d 项。未写回源码。\n", stats.Patches, stats.Manual, stats.Omitted)
	if rep.Diff != nil {
		fmt.Fprintf(os.Stderr, "复核提示：本次未再出现的 %d 项需检查文件与行号变化，不能直接认定已修复。\n", rep.Diff.Fixed)
	}
	return nil
}
