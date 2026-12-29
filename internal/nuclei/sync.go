package nuclei

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// FetchURL 官方模板库打包下载地址（codeload 直连，无需凭据）。
// 上游默认分支是 main：master 停在 2023-03（旧扁平布局），拉它拿不到新模板。
const FetchURL = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"

// SyncFromTar 解压资源上限（防 gzip/tar 压缩炸弹耗尽磁盘）；包内变量便于单测覆写阈值。
var (
	syncMaxFileBytes  int64 = 2 << 20   // 单模板文件上限 2 MiB
	syncMaxTotalBytes int64 = 256 << 20 // 累计解压总量上限 256 MiB
	syncMaxEntries          = 50000     // 模板文件条目上限
)

// rejectSymlinkInPath 校验 root 下直到 target 的所有已存在路径段均非符号链接，
// 防止覆盖目标或中间目录的符号链接写到镜像目录之外。
func rejectSymlinkInPath(root, target string) error {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("路径越界: %s", target)
	}
	if fi, lerr := os.Lstat(absRoot); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝写入符号链接目录: %s", absRoot)
	}
	cur := absRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				break
			}
			return lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("拒绝写入符号链接路径: %s", cur)
		}
	}
	return nil
}

// SyncFromTar 把官方模板库 tar.gz 流镜像到 outDir/（按类别子目录）。
//
// 上游两种目录布局都要认：
//   - main（当前）：http/<类别>/… 与 network/dns/ssl/…（osint、token-spray 等类别不收录）；
//   - master（2023 旧布局）：<类别>/… 直接挂在根下，无 http/ 这一层。
//
// 落盘统一为 outDir/http/<类别>/… 与 outDir/<协议顶层>/…。
// file/headless/workflows 等引擎不支持或与无害验证定位不符的类别不镜像。
// 同时删除镜像中已不存在的文件（上游会下架），多次执行收敛为镜像语义。
// 返回（保留数，删除数）。tar 根目录名任意（codeload 为 repo-branch）。
func SyncFromTar(r io.Reader, outDir string) (int, int, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return 0, 0, fmt.Errorf("gzip: %w", err)
	}
	defer gz.Close()

	// 类别 → 落盘根目录：http 类统一 http/<类别>/；协议类各自独立顶层目录
	// out/<顶层>/（根目录互不重叠，剪枝才能按根安全圈定）。协议类的 keep
	// rel 不含顶层前缀（根即顶层）。
	bases := map[string]string{
		"http":    filepath.Join(outDir, "http"),
		"network": filepath.Join(outDir, "network"),
		"dns":     filepath.Join(outDir, "dns"),
		"ssl":     filepath.Join(outDir, "ssl"),
	}
	keep := map[string]map[string]bool{} // 落盘根 → 相对斜杠路径集合
	for b := range bases {
		keep[b] = map[string]bool{}
	}

	tr := tar.NewReader(gz)
	var totalBytes int64
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, 0, fmt.Errorf("tar: %w", err)
		}
		name := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(name, ".yaml") {
			continue
		}
		rel := name
		if i := strings.IndexByte(rel, '/'); i >= 0 {
			rel = rel[i+1:] // 去 tar 根目录（repo-branch）
		} else {
			continue
		}
		top, rest, ok := strings.Cut(rel, "/")
		if !ok {
			continue
		}
		if top == "http" { // main 布局：http/<类别>/…
			cat, sub, ok := strings.Cut(rest, "/")
			if !ok {
				continue
			}
			top, rest = cat, sub
		}
		base, isHTTP := "http", includeTop[top]
		if !isHTTP && !netTop[top] {
			continue // 未收录类别
		}
		if !isHTTP {
			base = top
		}
		rel = top + "/" + rest
		if !isHTTP {
			rel = rest // 协议根即顶层目录，rel 不再带前缀
		}
		entries++
		if entries > syncMaxEntries {
			return 0, 0, fmt.Errorf("tar 模板条目超过上限（>%d），已中止", syncMaxEntries)
		}
		if hdr.Size < 0 || hdr.Size > syncMaxFileBytes {
			return 0, 0, fmt.Errorf("模板 %s 超过单文件上限（>%dB），已中止", rel, syncMaxFileBytes)
		}
		if totalBytes+hdr.Size > syncMaxTotalBytes {
			return 0, 0, fmt.Errorf("tar 累计解压将超过上限（>%dB），已中止", syncMaxTotalBytes)
		}
		dst := filepath.Join(bases[base], filepath.FromSlash(rel))
		if err := rejectSymlinkInPath(bases[base], dst); err != nil {
			return 0, 0, fmt.Errorf("目标路径不安全（%s）: %w", rel, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return 0, 0, err
		}
		// 再次校验目标文件本身不是符号链接（防止在目录创建后/并发前存在符号链接）。
		if fi, lerr := os.Lstat(dst); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return 0, 0, fmt.Errorf("拒绝覆盖符号链接目标: %s", rel)
		}
		f, err := os.Create(dst)
		if err != nil {
			return 0, 0, err
		}
		written, cerr := io.Copy(f, io.LimitReader(tr, syncMaxFileBytes+1))
		closeErr := f.Close()
		if cerr != nil {
			_ = os.Remove(dst)
			return 0, 0, fmt.Errorf("写 %s: %w", rel, cerr)
		}
		if closeErr != nil {
			_ = os.Remove(dst)
			return 0, 0, fmt.Errorf("写 %s: %w", rel, closeErr)
		}
		if written > syncMaxFileBytes {
			_ = os.Remove(dst)
			return 0, 0, fmt.Errorf("模板 %s 实际解压超过单文件上限（>%dB），已中止", rel, syncMaxFileBytes)
		}
		totalBytes += written
		if totalBytes > syncMaxTotalBytes {
			_ = os.Remove(dst)
			return 0, 0, fmt.Errorf("tar 累计解压超过上限（>%dMB），已中止", syncMaxTotalBytes/(1<<20))
		}
		keep[base][rel] = true
	}
	total := 0
	for _, m := range keep {
		total += len(m)
	}
	if total == 0 {
		return 0, 0, fmt.Errorf("tar 包内未找到可镜像的模板")
	}

	// 镜像剪枝：磁盘上有、镜像里没有的 yaml 删除（含空目录清理）
	removed := 0
	for base, root := range bases {
		var stale []string
		filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return nil
			}
			rel = filepath.ToSlash(rel)
			if !keep[base][rel] {
				stale = append(stale, p)
			}
			return nil
		})
		sort.Strings(stale)
		for _, p := range stale {
			if os.Remove(p) == nil {
				removed++
			}
		}
		pruneEmptyDirs(root)
	}
	return total, removed, nil
}

// includeTop 镜像收录的 HTTP 类别（上游顶层目录名 → 收录）。
// 排除：file/headless（引擎不可执行）、token-spray（令牌喷洒，与无害
// 验证定位不符）、workflows（编排元模板）。
var includeTop = map[string]bool{
	"cves":             true,
	"exposed-panels":   true,
	"technologies":     true,
	"vulnerabilities":  true,
	"misconfiguration": true,
	"exposures":        true,
	"default-logins":   true,
	"takeovers":        true,
	"miscellaneous":    true,
	"fuzzing":          true,
	"cnvd":             true,
}

// netTop 协议模板类别（3.0 起引擎经 internal/netx 可执行）。
var netTop = map[string]bool{
	"network": true,
	"dns":     true,
	"ssl":     true,
}

// pruneEmptyDirs 自底向上删除空目录（镜像剪枝后残留）。
func pruneEmptyDirs(root string) {
	var dirs []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, werr error) error {
		if werr == nil && d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- { // 深度优先逆序：先删子目录
		_ = os.Remove(dirs[i]) // 非空时 Remove 失败，忽略
	}
}
