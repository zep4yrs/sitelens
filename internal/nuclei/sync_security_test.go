package nuclei

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSyncFromTarRejectsOversizedFile 验证单模板文件超过 syncMaxFileBytes 时被拒绝。
func TestSyncFromTarRejectsOversizedFile(t *testing.T) {
	out := t.TempDir()
	big := strings.Repeat("A", int(syncMaxFileBytes)+64)
	tarball := buildTestTar(t, map[string]string{
		"nuclei-templates-main/http/cves/big.yaml": big,
	})
	f, err := os.Open(tarball)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := SyncFromTar(f, out); err == nil {
		t.Fatal("超过单文件上限的 tar 模板应报错拒绝")
	}
}

// TestSyncFromTarRejectsTotalBytesAndEntryLimit 验证总解压字节上限与条目数上限。
func TestSyncFromTarRejectsTotalBytesAndEntryLimit(t *testing.T) {
	oldTotal, oldEntries := syncMaxTotalBytes, syncMaxEntries
	t.Cleanup(func() {
		syncMaxTotalBytes = oldTotal
		syncMaxEntries = oldEntries
	})

	// 1) 总解压字节超限
	syncMaxTotalBytes = 100
	syncMaxEntries = 100
	tarball := buildTestTar(t, map[string]string{
		"nuclei-templates-main/http/cves/a.yaml": strings.Repeat("a", 60),
		"nuclei-templates-main/http/cves/b.yaml": strings.Repeat("b", 60),
	})
	f, err := os.Open(tarball)
	if err != nil {
		t.Fatal(err)
	}
	_, _, syncErr := SyncFromTar(f, t.TempDir())
	_ = f.Close()
	if syncErr == nil {
		t.Fatal("累计解压超过 syncMaxTotalBytes 应报错拒绝")
	}

	// 2) 条目数超限
	syncMaxTotalBytes = oldTotal
	syncMaxEntries = 3
	files := map[string]string{}
	for i := 0; i < 4; i++ {
		files[fmt.Sprintf("nuclei-templates-main/http/cves/t%d.yaml", i)] = "id: ok\n"
	}
	tarball2 := buildTestTar(t, files)
	f2, err := os.Open(tarball2)
	if err != nil {
		t.Fatal(err)
	}
	_, _, syncErr2 := SyncFromTar(f2, t.TempDir())
	_ = f2.Close()
	if syncErr2 == nil {
		t.Fatal("条目数超过 syncMaxEntries 应报错拒绝")
	}
}

// TestSyncFromTarRejectsSymlinkTarget 验证目标位置存在符号链接时拒绝覆盖，
// 防止通过预置符号链接将模板写到镜像目录之外。
func TestSyncFromTarRejectsSymlinkTarget(t *testing.T) {
	out := t.TempDir()
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "victim.yaml")
	if err := os.WriteFile(outsideFile, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkDst := filepath.Join(out, "http", "cves", "evil.yaml")
	if err := os.MkdirAll(filepath.Dir(linkDst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, linkDst); err != nil {
		t.Skipf("当前系统环境不支持创建符号链接（跳过）: %v", err)
	}

	tarball := buildTestTar(t, map[string]string{
		"nuclei-templates-main/http/cves/evil.yaml": "id: overwritten\n",
	})
	f, err := os.Open(tarball)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := SyncFromTar(f, out); err == nil {
		t.Fatal("目标为符号链接时 SyncFromTar 必须拒绝")
	}
	got, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("外部文件被通过符号链接改写: %q", string(got))
	}
}
