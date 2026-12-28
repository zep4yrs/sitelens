//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	mbYesNo                   = 0x00000004
	mbIconWarning             = 0x00000030
	idYes                     = 6
	createNoWindow            = 0x08000000
	fileAttributeReparsePoint = 0x00000400
	invalidFileAttributes     = 0xffffffff
)

var messageBox = syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
var getFileAttributes = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileAttributesW")

type receipt struct {
	ProductID string            `json:"ProductId"`
	Hashes    map[string]string `json:"Hashes"`
}

func main() {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	root := filepath.Clean(filepath.Dir(executable))
	if !confirm(root) {
		return
	}
	runHidden("taskkill.exe", "/IM", "sitelens.exe", "/F", "/T")
	runHidden("taskkill.exe", "/IM", "sitelens-engine.exe", "/F", "/T")
	removeOwnedFiles(root, executable)
	removeShellEntries()
	scheduleSelfRemoval(root, executable)
}

func confirm(root string) bool {
	title, _ := syscall.UTF16PtrFromString("卸载 SiteLens")
	body, _ := syscall.UTF16PtrFromString("将移除 SiteLens 程序文件和快捷方式。\n已修改的程序文件会保留。\n\n扫描记录、配置和情报覆盖项保留在用户数据目录。\n\n继续卸载吗？")
	result, _, _ := messageBox.Call(0, uintptr(unsafe.Pointer(body)), uintptr(unsafe.Pointer(title)), uintptr(mbYesNo|mbIconWarning))
	return int(result) == idYes
}

func removeOwnedFiles(root, executable string) {
	path := filepath.Join(root, ".sitelens-install.json")
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 8192 {
		return
	}
	var r receipt
	if json.Unmarshal(raw, &r) != nil || r.ProductID != "top.feng-qiao.sitelens" || len(r.Hashes) == 0 {
		return
	}
	names := make([]string, 0, len(r.Hashes))
	for name := range r.Hashes {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, name := range names {
		if filepath.IsAbs(name) || strings.Contains(name, `\`) || strings.Contains(name, ":") {
			continue
		}
		file, safe := packagePath(root, name)
		if !safe || strings.EqualFold(file, executable) {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(data))
		if strings.EqualFold(sum, r.Hashes[name]) {
			_ = os.Remove(file)
		}
	}
	_ = os.Remove(path)
}

func packagePath(root, relative string) (string, bool) {
	root = filepath.Clean(root)
	if hasReparsePoint(root) {
		return "", false
	}
	current := root
	for _, part := range strings.Split(relative, "/") {
		if part == "" || part == "." || part == ".." {
			return "", false
		}
		current = filepath.Join(current, part)
		if hasReparsePoint(current) {
			return "", false
		}
	}
	rel, err := filepath.Rel(root, current)
	return current, err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func hasReparsePoint(path string) bool {
	wide, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	attr, _, _ := getFileAttributes.Call(uintptr(unsafe.Pointer(wide)))
	return uint32(attr) != invalidFileAttributes && uint32(attr)&fileAttributeReparsePoint != 0
}

func removeShellEntries() {
	runHidden("reg.exe", "delete", `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\SiteLens`, "/f", "/reg:64")
	runHidden("reg.exe", "delete", `HKLM\Software\SiteLens`, "/f", "/reg:64")
	programs := os.Getenv("ProgramData")
	if programs != "" {
		menu := filepath.Join(programs, "Microsoft", "Windows", "Start Menu", "Programs", "SiteLens")
		_ = os.Remove(filepath.Join(menu, "SiteLens 站点透视.lnk"))
		_ = os.Remove(filepath.Join(menu, "卸载 SiteLens.lnk"))
		_ = os.Remove(menu)
	}
	if public := os.Getenv("PUBLIC"); public != "" {
		_ = os.Remove(filepath.Join(public, "Desktop", "SiteLens 站点透视.lnk"))
	}
}

func runHidden(program string, args ...string) {
	cmd := exec.Command(program, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Run()
}

func scheduleSelfRemoval(root, executable string) {
	quotedRoot := strings.ReplaceAll(root, "'", "''")
	quotedExe := strings.ReplaceAll(executable, "'", "''")
	script := fmt.Sprintf(`Start-Sleep -Seconds 2; Remove-Item -LiteralPath '%s' -Force -ErrorAction SilentlyContinue; $root='%s'; Get-ChildItem -LiteralPath $root -Directory -Recurse -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending | ForEach-Object { if (-not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } }; if (-not (Get-ChildItem -LiteralPath $root -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) { Remove-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue }`, quotedExe, quotedRoot)
	units := syscall.StringToUTF16(script)
	utf16 := make([]byte, (len(units)-1)*2)
	for i, unit := range units[:len(units)-1] {
		utf16[i*2] = byte(unit)
		utf16[i*2+1] = byte(unit >> 8)
	}
	encoded := base64.StdEncoding.EncodeToString(utf16)
	cmd := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	_ = cmd.Start()
}
