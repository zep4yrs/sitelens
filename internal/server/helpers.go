// server 辅助：指纹元数据 / zip 安全解压 / 登录爆破 HTTP 适配。
package server

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/config"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// techMeta 指纹库统计元数据。
type techMeta struct {
	cats  []string
	count int
}

// loadTechMeta 读 technologies.json 的类别全集与条数（统计/CSV 用）。
func loadTechMeta(cfg *config.Config) (techMeta, error) {
	data, err := os.ReadFile(cfg.Intel.TechnologiesPath)
	if err != nil {
		return techMeta{}, err
	}
	var box struct {
		Technologies []struct {
			Name string   `json:"name"`
			Cats []string `json:"cats"`
		} `json:"technologies"`
	}
	if err := json.Unmarshal(data, &box); err != nil {
		return techMeta{}, err
	}
	seen := map[string]bool{}
	var cats []string
	for _, t := range box.Technologies {
		for _, c := range t.Cats {
			if !seen[c] {
				seen[c] = true
				cats = append(cats, c)
			}
		}
	}
	return techMeta{cats: cats, count: len(box.Technologies)}, nil
}

// extractZip zip 安全解压：拒绝绝对路径与 .. 穿越、跳过符号链接条目、
// 单文件与累计解压总量双重受限（防压缩炸弹撑爆磁盘）。
func extractZip(f io.ReaderAt, size int64, dir string, maxFileBytes int64) error {
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return fmt.Errorf("无法读取 zip：%v", err)
	}
	if maxFileBytes <= 0 {
		maxFileBytes = 8 << 20
	}
	const maxTotalBytes = 400 << 20 // 累计解压预算：400MB（压缩炸弹防护）
	const maxEntries = 2000         // 条目数上限：防海量小文件 IO/inode 放大
	var totalBytes, actualTotal int64
	entries := 0
	for _, zf := range zr.File {
		name := filepath.Clean(zf.Name)
		if strings.Contains(name, "..") || filepath.IsAbs(name) {
			continue // zip-slip 防护
		}
		// 符号链接条目跳过：防写入后成为越界读跳板
		if zf.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if zf.FileInfo().IsDir() {
			entries++
			if entries > maxEntries {
				return fmt.Errorf("条目数超过上限（>%d），已中止", maxEntries)
			}
			_ = os.MkdirAll(filepath.Join(dir, name), 0o755)
			continue
		}
		if uint64(maxFileBytes) < zf.UncompressedSize64 {
			continue // 单文件超限
		}
		entries++
		if entries > maxEntries {
			return fmt.Errorf("条目数超过上限（>%d），已中止", maxEntries)
		}
		totalBytes += int64(zf.UncompressedSize64)
		if totalBytes > maxTotalBytes {
			return fmt.Errorf("累计解压量超限（>%dMB），已中止", maxTotalBytes/(1<<20))
		}
		target := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			continue
		}
		// O_EXCL：已存在文件不覆盖（防与其他条目竞态覆盖）
		dst, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			rc.Close()
			continue
		}
		// 预算按**实际解压字节**扣减：zip 头里的 UncompressedSize 是攻击者
		// 可控字段，谎报 1 字节就能让上面的累计预算形同虚设（实测 330KB 的
		// 包可落地 320MB）。写盘量以 io.Copy 的返回值为准，超限即中止。
		written, cerr := io.Copy(dst, io.LimitReader(rc, maxFileBytes+1))
		dst.Close()
		rc.Close()
		if cerr != nil {
			_ = os.Remove(target)
			continue
		}
		if written > maxFileBytes {
			_ = os.Remove(target) // 实际解压超过单文件上限：不留半个文件
			continue
		}
		actualTotal += written
		if actualTotal > maxTotalBytes {
			return fmt.Errorf("累计解压量超限（>%dMB），已中止", maxTotalBytes/(1<<20))
		}
	}
	return nil
}

// httpPoster 把 httpx 客户端适配为 loginbrute.Poster。
type httpPoster struct{ c *httpx.Client }

func (h *httpPoster) GetSmall(rawURL string) (int, string, error) {
	r, err := h.c.GetDirect(rawURL)
	if err != nil || r == nil {
		return 0, "", err
	}
	return r.Status, r.Body, nil
}

func (h *httpPoster) PostForm(rawURL string, fields map[string]string) (int, string, error) {
	r, err := h.c.PostForm(rawURL, fields)
	if err != nil || r == nil {
		return 0, "", err
	}
	return r.Status, r.Body, nil
}

// PostJSON JSON API 提交适配。
func (h *httpPoster) PostJSON(rawURL, body string) (int, string, error) {
	r, err := h.c.PostJSON(rawURL, body)
	if err != nil || r == nil {
		return 0, "", err
	}
	return r.Status, r.Body, nil
}

// PostFormResponse / PostJSONResponse：实现 loginbrute 可选 ResponsePoster /
// JSONResponsePoster，让命中证据带 Set-Cookie / Location（成功证据四件套）。
func (h *httpPoster) PostFormResponse(rawURL string, fields map[string]string) (int, string, http.Header, error) {
	r, err := h.c.PostForm(rawURL, fields)
	if err != nil || r == nil {
		return 0, "", nil, err
	}
	return r.Status, r.Body, responseHeader(r), nil
}

func (h *httpPoster) PostJSONResponse(rawURL, body string) (int, string, http.Header, error) {
	r, err := h.c.PostJSON(rawURL, body)
	if err != nil || r == nil {
		return 0, "", nil, err
	}
	return r.Status, r.Body, responseHeader(r), nil
}

// responseHeader 把 httpx.Response 的响应头/Set-Cookie 转成 http.Header（证据用）。
func responseHeader(r *httpx.Response) http.Header {
	if r == nil {
		return nil
	}
	h := make(http.Header, len(r.Headers)+1)
	for k, v := range r.Headers {
		h.Set(k, v)
	}
	for _, sc := range r.SetCookies {
		h.Add("Set-Cookie", sc)
	}
	return h
}
