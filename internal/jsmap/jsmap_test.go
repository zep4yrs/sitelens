package jsmap

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/htmlx"
	"cnb.cool/feng-qiao/sitelens/internal/httpx"
)

// fakeFetcher bundle 内容表。
type fakeFetcher struct {
	responses map[string]string
}

func (f *fakeFetcher) FetchBytes(rawURL string) ([]byte, error) {
	if body, ok := f.responses[rawURL]; ok {
		return []byte(body), nil
	}
	return nil, nil
}

const bundleJS = `var x=1;//# sourceMappingURL=app.js.map
fetch("/api/v1/users");axios.post("/rest/orders/create");var p="/api/v2/profile";`

const mapJSON = `{"version":3,"sources":["src/index.ts"],"mappings":"AAAA"}`

func TestRunDetectsSourcemapAndEndpoints(t *testing.T) {
	f := &fakeFetcher{responses: map[string]string{
		"http://t.local/static/app.js":     bundleJS,
		"http://t.local/static/app.js.map": mapJSON,
	}}
	doc := htmlx.Parse(`<html><script src="/static/app.js"></script></html>`)
	findings, endpoints := Run(f, "http://t.local/", doc, 4)

	foundMap := false
	for _, fd := range findings {
		if fd.Check == "sourcemap-leak" && fd.Src == "js" {
			foundMap = true
			if fd.URL != "http://t.local/static/app.js.map" {
				t.Fatalf("map URL 解析失败: %s", fd.URL)
			}
		}
	}
	if !foundMap {
		t.Fatalf("sourcemap 泄露未命中: %+v", findings)
	}
	apiCount, smCount := 0, 0
	for _, ep := range endpoints {
		switch ep.Kind {
		case "api":
			apiCount++
		case "sourcemap":
			smCount++
		}
	}
	if apiCount != 3 {
		t.Fatalf("API 端点应为 3: %+v", endpoints)
	}
	if smCount != 1 {
		t.Fatalf("sourcemap 端点应为 1: %+v", endpoints)
	}
}

func TestRunMissingMapIsSilent(t *testing.T) {
	f := &fakeFetcher{responses: map[string]string{
		"http://t.local/static/app.js": `//# sourceMappingURL=missing.js.map`,
	}}
	doc := htmlx.Parse(`<html><script src="/static/app.js"></script></html>`)
	findings, _ := Run(f, "http://t.local/", doc, 4)
	if len(findings) != 0 {
		t.Fatalf("map 拉取失败不应误报: %+v", findings)
	}
}

func TestRunCapBundles(t *testing.T) {
	f := &fakeFetcher{responses: map[string]string{}}
	var page strings.Builder
	page.WriteString("<html>")
	for i := 0; i < 10; i++ {
		page.WriteString(`<script src="/static/b` + string(rune('a'+i)) + `.js"></script>`)
	}
	page.WriteString("</html>")
	doc := htmlx.Parse(page.String())
	requests := 0
	counting := countingFetcher{inner: f, n: &requests}
	_, _ = Run(&counting, "http://t.local/", doc, 4)
	if requests != 4 {
		t.Fatalf("bundle 上限应为 4 次拉取: %d", requests)
	}
}

type countingFetcher struct {
	inner Fetcher
	n     *int
}

func (c *countingFetcher) FetchBytes(u string) ([]byte, error) {
	*c.n++
	return c.inner.FetchBytes(u)
}

// TestRunSkipsCrossOriginScriptsAndMaps 回归：外域 CDN 脚本与外域 sourceMappingURL
// 必须被跳过（不发请求、不消耗 maxBundles 预算），仅扫同源资产。
func TestRunSkipsCrossOriginScriptsAndMaps(t *testing.T) {
	var fetched []string
	f := &recordFetcher{
		responses: map[string]string{
			"http://t.local/static/app.js":     `//# sourceMappingURL=https://evil.example/app.js.map` + "\n" + `fetch("/api/v1/ok");`,
			"https://evil.example/app.js.map":  mapJSON,
			"https://cdn.example.com/lib.js":   bundleJS,
			"http://t.local:8080/otherport.js": bundleJS,
		},
		log: &fetched,
	}
	doc := htmlx.Parse(`<html>
<script src="https://cdn.example.com/lib.js"></script>
<script src="http://t.local:8080/otherport.js"></script>
<script src="/static/app.js"></script>
</html>`)
	findings, endpoints := Run(f, "http://t.local/", doc, 1)
	if len(fetched) != 1 || fetched[0] != "http://t.local/static/app.js" {
		t.Fatalf("应仅请求同源 /static/app.js，实际请求 %v", fetched)
	}
	if len(findings) != 0 {
		t.Fatalf("外域 sourceMappingURL 不应请求或报泄露: %+v", findings)
	}
	if len(endpoints) != 1 || endpoints[0].Endpoint != "/api/v1/ok" {
		t.Fatalf("同源脚本 API 端点应正常提取: %+v", endpoints)
	}
}

type recordFetcher struct {
	responses map[string]string
	log       *[]string
}

func (r *recordFetcher) FetchBytes(u string) ([]byte, error) {
	*r.log = append(*r.log, u)
	if body, ok := r.responses[u]; ok {
		return []byte(body), nil
	}
	return nil, nil
}

// TestRunRejects404AndNonSourceMapJSON 回归：
// 1) httpxFetch 对非 200（如 404 JSON 错误页）返回 nil，不触发 sourcemap-leak；
// 2) 即使返回 200，非 SourceMap 结构 JSON（如 {"error":"not found"} 或 []）也不得误报。
func TestRunRejects404AndNonSourceMapJSON(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app404.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`//# sourceMappingURL=app404.js.map`))
	})
	mux.HandleFunc("/app404.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(mapJSON)) // 即使 404 返回合法 map JSON 也不应报泄露
	})
	mux.HandleFunc("/appbad.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`//# sourceMappingURL=appbad.js.map`))
	})
	mux.HandleFunc("/appbad.js.map", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":"not found","code":404}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client := httpx.New(0)
	defer client.Close()
	doc := htmlx.Parse(`<html><script src="/app404.js"></script><script src="/appbad.js"></script></html>`)
	findings, _ := Run(NewFetcher(client), srv.URL+"/", doc, 4)
	if len(findings) != 0 {
		t.Fatalf("404 响应与非 SourceMap JSON 不应报 sourcemap-leak: %+v", findings)
	}
}
