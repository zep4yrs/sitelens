package sitelens

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompilePatsLiteralFastPath(t *testing.T) {
	pats := compilePats([]string{"wp-content", "", `WordPress[\s-]?([\d.]+)?`})
	if len(pats) != 2 {
		t.Fatalf("空模式应被丢弃: %d", len(pats))
	}
	if !pats[0].isLit || pats[0].lit != "wp-content" {
		t.Fatalf("纯字面量应走快路径: %+v", pats[0])
	}
	if pats[1].isLit || pats[1].gateTree == nil {
		t.Fatalf("正则应挂语法树必含字面量门控: %+v", pats[1])
	}
	if pats[1].gateTree.missIn("powered by wordpress 6.4") {
		t.Fatalf("gateTree 不应误跳真实命中: %+v", pats[1].gateTree)
	}
	if !pats[1].gateTree.missIn("plain static page") {
		t.Fatalf("gateTree 应跳过不含 wordpress 的正文: %+v", pats[1].gateTree)
	}
}

// TestGateTreeFixesEscapedAndQuantifierFalseSkips 回归：旧 literalGate 会把
// `\s`/`\d`/`\b` 转义字符类当字面量、忽略 `?`/`*` 量词以及嵌套分组，
// 导致大量真实正则（Magento/React/Tomcat/BigIP/WordPress\s* 等）被永久静默误杀。
func TestGateTreeFixesEscapedAndQuantifierFalseSkips(t *testing.T) {
	cases := []struct {
		name  string
		rules map[string]any
		ev    *Evidence
		ver   string
	}{
		{
			name:  "escaped-whitespace-in-html",
			rules: map[string]any{"html": []string{`WordPress\s*([\d.]+)?`}},
			ev:    &Evidence{Body: `<p>WordPress 6.5.2</p>`},
			ver:   "6.5.2",
		},
		{
			name:  "optional-char-before-quantifier",
			rules: map[string]any{"html": []string{`https?://cdn\.example\.org/sdk\.js`}},
			ev:    &Evidence{Body: `<script src="http://cdn.example.org/sdk.js"></script>`},
		},
		{
			name:  "nested-group-in-header",
			rules: map[string]any{"headers": map[string][]string{"Server": {`Apache(?:-Coyote| Tomcat)(?:/([\d.]+))?`}}},
			ev:    &Evidence{Headers: map[string]string{"Server": "Apache-Coyote/1.1"}},
			ver:   "1.1",
		},
		{
			name:  "escaped-word-boundary-in-cookie",
			rules: map[string]any{"cookies": []string{`\bBIGipServer\w+`}},
			ev:    &Evidence{CookieNames: []string{"BIGipServerPoolA"}},
		},
		{
			name:  "escaped-digit-in-inline",
			rules: map[string]any{"scripts": map[string]any{"content": []string{`React\d+Render`}}},
			ev:    &Evidence{Body: `<script>window.React18Render()</script>`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			techs, err := LoadTechnologiesFrom(mustRules(t, tc.rules))
			if err != nil {
				t.Fatal(err)
			}
			ps := buildLitPrescreen(techs)
			for _, hits := range [][]Hit{Match(techs, tc.ev), MatchPrescreen(techs, tc.ev, ps)} {
				if len(hits) != 1 {
					t.Fatalf("应命中 1 条，实际 %+v", hits)
				}
				if tc.ver != "" && hits[0].Version != tc.ver {
					t.Fatalf("版本 = %q，期望 %q", hits[0].Version, tc.ver)
				}
			}
		})
	}
}

// TestSrcOnlyFingerprintMatchesMixedCase 回归：仅声明 scripts.src（无 html/inline）
// 的指纹必须正常参与匹配，且混合大小写 URL 也能命中。
func TestSrcOnlyFingerprintMatchesMixedCase(t *testing.T) {
	raw := mustRules(t, map[string]any{
		"scripts": map[string]any{
			"src": []string{`alpine(?:js)?(?:/([\d.]+))?`, `/Assets/Alpine.min.js`},
		},
	})
	techs, err := LoadTechnologiesFrom(raw)
	if err != nil {
		t.Fatal(err)
	}
	ev := &Evidence{
		ScriptSrcs: []string{"https://CDN.Example.com/Static/AlpineJS/3.13.5/cdn.min.js"},
	}
	hits := Match(techs, ev)
	if len(hits) != 1 || hits[0].Version != "3.13.5" {
		t.Fatalf("仅 scripts.src 指纹应命中且抽取版本，实际 %+v", hits)
	}
	ps := buildLitPrescreen(techs)
	hitsPS := MatchPrescreen(techs, ev, ps)
	if len(hitsPS) != 1 || hitsPS[0].Version != "3.13.5" {
		t.Fatalf("MatchPrescreen 下仅 scripts.src 指纹应命中，实际 %+v", hitsPS)
	}
}

// TestLoadFromPreservesWebsiteAndSkipsInvalidMetaRegex 回归：
// 1) loadFrom 必须保留 Technology.Website（Matcher.Match 依赖此字段）；
// 2) rules.Meta 中的非法正则必须跳过而不是 panic。
func TestLoadFromPreservesWebsiteAndSkipsInvalidMetaRegex(t *testing.T) {
	raw := json.RawMessage(`{"technologies":[
		{"name":"WebTech","cats":["JS"],"conf":80,"website":"https://webtech.example",
		 "rules":{"scripts":{"src":["webtech\\.min\\.js"]}}},
		{"name":"BadMeta","cats":["CMS"],"conf":50,"website":"https://bad.example",
		 "rules":{"meta":{"generator":"[unclosed-regex","author":"valid-author"}}}
	]}`)
	techs, err := LoadTechnologiesFrom(raw)
	if err != nil {
		t.Fatalf("非法 meta 正则不应导致加载报错或 panic: %v", err)
	}
	m := &Matcher{techs: techs, byName: map[string]*compiledTech{}}
	for _, ct := range techs {
		m.byName[ct.tech.Name] = ct
	}
	m.litPS = buildLitPrescreen(techs)

	ev := &Evidence{
		ScriptSrcs: []string{"https://cdn.example/WebTech.min.js"},
		Metas:      map[string]string{"author": "valid-author"},
	}
	hits := m.Match(ev)
	if len(hits) != 2 {
		t.Fatalf("应命中 2 条，实际 %+v", hits)
	}
	gotWeb := map[string]string{}
	for _, h := range hits {
		gotWeb[h.Name] = h.Website
	}
	if gotWeb["WebTech"] != "https://webtech.example" {
		t.Fatalf("WebTech Website 丢失: %q", gotWeb["WebTech"])
	}
	if gotWeb["BadMeta"] != "https://bad.example" {
		t.Fatalf("BadMeta 合法 meta 规则应继续生效并保留 Website: %q", gotWeb["BadMeta"])
	}
}

// TestLibraryRealFingerprintsSmoke 回归：真实指纹库里仅靠 scripts.src 的 Alpine.js
// 以及曾受旧 literalGate 误伤的正则指纹能被正常命中。
func TestLibraryRealFingerprintsSmoke(t *testing.T) {
	techs := loadTestTechs(t)
	ps := buildLitPrescreen(techs)
	ev := &Evidence{
		ScriptSrcs: []string{"https://cdn.jsdelivr.net/npm/alpinejs@3.14.1/dist/cdn.min.js"},
	}
	hits := MatchPrescreen(techs, ev, ps)
	foundAlpine := false
	for _, h := range hits {
		if strings.EqualFold(h.Name, "Alpine.js") {
			foundAlpine = true
		}
	}
	if !foundAlpine {
		t.Fatalf("真实库中 Alpine.js（纯 scripts.src 通道）未被命中，hits=%+v", hits)
	}
}

func TestGateDoesNotSkipRealMatches(t *testing.T) {
	// 门控后正则通道仍要能命中并抽版本
	raw := mustRules(t, map[string]any{
		"html": []string{`SiteLens[ /]?v?([\d.]+)`},
	})
	techs, err := LoadTechnologiesFrom(raw)
	if err != nil {
		t.Fatal(err)
	}
	ev := &Evidence{
		Headers: map[string]string{},
		Metas:   map[string]string{},
		Body:    "<p>powered by SiteLens v3.2.1 today</p>",
	}
	hits := Match(techs, ev)
	if len(hits) != 1 || hits[0].Version != "3.2.1" {
		t.Fatalf("门控不应影响命中与版本抽取: %+v", hits)
	}
	// 门控字面量不在正文：正则必须被跳过且不误命中
	ev.Body = "<p>nothing relevant</p>"
	if hits := Match(techs, ev); len(hits) != 0 {
		t.Fatalf("无门控字面量不应命中: %+v", hits)
	}
}

func mustRules(t *testing.T, rules map[string]any) json.RawMessage {
	t.Helper()
	box := map[string]any{
		"technologies": []map[string]any{
			{"name": "TestTech", "cats": []string{"misc"}, "conf": 50, "rules": rules},
		},
	}
	b, err := json.Marshal(box)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// LoadTechnologiesFrom 供测试从内存 JSON 加载（绕开文件路径）。
func LoadTechnologiesFrom(data json.RawMessage) ([]*compiledTech, error) {
	return loadFrom(data)
}
