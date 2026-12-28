package autofix

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

type scenario struct {
	name, rule, file, source string
	line                     int
	replacement              string
}

func fixtures() []scenario {
	return []scenario{
		{"TLS", "GO-TLS", "pkg/view.go", "package view\nimport \"crypto/tls\"\nvar cfg = &tls.Config{\n\tInsecureSkipVerify: true,\n}\n", 4, "InsecureSkipVerify: false"},
		{"Go random", "GO-WEAKRAND", "bytes.go", "package view\nimport \"math/rand\"\nfunc fill(buf []byte) (int,error) {\n return rand.Read(buf)\n}\n", 4, "cryptorand.Read(buf)"},
		{"Go streaming", "GO-HASH", "digest.go", "package view\nimport \"crypto/md5\"\nfunc digest() {\n h := md5.New()\n _ = h\n}\n", 4, "sha256.New()"},
		{"Java constructor", "JAVA-WEAKRAND", "Reader.java", "import java.util.Random;\nclass Reader {\n private final Random rng = new Random();\n}\n", 3, "new java.security.SecureRandom()"},
		{"Java policy", "JAVA-DESER", "Reader.java", "Object value = stream.readObject();\n", 1, ""},
		{"TS browser", "TS-WEAKRAND", "reader.ts", "const doc = window.document;\nconst sample = Math.random();\n", 2, "globalThis.crypto.getRandomValues"},
		{"TS data", "TS-EVAL", "data.ts", "const data = eval(jsonText);", 1, "JSON.parse(jsonText)"},
		{"JS data", "JS-EVAL", "data.js", "const data = eval(jsonText);", 1, "JSON.parse(jsonText)"},
		{"PHP routes", "PHP-INCLUDE", "view.php", "<?php\ninclude $page;\n", 2, ""},
		{"YAML", "PY-PICKLE", "配置/阅读器.py", "import yaml\r\nconfig = yaml.load(data)\r\n", 2, "yaml.safe_load(data)"},
		{"pickle", "PY-PICKLE", "reader.py", "result = pickle.loads(data)\n", 1, ""},
	}
}
func propose(c scenario) Suggestion {
	s := NewSource(c.file, []byte(c.source))
	return s.Suggest(Issue{File: c.file, Line: c.line, Snippet: strings.TrimSpace(s.at(c.line)), Rule: c.rule, Fingerprint: c.name})
}
func TestAutoFixProposals(t *testing.T) {
	for _, c := range fixtures() {
		t.Run(c.name, func(t *testing.T) {
			a := propose(c)
			if a.Verified || a.Summary == "" || a.Check == "" || a.Reason == "" {
				t.Fatalf("incomplete review metadata: %#v", a)
			}
			if c.replacement == "" {
				if a.Diff != "" || len(a.Edits) != 0 || a.Confidence != "medium" {
					t.Fatal("manual guidance emitted code")
				}
				return
			}
			if a.Confidence != "high" || !strings.HasPrefix(a.Diff, "--- a/"+c.file+"\n+++ b/"+c.file+"\n@@ ") || !strings.Contains(a.Diff, c.replacement) {
				t.Fatalf("missing proposal: %#v", a)
			}
			if strings.HasSuffix(c.file, ".go") {
				lines := strings.Split(c.source, "\n")
				for _, edit := range a.Edits {
					lines[edit.Line-1] = edit.After
				}
				if _, err := parser.ParseFile(token.NewFileSet(), c.file, strings.Join(lines, "\n"), 0); err != nil {
					t.Fatalf("invalid Go: %v", err)
				}
			}
			if strings.Contains(c.source, "\r\n") && !strings.Contains(a.Diff, "safe_load(data)\r\n") {
				t.Fatal("CRLF not preserved")
			}
			if !strings.HasSuffix(c.source, "\n") && strings.Count(a.Diff, "\\ No newline at end of file") != 2 {
				t.Fatal("missing EOF marker")
			}
		})
	}
}
func TestAutoFixRejectsUncertainContext(t *testing.T) {
	for _, c := range fixtures() {
		s := NewSource(c.file, []byte(c.source))
		for _, n := range []int{0, c.line, 10000} {
			a := s.Suggest(Issue{File: c.file, Rule: c.rule, Line: n, Snippet: "old version"})
			if a.Diff != "" || a.Verified || a.Confidence != "medium" {
				t.Fatal(c.name, "stale findings must not receive edits")
			}
		}
	}
	c := fixtures()[6]
	for _, p := range []string{"../old.ts", "C:/view.ts", "hello\n+++ b/config", "a/.git/data.ts", "text\u202e.ts", "/tmp/file.ts", "folder\\x.ts", "a\ttest.ts"} {
		c.file = p
		if propose(c).Diff != "" {
			t.Errorf("unsafe path accepted %q", p)
		}
	}
	for _, v := range []scenario{
		{"template", "TS-EVAL", "x.ts", "const page = `\nconst data = eval(jsonText);\n`;", 2, ""},
		{"unknown", "JS-EVAL", "x.js", "const data = eval(expression);", 1, ""},
		{"shadowed JSON", "TS-EVAL", "x.ts", "function parse(JSON: unknown) {\nconst data = eval(jsonText);\n}", 2, ""},
		{"shadowed global", "TS-WEAKRAND", "x.ts", "document.title = 'Test';\nfunction generate(globalThis) {\nconst item = Math.random();\n}", 3, ""},
		{"string content", "PY-PICKLE", "x.py", "import yaml\nexample = '''\ncfg = yaml.load(data)\n'''", 3, ""},
		{"in comment", "JAVA-WEAKRAND", "x.java", "import java.util.Random;\n/*\nRandom rng = new Random();\n*/", 3, ""},
		{"overlapping imports", "GO-HASH", "x.go", "package v\nimport \"crypto/md5\"\nimport \"crypto/sha1\"\nvar a = md5.New()\nvar b = sha1.New()\n", 4, ""},
		{"adjacent credential", "PY-PICKLE", "x.py", "import yaml\nsecret = 'placeholder'\nx = yaml.load(data)\n", 3, ""},
		{"wrong package", "GO-TLS", "x.go", "package v\nimport \"custom/tls\"\nvar c = tls.Config{InsecureSkipVerify: true}\n", 3, ""},
		{"wrong API", "GO-WEAKRAND", "x.go", "package v\nimport \"crypto/rand\"\nfunc f(b []byte){rand.Read(b)}\n", 3, ""},
		{"hash shape", "GO-HASH", "x.go", "package v\nimport \"crypto/md5\"\nvar sum=md5.Sum(nil)\n", 3, ""},
		{"java seeded", "JAVA-WEAKRAND", "Demo.java", "import java.util.Random;\nRandom rng = new Random(42);\n", 2, ""},
		{"non-browser", "TS-WEAKRAND", "demo.ts", "const n = Math.random();", 1, ""},
		{"python object", "PY-PICKLE", "demo.py", "import yaml\nyaml = Fake()\nconfig = yaml.load(data)\n", 3, ""},
		{"custom loader", "PY-PICKLE", "demo.py", "import yaml\ncfg = yaml.load(data, Loader=Custom)\n", 2, ""},
	} {
		if got := propose(v); got.Diff != "" {
			t.Errorf("%s: unexpected patch", v.name)
		}
	}
}
func TestAutoFixManualReviewSteps(t *testing.T) {
	for _, id := range []string{"JAVA-DESER", "PHP-INCLUDE", "PY-PICKLE", "JAVA-SQLI", "GO-SQLI", "TS-SQLI"} {
		a := NewSource("file", nil).Suggest(Issue{Rule: id, Snippet: "private content", File: "file", Line: 1})
		if len(a.Steps) < 2 || a.Diff != "" || len(a.Edits) != 0 || a.Verified || strings.Contains(strings.Join(a.Steps, " "), "private content") {
			t.Errorf("invalid manual review for %s", id)
		}
	}
	if a := propose(fixtures()[9]); a.Diff == "" || len(a.Steps) > 0 {
		t.Fatal("YAML should not inherit the legacy data migration procedure")
	}
}

func TestAutoFixMergeLimitAndPrivacy(t *testing.T) {
	data := "import yaml\nfirst = yaml.load(a)\nsecond = yaml.load(b)\n"
	source := NewSource("两 行.py", []byte(data))
	makeOne := func(n int, fp string) Suggestion {
		a := source.Suggest(Issue{File: "两 行.py", Line: n, Snippet: source.at(n), Rule: "PY-PICKLE", Fingerprint: fp})
		a.FindingIndex = n
		return a
	}
	a, b := makeOne(2, "a"), makeOne(3, "b")
	text := propose(fixtures()[4])
	all, stats := Select([]Suggestion{text, a, b}, 10)
	if len(all) != 3 || stats.Patches != 2 || stats.Manual != 1 || strings.Count(stats.Patch, "@@ -") != 1 || strings.Count(stats.Patch, "safe_load") != 2 {
		t.Fatalf("bad merge %#v", stats)
	}
	one, stats := Select([]Suggestion{text, a, b}, 1)
	if len(one) != 1 || one[0].Fingerprint != "a" || stats.Omitted != 2 {
		t.Fatal("patch must be prioritized")
	}
	conflict := b
	conflict.Edits = []Edit{{2, "first = yaml.load(a)", "alternative"}}
	_, stats = Select([]Suggestion{a, conflict}, 3)
	if stats.Patches != 1 || stats.Manual != 1 || strings.Contains(stats.Patch, "alternative") {
		t.Fatal("overlapping patch accepted")
	}
}
