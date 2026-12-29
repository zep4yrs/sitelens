package afrogx

import (
	"strings"
	"testing"
)

// TestCompileDepthAndLengthGuards 验证超长表达式、深嵌套括号/一元取反、
// 超长正则在编译期被拒绝，防止递归栈溢出或正则编译 DoS。
func TestCompileDepthAndLengthGuards(t *testing.T) {
	// 1) 超长表达式 > maxExprLen
	longExpr := strings.Repeat("true || ", 1200) + "true"
	if _, err := Compile(longExpr); err == nil {
		t.Fatal("超长表达式应编译失败")
	}

	// 2) 深嵌套括号 > maxDepth
	deepParen := strings.Repeat("(", maxDepth+10) + "true" + strings.Repeat(")", maxDepth+10)
	if _, err := Compile(deepParen); err == nil {
		t.Fatal("超深括号嵌套应编译失败")
	}

	// 3) 深嵌套一元取反 > maxDepth
	deepNot := strings.Repeat("!", maxDepth+10) + "true"
	if _, err := Compile(deepNot); err == nil {
		t.Fatal("超深一元取反嵌套应编译失败")
	}

	// 4) 合法浅嵌套仍正常通过
	okExpr := strings.Repeat("(", 8) + strings.Repeat("!", 4) + `response.body.bcontains(b"ok")` + strings.Repeat(")", 8)
	p, err := Compile(okExpr)
	if err != nil {
		t.Fatalf("合法浅嵌套不应失败: %v", err)
	}
	if ok, _ := p.Eval(Response{Body: "ok"}); !ok {
		t.Fatal("合法浅嵌套求值应为 true")
	}

	// 5) 超长正则模式 > maxRegexPatternLen
	longRe := `"` + strings.Repeat("a", maxRegexPatternLen+10) + `".bmatches(response.body)`
	if _, err := Compile(longRe); err == nil {
		t.Fatal("超长正则模式应编译失败")
	}
}
