package dsl

import (
	"strings"
	"testing"
)

// TestCompileNotAndCallDepthGuard 验证连续一元取反与深层嵌套函数调用受 maxDepth 约束。
func TestCompileNotAndCallDepthGuard(t *testing.T) {
	deepNot := strings.Repeat("!", maxDepth+10) + "true"
	if _, err := Compile(deepNot); err == nil {
		t.Fatal("超深一元取反嵌套应编译失败")
	}

	deepCall := strings.Repeat("to_lower(", maxDepth+10) + `body` + strings.Repeat(")", maxDepth+10) + ` == "a"`
	if _, err := Compile(deepCall); err == nil {
		t.Fatal("超深函数嵌套应编译失败")
	}

	// 合法嵌套仍正常通过。
	if _, err := Compile(`!(to_lower(body) == "nope") && contains(body, "ok")`); err != nil {
		t.Fatalf("合法表达式不应失败: %v", err)
	}
}
