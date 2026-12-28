package textx

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipKeepsUTF8Boundary(t *testing.T) {
	zh := strings.Repeat("密", 5) // 15 字节
	got := Clip(zh, 4)
	if !utf8.ValidString(got) || got != "密" {
		t.Fatalf("Clip(zh,4) = %q（应为 1 个完整汉字）", got)
	}
	if Clip("abc", 10) != "abc" || Clip("abc", 0) != "" || Clip("abc", -1) != "" {
		t.Fatal("边界行为错误")
	}
	if Clip("", 5) != "" {
		t.Fatal("空串应返回空串")
	}
	// ASCII 行为与直接切片一致
	if Clip("abcdef", 3) != "abc" {
		t.Fatal("ASCII 截断行为变化")
	}
}

func TestClipEllipsis(t *testing.T) {
	zh := strings.Repeat("密", 5)
	got := ClipEllipsis(zh, 4, "…")
	if !utf8.ValidString(got) || got != "密…" {
		t.Fatalf("ClipEllipsis = %q", got)
	}
	if ClipEllipsis("abc", 10, "…") != "abc" {
		t.Fatal("未超限不应加后缀")
	}
}
