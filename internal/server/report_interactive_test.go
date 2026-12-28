package server

import (
	"strings"
	"testing"

	"cnb.cool/feng-qiao/sitelens/internal/engine"
	"cnb.cool/feng-qiao/sitelens/internal/store"
)

// Export should contain the rendered summary, never a hidden copy of the
// record. Use distinctive markers to check the whole file, including scripts.
func TestInteractiveReportShareBoundary(t *testing.T) {
	record := &store.ScanRecord{
		ScanSummary: store.ScanSummary{
			URL:   "https://reader:mock-password@library.example:8443/private-route?ticket=mock-ticket#mock-fragment",
			Title: "图书馆 <b>借阅</b>",
		},
		Result: &engine.Result{
			Error: "mock-private-error",
			Verified: []map[string]any{{
				"check": "notice", "src": "passive", "severity": "low", "title": "服务公告",
				"url": "https://library.example/mock-hidden-location", "evidence": "mock-private-evidence",
				"replay": "mock-private-action",
			}},
		},
	}
	doc := htmlReport(record)
	for _, want := range []string{"library.example:8443", "图书馆 &lt;b&gt;借阅&lt;/b&gt;", "服务公告",
		"涉及位置 1", "证据记录 1", "原始记录包含未完成的检查", "id=\"review-data\"", "保存报告"} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing report content %q", want)
		}
	}
	for _, private := range []string{"reader:", "mock-password", "private-route", "mock-ticket", "mock-fragment",
		"mock-private-error", "mock-hidden-location", "mock-private-evidence", "mock-private-action", "<b>借阅</b>"} {
		if strings.Contains(doc, private) {
			t.Errorf("unexpected private or unescaped content %q", private)
		}
	}
}

func TestInteractiveReportSummaryOnly(t *testing.T) {
	for _, record := range []*store.ScanRecord{nil, {ScanSummary: store.ScanSummary{Host: "archive.example"}}} {
		doc := htmlReport(record)
		if !strings.Contains(doc, "无详细结果数据") || strings.Contains(doc, "本次没有已验证发现") {
			t.Error("an unavailable record must be distinguished from a completed, empty report")
		}
		if record != nil && !strings.Contains(doc, "archive.example") {
			t.Error("missing host on older record")
		}
	}
}
