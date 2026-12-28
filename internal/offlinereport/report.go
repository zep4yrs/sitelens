// Package offlinereport renders a portable document. It has no access to a
// browser session, the history store, or the network.
package offlinereport

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"strconv"
	"strings"
	"time"
)

// Explicit presentation fields prevent raw records, session options and
// request/response bodies from being serialized into a shared HTML document.
type Document struct {
	Site, Title, ScannedAt, Version string
	Duration                        string
	Status                          int
	Grade                           string
	Score                           *int
	HasDetails, Partial             bool
	RawCount                        int
	Sections                        []Section
	Technologies                    []Technology
	References                      []Reference
	Schedule                        string
	Audit                           *AuditSummary `json:",omitempty"`
}

type AuditSummary struct {
	Files, Lines, Suggested, Manual, Omitted int
	Comparison                               string
	// Hash of the ordered finding IDs. No source snippets are copied.
	Identity string
}

type Section struct {
	Name  string
	Items []Item
}

type Item struct {
	Title, Severity, Source, Advice string
	Locations, Evidence             int
	Review                          *ReviewGuidance `json:",omitempty"`
}

type ReviewGuidance struct {
	Location, Kind, Check string
	Steps                 []string `json:",omitempty"`
}

type Technology struct {
	Name, Version, Category string
	Confidence              int
}

type Reference struct {
	Title, Technology, Identifier, Severity, Label, Verdict string
	KEV                                                     bool
}

type bucket struct {
	Key, Label    string
	Count         int
	Length, Angle string
}

type view struct {
	Document
	ID, Date, When   string
	Total, Priority  int
	Heading, Caption string
	Levels           []bucket
	Script           template.JS
	Style            template.CSS
	ScriptHash       string
}

//go:embed reader.css
var stylesheet string

//go:embed reader.js
var controller string

//go:embed report.html.tmpl
var layout string

// Normalize the line endings before computing the CSP hash. HTML parsers
// always normalize CRLF, including on Windows checkouts with autocrlf.
var script = strings.ReplaceAll(controller, "\r\n", "\n")
var digest = sha256.Sum256([]byte(script))
var scriptHash = base64.StdEncoding.EncodeToString(digest[:])
var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"inc":   func(n int) int { return n + 1 },
	"label": severityLabel, "level": severityKey, "plain": plain,
	"rowID": func(group, row int) string { return fmt.Sprintf("f-%d-%d", group+1, row+1) },
}).Parse(layout))

func plain(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}

func severityKey(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "严重", "危急":
		return "critical"
	case "high", "高危":
		return "high"
	case "medium", "中危":
		return "medium"
	case "low", "低危":
		return "low"
	default:
		return "info"
	}
}
func severityLabel(value string) string {
	switch severityKey(value) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return "提示 / 其他"
	}
}

func prepare(doc Document) view {
	// The only trusted JS and CSS are the two immutable embedded assets.
	v := view{Document: doc, Script: template.JS(script), Style: template.CSS(stylesheet), ScriptHash: scriptHash}
	v.Heading, v.Caption = "已验证发现", "已验证"
	if doc.Audit != nil {
		v.Heading, v.Caption = "审计线索", "线索总数"
	}
	v.Site = strings.TrimSpace(v.Site)
	if v.Site == "" {
		v.Site = "未命名站点"
	}
	// Tie imported comments to the document they review. No local file names
	// or institutional identifiers are needed to match two copies.
	data, _ := json.Marshal(doc)
	hash := sha256.Sum256(data)
	v.ID = fmt.Sprintf("%X", hash[:12])
	v.When = strings.TrimSpace(doc.ScannedAt)
	v.Date = "日期未记录"
	if stamp, err := time.Parse(time.RFC3339Nano, v.When); err == nil {
		v.Date = stamp.Format("2006.01.02")
		v.When = stamp.Format("2006-01-02 15:04:05 -07:00")
	} else if len(v.When) >= 10 {
		if date, err := time.Parse("2006-01-02", v.When[:10]); err == nil {
			v.Date = date.Format("2006.01.02")
		}
	}
	if v.When == "" {
		v.When = "未记录"
	}
	counts := make(map[string]int)
	for _, sec := range doc.Sections {
		for _, item := range sec.Items {
			v.Total++
			counts[severityKey(item.Severity)]++
		}
	}
	v.Priority = counts["critical"] + counts["high"]
	offset := 0
	for _, key := range []string{"critical", "high", "medium", "low", "info"} {
		n := counts[key]
		// Rotate each dash from a known start. Fractional negative offsets
		// across the seam otherwise create a sliver on some WebView versions.
		length, angle := 0.0, 0.0
		if v.Total > 0 {
			length = 100 * float64(n) / float64(v.Total)
			angle = 360 * float64(offset) / float64(v.Total)
			if n < v.Total {
				length -= min(.55, length*.05)
			}
		}
		v.Levels = append(v.Levels, bucket{Key: key, Label: severityLabel(key), Count: n,
			Length: strconv.FormatFloat(length, 'f', 5, 64), Angle: strconv.FormatFloat(angle, 'f', 5, 64)})
		offset += n
	}
	return v
}

// Render emits the entire readable report server-side. The embedded reader
// only enhances the document already on the page. Never embed a second,
// hidden copy of the source record.
func Render(doc Document) string {
	var out bytes.Buffer
	if err := reportTemplate.Execute(&out, prepare(doc)); err != nil {
		// Do not send internal template details or a partial script to the client.
		return "<!doctype html><html lang=\"zh-CN\"><meta charset=\"utf-8\"><title>SiteLens</title><p>报告生成失败，请重新导出。</p><p>" + html.EscapeString(doc.Site) + "</p></html>"
	}
	return out.String()
}
