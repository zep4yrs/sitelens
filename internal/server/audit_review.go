package server

import (
	"net/http"
	"path/filepath"
	"strings"

	"cnb.cool/feng-qiao/sitelens/internal/audit"
	"cnb.cool/feng-qiao/sitelens/internal/config"
)

func acceptsAuditFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".php",
		".cs", ".csx", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".vue", ".svelte",
		".rb", ".html", ".htm", ".css", ".scss", ".xml", ".json", ".yaml", ".yml",
		".md", ".txt", ".sql", ".sh", ".env", ".ini", ".cfg":
		return true
	}
	return false
}

// Use the current request's in-memory source text and keep the existing
// response byte-for-byte when disabled. Only the interactive client requests
// the optional, source-free reading copy.
func writeAuditResult(w http.ResponseWriter, r *http.Request, rep *audit.Report, cfg config.AutoFixConfig) {
	w.Header().Set("Cache-Control", "no-store")
	if cfg.Enabled && r.FormValue("autofix") != "false" {
		audit.AddSuggestions(rep, "", cfg)
		if r.FormValue("review_html") == "true" {
			response := struct {
				*audit.Report
				ReviewHTML string `json:"review_html"`
			}{rep, audit.ReviewHTML(rep, Version)}
			writeJSON(w, http.StatusOK, response)
			return
		}
	}
	writeJSON(w, http.StatusOK, rep)
}
