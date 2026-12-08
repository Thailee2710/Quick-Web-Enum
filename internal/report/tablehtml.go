package report

import (
	_ "embed"
	"html/template"
	"io"
	"strings"
)

//go:embed table.html.tmpl
var rawTableTemplate string

// faviconToken in table.html.tmpl is replaced by the favicon <link> of
// report.html.tmpl, so both reports carry the same constant data: URI.
const faviconToken = "QWE_FAVICON_LINK"

var tableTmpl = template.Must(template.New("table").Funcs(template.FuncMap{
	"isHTTP": isHTTP,
}).Parse(withCSPHashes(withFavicon(rawTableTemplate, rawTemplate))))

// withFavicon replaces faviconToken in src with the <link rel="icon"> line
// of from.
func withFavicon(src, from string) string {
	for _, line := range strings.Split(strings.ReplaceAll(from, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, `<link rel="icon" `) {
			return strings.Replace(src, faviconToken, line, 1)
		}
	}
	panic("report.html.tmpl has no favicon link")
}

// isHTTP reports whether s is an http(s) URL; only those become links.
func isHTTP(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// RenderTableHTML renders the self-contained report.html of check,
// resolve, ports and paths: the same CSP (hashes of its own inline blocks,
// no external resources) and favicon as the scan report. Every value goes
// through html/template contextual escaping.
func RenderTableHTML(w io.Writer, t Table) error {
	return tableTmpl.Execute(w, t)
}
