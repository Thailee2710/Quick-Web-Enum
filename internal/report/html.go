package report

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"io"
	"strings"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

//go:embed report.html.tmpl
var rawTemplate string

// htmlTemplate is the report template with its CSP placeholders replaced by
// the hashes of its own static <style> and <script> blocks, so the policy
// can never drift from the code it allows.
var htmlTemplate = withCSPHashes(rawTemplate)

var tmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"group":    func(f probe.Finding) string { return f.Group() },
	"rowGroup": rowGroup,
	"plainTLS": IsPlainHTTPOnTLS,
}).Parse(htmlTemplate))

// CSP placeholders in report.html.tmpl.
const (
	styleHashToken  = "QWE_STYLE_SHA256"
	scriptHashToken = "QWE_SCRIPT_SHA256"
)

// CSPHash returns the CSP source expression ('sha256-<base64>') for the
// text content of an inline <style> or <script> element.
func CSPHash(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// InlineBlock returns the text between the first open tag and its closing
// tag, e.g. InlineBlock(html, "<script>", "</script>").
func InlineBlock(html, open, close string) string {
	_, rest, ok := strings.Cut(html, open)
	if !ok {
		return ""
	}
	body, _, _ := strings.Cut(rest, close)
	return body
}

func withCSPHashes(src string) string {
	// Browsers normalise CRLF to LF before hashing inline content; do the
	// same so a CRLF checkout (Windows autocrlf) still matches.
	src = strings.ReplaceAll(src, "\r\n", "\n")
	style := CSPHash(InlineBlock(src, "<style>", "</style>"))
	script := CSPHash(InlineBlock(src, "<script>", "</script>"))
	return strings.NewReplacer(styleHashToken, style, scriptHashToken, script).Replace(src)
}

// rowGroup is the filter group of a table row: base URL rows (and open
// ports without HTTP) are "base"; path rows use the summary groups (2xx,
// 3xx, 401, 403, other), so filter counts equal the summary counts.
func rowGroup(f probe.Finding) string {
	if f.Kind == "path" {
		return PathGroup(f)
	}
	return "base"
}

type htmlView struct {
	Data
	Hosts []hostGroup
	Rows  int          // every table row
	Base  int          // base URL and open-port rows
	Paths []groupCount // path rows per summary group, base rows excluded
}

type groupCount struct {
	Group string
	N     int
}

// RenderHTML renders the self-contained HTML report. Every value coming
// from scanned sites goes through html/template contextual escaping.
func RenderHTML(w io.Writer, d Data) error {
	v := htmlView{Data: d, Hosts: hostGroups(d.Findings), Rows: len(d.Findings)}
	counts := CountPaths(d.Findings)
	for _, g := range Groups {
		v.Paths = append(v.Paths, groupCount{Group: g, N: counts[g]})
	}
	for _, f := range d.Findings {
		if rowGroup(f) == "base" {
			v.Base++
		}
	}
	return tmpl.Execute(w, v)
}
