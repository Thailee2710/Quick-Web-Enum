package report

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

func sampleTable() Table {
	m := Meta{Command: "check", Version: "test", Started: time.Unix(0, 0).UTC(), Duration: 1500 * time.Millisecond, Targets: 2}
	fs := []probe.Finding{
		{URL: "http://127.0.0.1:1/", Host: "127.0.0.1:1", Status: 200, Size: 10, ContentType: `text/html"><img src=x onerror=alert(2)>`, Title: xss},
		{URL: "https://127.0.0.1:1/", Host: "127.0.0.1:1", Error: "connection refused"},
		{URL: "http://h.test/x", Host: "h.test", Status: 301, Location: "javascript:alert(3)"},
		{URL: "javascript:alert(4)", Host: "h.test", Status: 200, Title: "Tiếng Việt có dấu 中文 😀"},
	}
	return FindingsTable(m, []Stat{{"Results", "4 (2xx=2 3xx=1 err=1)"}, {"Note", "</li>" + xss}}, fs)
}

func renderTable(t *testing.T, tb Table) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderTableHTML(&buf, tb); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestTableHTMLEscapes(t *testing.T) {
	html := renderTable(t, sampleTable())
	for _, bad := range []string{xss, "<img src=x", `href="javascript:`, "</li><script>"} {
		if strings.Contains(html, bad) {
			t.Errorf("unescaped %q in report", bad)
		}
	}
	for _, want := range []string{
		"&lt;script&gt;alert(1)&lt;/script&gt;",
		`<a href="http://127.0.0.1:1/" rel="noopener noreferrer" target="_blank">http://127.0.0.1:1/</a>`,
		`<td class="url">javascript:alert(4)</td>`, // not an http(s) URL: text, no link
		"Tiếng Việt có dấu 中文 😀",
		"-&gt; javascript:alert(3)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	links := map[string]bool{"http://127.0.0.1:1/": true, "https://127.0.0.1:1/": true, "http://h.test/x": true}
	if p := resourceProblems(html, links); len(p) > 0 {
		t.Fatalf("report references resources it must not:\n%s", strings.Join(p, "\n"))
	}
	if strings.Count(html, "<script>") != 1 {
		t.Fatalf("want one inline script, got %d", strings.Count(html, "<script>"))
	}
}

func TestTableHTMLContent(t *testing.T) {
	html := renderTable(t, sampleTable())
	for _, want := range []string{
		"<title>qwe report</title>",
		"<h1>qwe report</h1>",
		"qwe test · check · started 1970-01-01 00:00:00 · 1.50s · 2 targets",
		"<th>url</th><th>status</th><th>size</th><th>content_type</th><th>title_or_error</th>",
		"<h2>127.0.0.1:1</h2>", "<h2>h.test</h2>",
		"<li>Results: 4 (2xx=2 3xx=1 err=1)</li>",
		`<td class="s-2xx">200</td>`, `<td class="s-err">ERR</td>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if n := strings.Count(html, "<tr data-row>"); n != 4 {
		t.Errorf("rows %d, want 4", n)
	}
	empty := renderTable(t, Table{Meta: Meta{Command: "ports", Version: "test"}, Columns: []Column{{Name: "host"}}})
	if !strings.Contains(empty, `<p class="empty">No results.</p>`) {
		t.Error("empty table message missing")
	}
	interrupted := sampleTable()
	interrupted.Interrupted = true
	if !strings.Contains(renderTable(t, interrupted), " · interrupted, partial results") {
		t.Error("interrupted flag missing")
	}
}

// The table report uses the same CSP construction and the same favicon as
// the scan report.
func TestTableHTMLCSPAndFavicon(t *testing.T) {
	html := renderTable(t, sampleTable())
	m := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]+)">`).FindStringSubmatch(html)
	if m == nil {
		t.Fatal("CSP meta tag not found")
	}
	style := InlineBlock(html, "<style>", "</style>")
	script := InlineBlock(html, "<script>", "</script>")
	if !strings.Contains(style, "body{") || !strings.Contains(script, "addEventListener") {
		t.Fatal("inline blocks not found")
	}
	want := "default-src 'none'; style-src " + CSPHash(style) + "; script-src " + CSPHash(script) + "; img-src data:; base-uri 'none'; form-action 'none'"
	if m[1] != want {
		t.Errorf("CSP\n got %s\nwant %s", m[1], want)
	}
	raw := strings.ReplaceAll(rawTableTemplate, "\r\n", "\n")
	if InlineBlock(raw, "<script>", "</script>") != script || InlineBlock(raw, "<style>", "</style>") != style {
		t.Error("rendered inline blocks differ from the template")
	}
	var scan bytes.Buffer
	if err := RenderHTML(&scan, sample()); err != nil {
		t.Fatal(err)
	}
	icon := faviconTag.FindString(scan.String())
	if icon == "" || faviconTag.FindString(html) != icon {
		t.Errorf("favicon differs from report.html of scan")
	}
}
