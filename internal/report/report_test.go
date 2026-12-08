package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

const xss = "<script>alert(1)</script>"

func sample() Data {
	return Data{
		Summary: Summary{Version: "test", Started: time.Unix(0, 0), Duration: time.Second, Targets: 1,
			Paths: map[string]int{"2xx": 1}},
		Findings: []probe.Finding{
			{URL: "http://127.0.0.1:1/", Host: "127.0.0.1:1", Status: 200, Size: 10, ContentType: `text/html"><img src=x onerror=alert(2)>`, Title: xss, Kind: "base"},
			{URL: "http://127.0.0.1:1/a", Host: "127.0.0.1:1", Status: 301, Location: `javascript:alert(3)`, Kind: "path"},
			{URL: "http://127.0.0.1:1/b", Host: "127.0.0.1:1", Status: 403, Title: "</td></tr></table>" + xss, Kind: "path"},
		},
	}
}

func TestHTMLEscapesTargetContent(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	if strings.Contains(html, xss) {
		t.Fatal("raw <script>alert(1)</script> found in report")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped title not found in report")
	}
	if strings.Contains(html, "<img src=x") {
		t.Fatal("unescaped content-type injection")
	}
	if strings.Contains(html, `href="javascript:`) {
		t.Fatal("javascript: URL rendered as link")
	}
	if !strings.Contains(html, `rel="noopener noreferrer"`) {
		t.Fatal("links must use rel=noopener noreferrer")
	}
	if problems := resourceProblems(html, findingURLs(sample())); len(problems) > 0 {
		t.Fatalf("report references resources it must not:\n%s", strings.Join(problems, "\n"))
	}
	if strings.Count(html, "<script>") != 1 {
		t.Fatalf("expected exactly one inline script, got %d", strings.Count(html, "<script>"))
	}
}

// faviconTag is the one resource reference the report may carry: its inline
// SVG favicon, exactly in this form.
var faviconTag = regexp.MustCompile(`<link rel="icon" type="image/svg\+xml" href="data:image/svg\+xml,[^"<>]+">`)

var (
	htmlTag  = regexp.MustCompile(`<[A-Za-z][^>]*>`)
	tagName  = regexp.MustCompile(`^<([A-Za-z][A-Za-z0-9-]*)`)
	urlAttrs = regexp.MustCompile(`(?i)[\s"'/]((?:xlink:)?href|src|srcset|action|formaction|poster|background|data|ping)\s*=\s*("[^"]*"|'[^']*'|[^\s"'>]+)`)
)

// resourceProblems lists every way html could load or point at something
// other than itself (SEC-G2-R1-01). Exactly one exact SVG favicon tag is
// exempt and must be present; <a href> is allowed only for the finding
// URLs in links. Every other src/href (data: included) is a problem.
func resourceProblems(html string, links map[string]bool) []string {
	var problems []string
	if n := len(faviconTag.FindAllString(html, -1)); n != 1 {
		problems = append(problems, fmt.Sprintf("want exactly one inline SVG favicon tag, got %d", n))
	}
	rest := faviconTag.ReplaceAllString(html, "")
	for _, tag := range htmlTag.FindAllString(rest, -1) {
		name := strings.ToLower(tagName.FindStringSubmatch(tag)[1])
		for _, a := range urlAttrs.FindAllStringSubmatch(tag, -1) {
			val := strings.Trim(a[2], `"'`)
			if name == "a" && strings.EqualFold(a[1], "href") && links[val] {
				continue
			}
			problems = append(problems, "resource reference: "+tag)
		}
	}
	return problems
}

func findingURLs(d Data) map[string]bool {
	m := map[string]bool{}
	for _, f := range d.Findings {
		m[f.URL] = true
	}
	return m
}

// The resource check catches every src/href that is not the one favicon
// tag, including other data: URIs and a second icon link.
func TestResourceProblemsRejectsOthers(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	links := findingURLs(sample())
	if p := resourceProblems(page, links); len(p) != 0 {
		t.Fatalf("clean report flagged: %v", p)
	}
	icon := faviconTag.FindString(page)
	inBody := func(s string) string { return strings.Replace(page, "<main>", "<main>"+s, 1) }
	cases := map[string]string{
		"img data:":            inBody(`<img src="data:image/png;base64,iVBORw0KGgo=">`),
		"img data: svg":        inBody(`<img src="data:image/svg+xml,%3Csvg%3E%3C/svg%3E">`),
		"img unquoted":         inBody(`<img src=x>`),
		"second icon":          strings.Replace(page, icon, icon+icon, 1),
		"icon other type":      strings.Replace(page, icon, strings.Replace(icon, ` type="image/svg+xml"`, "", 1), 1),
		"no icon":              strings.Replace(page, icon, "", 1),
		"stylesheet":           inBody(`<link rel="stylesheet" href="https://cdn.example/x.css">`),
		"script src":           inBody(`<script src="data:text/javascript,alert(1)"></script>`),
		"iframe":               inBody(`<iframe src="https://example.com/"></iframe>`),
		"svg image":            inBody(`<svg><image href="data:image/png;base64,AA"/></svg>`),
		"object data":          inBody(`<object data="data:text/html,x"></object>`),
		"source srcset":        inBody(`<picture><source srcset="https://example.com/a.png"></picture>`),
		"link not a finding":   inBody(`<a href="https://example.com/">x</a>`),
		"link data:":           inBody(`<a href="data:text/html,x">x</a>`),
		"single-quoted video":  inBody(`<video poster='https://example.com/p.png'></video>`),
		"uppercase attribute":  inBody(`<IMG SRC="data:image/gif;base64,R0lGOD">`),
		"form action":          inBody(`<form action="https://example.com/"></form>`),
		"button formaction":    inBody(`<button formaction="https://example.com/">x</button>`),
		"anchor ping":          inBody(`<a href="http://127.0.0.1:1/" ping="https://example.com/">x</a>`),
		"slash before src":     inBody(`<img/src="data:image/gif;base64,R0lGOD">`),
		"embed":                inBody(`<embed src="data:application/pdf;base64,JVBER">`),
		"table background":     inBody(`<table background="https://example.com/b.png"></table>`),
		"audio src":            inBody(`<audio src="https://example.com/a.mp3"></audio>`),
		"track src":            inBody(`<track src="data:text/vtt,WEBVTT">`),
		"input image":          inBody(`<input type="image" src="data:image/gif;base64,R0lGOD">`),
		"xlink href":           inBody(`<svg><use xlink:href="data:image/svg+xml,x"/></svg>`),
		"base href":            inBody(`<base href="https://example.com/">`),
		"icon in body as well": inBody(icon),
	}
	for name, html := range cases {
		if p := resourceProblems(html, links); len(p) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

func TestWriteAll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "dir")
	html, err := WriteAll(dir, sample())
	if err != nil {
		t.Fatal(err)
	}
	if html != filepath.Join(dir, HTMLFile) {
		t.Errorf("html path %q", html)
	}
	for _, f := range []string{HTMLFile, JSONFile, CSVFile, SummaryFile} {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.Size() == 0 {
			t.Errorf("%s missing or empty: %v", f, err)
		}
	}
	fh, err := os.Open(filepath.Join(dir, CSVFile))
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ",") != "url,status,size,content_type,title_or_error" || len(rows) != 4 {
		t.Fatalf("csv rows %v", rows)
	}
	if rows[2][4] != "redirect -> javascript:alert(3)" { // 1.0.1: untitled redirect cell reads "redirect -> <Location>"
		t.Errorf("redirect detail %q", rows[2][4])
	}
	var d Data
	b, _ := os.ReadFile(filepath.Join(dir, JSONFile))
	if err := json.Unmarshal(b, &d); err != nil || len(d.Findings) != 3 {
		t.Fatalf("json: %v %d", err, len(d.Findings))
	}
}

// SEC-G1-02: cells from the target that start with a formula trigger are
// prefixed with a single quote in every CSV qwe writes.
func TestCSVFormulaInjection(t *testing.T) {
	fs := []probe.Finding{
		{URL: "http://h/1", Status: 200, ContentType: "=HYPERLINK(\"http://x\")", Title: "+cmd|' /C calc'!A0"},
		{URL: "http://h/2", Status: 200, ContentType: "@SUM(1)", Title: "-2+3"},
		{URL: "http://h/3", Status: 200, ContentType: "\tx", Title: "\ry"},
		{URL: "http://h/4", Status: 302, Location: "=evil()"}, // detail "-> =evil()"
		{URL: "http://h/5", Status: 200, ContentType: "text/html", Title: "a=b"},
	}
	p := filepath.Join(t.TempDir(), "x.csv")
	if err := WriteCSV(p, fs); err != nil {
		t.Fatal(err)
	}
	fh, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	rows, err := csv.NewReader(fh).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]string{
		{"'=HYPERLINK(\"http://x\")", "'+cmd|' /C calc'!A0"},
		{"'@SUM(1)", "'-2+3"},
		{"'\tx", "'\ry"},
		{"", "redirect -> =evil()"}, // 1.0.1: untitled redirect cell starts with a letter, not a formula
		{"text/html", "a=b"},
	}
	for i, w := range want {
		if got := [2]string{rows[i+1][3], rows[i+1][4]}; got != w {
			t.Errorf("row %d: got %q want %q", i+1, got, w)
		}
	}
	if rows[1][0] != "http://h/1" {
		t.Errorf("url cell changed: %q", rows[1][0])
	}
}

// SEC-G1-05: the CSP allows exactly the inline style and script blocks by
// hash; editing the JS or CSS keeps the hash in sync.
func TestCSPHashesMatchInlineBlocks(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	m := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]+)">`).FindStringSubmatch(out)
	if m == nil {
		t.Fatal("CSP meta tag not found")
	}
	csp := m[1]
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "QWE_") {
		t.Fatalf("CSP still has unsafe-inline or a placeholder: %s", csp)
	}
	script := InlineBlock(out, "<script>", "</script>")
	style := InlineBlock(out, "<style>", "</style>")
	if !strings.Contains(script, "addEventListener") || !strings.Contains(style, "body{") {
		t.Fatal("inline blocks not found in rendered report")
	}
	for name, want := range map[string]string{
		"script-src " + CSPHash(script) + ";": "script",
		"style-src " + CSPHash(style) + ";":   "style",
	} {
		if !strings.Contains(csp, name) {
			t.Errorf("%s hash mismatch: CSP %q lacks %q", want, csp, name)
		}
	}
	// The template on disk produces the same blocks (no action inside them).
	raw := strings.ReplaceAll(rawTemplate, "\r\n", "\n")
	if InlineBlock(raw, "<script>", "</script>") != script || InlineBlock(raw, "<style>", "</style>") != style {
		t.Error("rendered inline blocks differ from the template")
	}
	t.Logf("CSP: %s", csp)
}

// The report carries the qwe logo as an inline SVG favicon (data: URI), and
// the CSP is exactly the hash-based policy plus img-src data: for it.
func TestFaviconAndCSP(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	icons := regexp.MustCompile(`<link rel="icon" type="image/svg\+xml" href="(data:image/svg\+xml,[^"]+)">`).FindAllStringSubmatch(out, -1)
	if len(icons) != 1 {
		t.Fatalf("want exactly one SVG favicon link, got %d", len(icons))
	}
	if n := strings.Count(out, `rel="icon"`); n != 1 {
		t.Fatalf("want one rel=icon, got %d", n)
	}
	svg, err := url.PathUnescape(strings.TrimPrefix(icons[0][1], "data:image/svg+xml,"))
	if err != nil {
		t.Fatalf("favicon data URI does not decode: %v", err)
	}
	if !strings.HasPrefix(svg, "<svg xmlns='http://www.w3.org/2000/svg'") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatalf("favicon is not an SVG document: %.80s", svg)
	}
	// Self-contained: no script, no href, no reference other than #id.
	if strings.Contains(svg, "<script") || strings.Contains(svg, "href") {
		t.Fatalf("favicon SVG has script or href: %s", svg)
	}
	for _, m := range regexp.MustCompile(`url\(([^)]*)\)`).FindAllStringSubmatch(svg, -1) {
		if !strings.HasPrefix(m[1], "#") {
			t.Fatalf("favicon SVG references %q", m[1])
		}
	}
	if strings.Count(svg, "http") != 1 { // only the xmlns
		t.Fatalf("favicon SVG mentions a URL besides xmlns: %s", svg)
	}

	m := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]+)">`).FindStringSubmatch(out)
	if m == nil {
		t.Fatal("CSP meta tag not found")
	}
	style := CSPHash(InlineBlock(out, "<style>", "</style>"))
	script := CSPHash(InlineBlock(out, "<script>", "</script>"))
	// Policy before the favicon, and the one directive the data: icon needs.
	base := "default-src 'none'; style-src " + style + "; script-src " + script + "; base-uri 'none'; form-action 'none'"
	want := strings.Replace(base, "; base-uri", "; img-src data:; base-uri", 1)
	if m[1] != want {
		t.Errorf("CSP\n got %s\nwant %s", m[1], want)
	}
}

// QA-G1-03: summary chip counts and filter button counts are computed the
// same way (base rows excluded from path groups, shown separately).
func TestHTMLCountsConsistent(t *testing.T) {
	d := Data{
		Summary: Summary{Version: "t", Paths: map[string]int{"2xx": 99}}, // ignored by the HTML
		Findings: []probe.Finding{
			{URL: "http://h/", Host: "h", Status: 200, Kind: "base"},
			{URL: "https://h:8443/", Host: "h:8443", Error: "timeout", Kind: "port"},
			{URL: "http://h/a", Host: "h", Status: 200, Kind: "path"},
			{URL: "http://h/b", Host: "h", Status: 204, Kind: "path"},
			{URL: "http://h/c", Host: "h", Status: 301, Kind: "path"},
			{URL: "http://h/d", Host: "h", Status: 403, Kind: "path"},
			{URL: "http://h/e", Host: "h", Status: 500, Kind: "path"},
		},
	}
	var buf bytes.Buffer
	if err := RenderHTML(&buf, d); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	chip := regexp.MustCompile(`<li>Paths \(base URL rows not counted\): ([^<]*)</li>`).FindStringSubmatch(out)
	if chip == nil {
		t.Fatalf("paths chip not found")
	}
	chipCounts := map[string]string{}
	for _, part := range strings.Split(chip[1], " · ") {
		g, n, _ := strings.Cut(part, " ")
		chipCounts[g] = n
	}
	btn := regexp.MustCompile(`data-filter="([^"]+)" aria-pressed="[a-z]+">[^(]*\((\d+)\)`).FindAllStringSubmatch(out, -1)
	got := map[string]string{}
	for _, b := range btn {
		got[b[1]] = b[2]
	}
	want := map[string]string{"all": "7", "base": "2", "2xx": "2", "3xx": "1", "401": "0", "403": "1", "other": "1"}
	for g, n := range want {
		if got[g] != n {
			t.Errorf("button %s = %q, want %s", g, got[g], n)
		}
		if g != "all" && g != "base" && chipCounts[g] != n {
			t.Errorf("chip %s = %q, button %s = %q", g, chipCounts[g], g, got[g])
		}
	}
	if !strings.Contains(out, "<li>Base URL rows (incl. open ports without HTTP): 2</li>") {
		t.Error("base chip missing")
	}
	// Rows carry the same group names the buttons filter on.
	rows := regexp.MustCompile(`<tr data-group="([^"]+)">`).FindAllStringSubmatch(out, -1)
	perGroup := map[string]int{}
	for _, r := range rows {
		perGroup[r[1]]++
	}
	for g, n := range want {
		if g == "all" {
			continue
		}
		if strconv.Itoa(perGroup[g]) != n {
			t.Errorf("rows in group %s = %d, button says %s", g, perGroup[g], n)
		}
	}
	if !strings.Contains(out, "open port, no HTTP") {
		t.Error("open-port row label missing")
	}
}

// SEC-G1-06: outputs are private (0600/0700) and a planted symlink is
// refused instead of followed.
func TestOutputPermissionsAndSymlink(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := WriteAll(dir, sample()); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
			t.Errorf("dir mode %v", st.Mode().Perm())
		}
		for _, f := range []string{HTMLFile, JSONFile, CSVFile, SummaryFile} {
			if st, _ := os.Stat(filepath.Join(dir, f)); st.Mode().Perm() != 0o600 {
				t.Errorf("%s mode %v", f, st.Mode().Perm())
			}
		}
	}
	// Re-running over existing regular files works (truncate).
	if _, err := WriteAll(dir, sample()); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("symlink part: creating symlinks on Windows needs Developer Mode or SeCreateSymbolicLinkPrivilege; covered on Linux/macOS")
	}
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "x.csv")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if err := WriteCSV(link, sample().Findings); err == nil {
		t.Fatal("WriteCSV followed a symlink")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("symlink target overwritten: %q", b)
	}
	if err := os.Remove(filepath.Join(dir, SummaryFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, SummaryFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteAll(dir, sample()); err == nil {
		t.Fatal("WriteAll followed a symlinked summary.txt")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("symlink target overwritten: %q", b)
	}
}

func TestSafeJoin(t *testing.T) {
	for _, bad := range []string{"../x.csv", "/etc/passwd", "a/b.csv", `a\b.csv`, "..", ""} {
		if _, err := SafeJoin("/out", bad); err == nil {
			t.Errorf("SafeJoin(%q) accepted", bad)
		}
	}
	if p, err := SafeJoin("out", "example.com.csv"); err != nil || p != filepath.Join("out", "example.com.csv") {
		t.Errorf("got %q %v", p, err)
	}
}

func TestSummaryText(t *testing.T) {
	s := SummaryText(Summary{Version: "v", Paths: map[string]int{"2xx": 2, "403": 1}, Filtered: 7,
		OpenPorts: []string{"127.0.0.1:80"}, Interrupted: true, Report: "x/report.html"})
	for _, want := range []string{"interrupted", "2xx=2", "403=1", "7 filtered", "127.0.0.1:80", "x/report.html"} {
		if !strings.Contains(s, want) {
			t.Errorf("summary lacks %q:\n%s", want, s)
		}
	}
}
