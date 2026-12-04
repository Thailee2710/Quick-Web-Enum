package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// QA-G1-R2-01: an open port whose TLS probe got plain HTTP has its own
// summary line, JSON field and row chip, apart from ports with no HTTP.
func TestPlainHTTPOnTLSSeparateFromNoHTTP(t *testing.T) {
	plain := probe.Finding{URL: "https://h:8443/", Host: "h:8443", Kind: "port",
		Error: PlainHTTPOnTLSLabel + " (https: server answered with HTTP; http: timeout)"}
	none := probe.Finding{URL: "https://h:9000/", Host: "h:9000", Kind: "port",
		Error: "open port, no HTTP response: https timeout; http timeout"}
	if !IsPlainHTTPOnTLS(plain) || IsPlainHTTPOnTLS(none) {
		t.Fatal("IsPlainHTTPOnTLS misclassifies port rows")
	}
	path := plain
	path.Kind = "path"
	if IsPlainHTTPOnTLS(path) {
		t.Error("only kind=port rows are plain-HTTP-on-TLS rows")
	}

	d := Data{
		Summary:  Summary{Version: "t", NoHTTP: 1, PlainTLS: 1, OpenPorts: []string{"h:8443", "h:9000"}},
		Findings: []probe.Finding{plain, none},
	}
	txt := SummaryText(d.Summary)
	for _, want := range []string{"\nPlain HTTP:   1 open port(s) answered the TLS probe with plain HTTP (kind=port rows)\n", "\nNo HTTP:      1 open port(s)"} {
		if !strings.Contains(txt, want) {
			t.Errorf("summary lacks %q:\n%s", want, txt)
		}
	}
	if s := SummaryText(Summary{Version: "t"}); strings.Contains(s, "Plain HTTP") || strings.Contains(s, "No HTTP") {
		t.Errorf("zero counts must not print the lines:\n%s", s)
	}

	js, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"open_ports_plain_http_on_tls":1`, `"open_ports_without_http":1`} {
		if !bytes.Contains(js, []byte(want)) {
			t.Errorf("json lacks %s: %s", want, js)
		}
	}
	js0, _ := json.Marshal(Summary{})
	if !bytes.Contains(js0, []byte(`"open_ports_plain_http_on_tls":0`)) {
		t.Errorf("field must always be present: %s", js0)
	}

	var page bytes.Buffer
	if err := RenderHTML(&page, d); err != nil {
		t.Fatal(err)
	}
	out := page.String()
	for _, want := range []string{
		`<span class="kind">plain HTTP on TLS</span>`,
		`<span class="kind">open port, no HTTP</span>`,
		`<li>Plain HTTP on TLS port: 1</li>`,
		`<li>Open ports without HTTP response: 1</li>`,
	} {
		if strings.Count(out, want) != 1 {
			t.Errorf("report.html has %d × %q, want 1", strings.Count(out, want), want)
		}
	}
	// QA-G2-R1-03: the row chips never break inside a word, even in
	// the break-all URL cell.
	if !strings.Contains(InlineBlock(out, "<style>", "</style>"), ".kind{font-size:11px;color:var(--muted);white-space:nowrap;word-break:normal}") {
		t.Error("row chip style must keep the chip on one line (white-space:nowrap)")
	}
}

// QA-G2-04: every "Label: value" line of summary.txt, including the plain
// HTTP on TLS and no-HTTP lines, starts its value in the same column.
func TestSummaryTextAligned(t *testing.T) {
	s := SummaryText(Summary{Version: "t", NoHTTP: 2, PlainTLS: 1, OpenPorts: []string{"h:80"},
		Paths: map[string]int{"2xx": 1}, Report: "/x/report.html"})
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) < 10 {
		t.Fatalf("summary has %d lines, want every optional line:\n%s", len(lines), s)
	}
	const col = len("Open ports:   ")
	for _, l := range lines[1:] { // lines[0] is the title
		i := strings.Index(l, ":")
		if i < 0 || i >= col || len(l) <= col || l[col] == ' ' || strings.TrimSpace(l[i+1:col]) != "" {
			t.Errorf("line not aligned to column %d: %q", col, l)
		}
	}
}
