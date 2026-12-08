package report

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// Every host table of report.html (check, resolve, ports, paths) gets the
// same <colgroup> and table-layout:fixed, so columns line up across hosts.
func TestTableHTMLColumnsAligned(t *testing.T) {
	tb := FindingsTable(pdfMeta(), nil, []probe.Finding{
		{URL: "http://a.test/", Host: "a.test", Status: 200, ContentType: "text/html; charset=utf-8", Title: "short"},
		{URL: "http://b.test/" + strings.Repeat("long/", 40), Host: "b.test", Status: 404, ContentType: "application/json", Title: strings.Repeat("a long title ", 20)},
	})
	if got := tb.ColWidths(); !slices.Equal(got, []string{"34.0%", "7.0%", "7.0%", "18.0%", "34.0%"}) {
		t.Fatalf("widths %q", got)
	}
	var b bytes.Buffer
	if err := RenderTableHTML(&b, tb); err != nil {
		t.Fatal(err)
	}
	page := b.String()
	groups := regexp.MustCompile(`<colgroup>.*?</colgroup>`).FindAllString(page, -1)
	want := `<colgroup><col width="34.0%"><col width="7.0%"><col width="7.0%"><col width="18.0%"><col width="34.0%"></colgroup>`
	if len(groups) != 2 || groups[0] != want || groups[1] != want {
		t.Errorf("colgroups %q", groups)
	}
	if !strings.Contains(page, "table-layout:fixed") || strings.Contains(page, `style="`) {
		t.Error("want table-layout:fixed and no style attributes (CSP)")
	}

	even := Table{Columns: []Column{{Name: "a"}, {Name: "b"}, {Name: "c"}, {Name: "d"}}}
	if got := even.ColWidths(); !slices.Equal(got, []string{"25.0%", "25.0%", "25.0%", "25.0%"}) {
		t.Errorf("no widths: %q", got)
	}
}
