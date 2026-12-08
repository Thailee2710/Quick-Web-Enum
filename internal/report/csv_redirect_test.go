package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// writeCSVText writes fs with WriteCSV and returns the raw file content.
func writeCSVText(t *testing.T, fs []probe.Finding) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "x.csv")
	if err := WriteCSV(p, fs); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Regression (1.0.1): a redirect row without a title must read
// "redirect -> <Location>" in CSV, not "'-> <Location>".
func TestCSVRedirectNoTitle(t *testing.T) {
	got := writeCSVText(t, []probe.Finding{
		{URL: "http://127.0.0.1:8000/admin", Status: 301, Location: "/admin/"},
	})
	want := "url,status,size,content_type,title_or_error\n" +
		"http://127.0.0.1:8000/admin,301,0,,redirect -> /admin/\n"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

// Every redirect / title combination, as raw CSV lines (hand-written).
func TestCSVRedirectCells(t *testing.T) {
	cases := []struct {
		name string
		f    probe.Finding
		line string
	}{
		{"with title", probe.Finding{URL: "http://h/a", Status: 302, Title: "Moved", Location: "/b"},
			"http://h/a,302,0,,Moved -> /b"},
		{"location HYPERLINK", probe.Finding{URL: "http://h/a", Status: 302, Location: `=HYPERLINK("http://x")`},
			`http://h/a,302,0,,"redirect -> =HYPERLINK(""http://x"")"`},
		{"location -1+2", probe.Finding{URL: "http://h/a", Status: 302, Location: "-1+2"},
			"http://h/a,302,0,,redirect -> -1+2"},
		{"location =", probe.Finding{URL: "http://h/a", Status: 301, Location: "=1+1"},
			"http://h/a,301,0,,redirect -> =1+1"},
		{"location +", probe.Finding{URL: "http://h/a", Status: 301, Location: "+1"},
			"http://h/a,301,0,,redirect -> +1"},
		{"location @", probe.Finding{URL: "http://h/a", Status: 301, Location: "@SUM(1)"},
			"http://h/a,301,0,,redirect -> @SUM(1)"},
		{"empty location, no title", probe.Finding{URL: "http://h/a", Status: 301},
			"http://h/a,301,0,,"},
		{"empty location, title", probe.Finding{URL: "http://h/a", Status: 200, Title: "Home"},
			"http://h/a,200,0,,Home"},
		{"title starting with -", probe.Finding{URL: "http://h/a", Status: 302, Title: "-x", Location: "/b"},
			"http://h/a,302,0,,'-x -> /b"},
		{"title starting with = no location", probe.Finding{URL: "http://h/a", Status: 200, Title: "=1+1"},
			"http://h/a,200,0,,'=1+1"},
		{"blank title", probe.Finding{URL: "http://h/a", Status: 301, Title: "  ", Location: "/b"},
			"http://h/a,301,0,,redirect -> /b"},
		{"error row with location ignored", probe.Finding{URL: "http://h/a", Error: "-boom", Location: "/b"},
			"http://h/a,,0,,'-boom"},
	}
	for _, c := range cases {
		got := writeCSVText(t, []probe.Finding{c.f})
		want := "url,status,size,content_type,title_or_error\n" + c.line + "\n"
		if got != want {
			t.Errorf("%s:\ngot  %q\nwant %q", c.name, got, want)
		}
	}
}

// A Location starting with any formula trigger never yields a cell 4 that
// starts with a trigger (cell = "redirect -> " + Location).
func TestCSVRedirectLocationFormulaChars(t *testing.T) {
	for _, c := range []string{"=", "+", "-", "@", "\t"} {
		loc := c + "1+1"
		fh := filepath.Join(t.TempDir(), "x.csv")
		if err := WriteCSV(fh, []probe.Finding{{URL: "http://h/a", Status: 302, Location: loc}}); err != nil {
			t.Fatal(err)
		}
		b, err := os.Open(fh)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(b).ReadAll()
		b.Close()
		if err != nil {
			t.Fatal(err)
		}
		cell := rows[1][4]
		if cell != "redirect -> "+loc {
			t.Errorf("location %q: cell %q", loc, cell)
		}
		if strings.ContainsRune("=+-@\t\r'", rune(cell[0])) {
			t.Errorf("location %q: cell starts with %q", loc, cell[0])
		}
	}
}

// The fix is CSV-only: stdout TSV, findings.json and report.html keep the
// v2 "-> <Location>" form, and the CSV header is unchanged.
func TestRedirectNonCSVOutputsUnchanged(t *testing.T) {
	f := probe.Finding{URL: "http://h/admin", Host: "h", Status: 301, Location: "/admin/", Kind: "path"}
	if got, want := f.TSV(), "301\t0\t\thttp://h/admin\t-> /admin/"; got != want {
		t.Errorf("TSV got %q want %q", got, want)
	}
	dir := t.TempDir()
	if _, err := WriteAll(dir, Data{Findings: []probe.Finding{f}}); err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join(dir, JSONFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(js), `"location": "/admin/"`) || strings.Contains(string(js), "redirect") {
		t.Errorf("json changed: %s", js)
	}
	page, err := os.ReadFile(filepath.Join(dir, HTMLFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "<td>-&gt; /admin/</td>") || strings.Contains(string(page), "redirect -&gt;") {
		t.Errorf("html redirect cell changed")
	}
	csvText, err := os.ReadFile(filepath.Join(dir, CSVFile))
	if err != nil {
		t.Fatal(err)
	}
	want := "url,status,size,content_type,title_or_error\nhttp://h/admin,301,0,,redirect -> /admin/\n"
	if string(csvText) != want {
		t.Errorf("findings.csv got %q want %q", csvText, want)
	}
}
