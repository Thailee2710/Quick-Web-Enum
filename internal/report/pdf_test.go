package report

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

var pdfPageObj = regexp.MustCompile(`/Type\s*/Page[^s]`)

// checkPDF checks the file structure and returns the number of page
// objects.
func checkPDF(t *testing.T, b []byte) int {
	t.Helper()
	if !bytes.HasPrefix(b, []byte("%PDF-")) {
		t.Fatalf("does not start with %%PDF-: %q", b[:min(len(b), 16)])
	}
	if !bytes.HasSuffix(bytes.TrimRight(b, "\r\n"), []byte("%%EOF")) {
		t.Fatalf("does not end with %%%%EOF: %q", b[max(0, len(b)-16):])
	}
	return len(pdfPageObj.FindAll(b, -1))
}

func findings(n int, host string) []probe.Finding {
	fs := make([]probe.Finding, n)
	for i := range fs {
		fs[i] = probe.Finding{
			URL: fmt.Sprintf("http://%s/path/%05d", host, i), Host: host, Status: 200 + i%5*100,
			Size: i * 7, ContentType: "text/html; charset=utf-8", Title: fmt.Sprintf("Page %d", i),
		}
	}
	return fs
}

func pdfMeta() Meta {
	return Meta{Command: "check", Version: "test", Started: time.Unix(0, 0).UTC(), Duration: time.Second, Targets: 1}
}

func TestPDFSmall(t *testing.T) {
	tb := FindingsTable(pdfMeta(), []Stat{{"Results", "3"}}, []probe.Finding{
		{URL: "http://a.test/", Host: "a.test", Status: 200, Size: 5, ContentType: "text/html", Title: "Tiếng Việt có dấu: Đường phố Hà Nội — ỗ ữ ặ"},
		{URL: "http://a.test/x", Host: "a.test", Status: 301, Location: "/y"},
		{URL: "https://b.test/", Host: "b.test", Error: "timeout"},
	})
	b, st, err := renderPDF(tb)
	if err != nil {
		t.Fatal(err)
	}
	if n := checkPDF(t, b); n != 1 || st.Pages != 1 {
		t.Fatalf("pages: %d objects, %d counted; want 1", n, st.Pages)
	}
	if st.Substituted || st.Note {
		t.Errorf("Vietnamese text needs no substitution: %+v", st)
	}
	if !slices.Equal(st.Footers, []string{"Page 1 of 1"}) {
		t.Errorf("footers %q", st.Footers)
	}
	if st.Headers != 1 || st.Rows != 3 || st.HostRows != 2 {
		t.Errorf("stats %+v", st)
	}
}

// Characters outside Noto Sans (CJK, emoji, ZWJ sequences) become "?" and
// add the note; nothing panics.
func TestPDFMissingGlyphs(t *testing.T) {
	long := "http://a.test/" + strings.Repeat("a", 2000)
	tb := FindingsTable(pdfMeta(), nil, []probe.Finding{
		{URL: long, Host: "a.test", Status: 200, Title: "中文 标题 😀 👨‍👩‍👧 ok"},
		{URL: "http://a.test/b", Host: "a.test", Status: 302, Location: strings.Repeat("/x中", 3000)},
	})
	b, st, err := renderPDF(tb)
	if err != nil {
		t.Fatal(err)
	}
	if n := checkPDF(t, b); n != st.Pages || n < 1 {
		t.Fatalf("pages %d vs %d", n, st.Pages)
	}
	if !st.Substituted || !st.Note {
		t.Errorf("want substitution and note: %+v", st)
	}
	if got := pdfText("中文 😀 👨‍👩‍👧 é", func(r rune) bool { return r < 0x2000 }); got != "?? ? ????? é" {
		t.Errorf("pdfText = %q", got)
	}
}

func TestPDFNote(t *testing.T) {
	if PDFMissingGlyphNote != "Characters missing from the embedded font are shown as ?; see report.html" {
		t.Fatal(PDFMissingGlyphNote)
	}
}

// 3,000 rows: several pages, the table header on each of them, "Page i of
// N" footers, in well under 5 seconds.
func TestPDFManyRows(t *testing.T) {
	fs := append(findings(1500, "a.test"), findings(1500, "b.test")...)
	tb := FindingsTable(pdfMeta(), []Stat{{"Results", "3000"}}, fs)
	start := time.Now()
	b, st, err := renderPDF(tb)
	el := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	n := checkPDF(t, b)
	t.Logf("3000 rows: %d pages, %d bytes, %s", n, len(b), el)
	if n != st.Pages || n < 20 {
		t.Fatalf("pages %d (counted %d)", n, st.Pages)
	}
	if st.Headers != st.Pages || st.Rows != 3000 || st.HostRows != 2 {
		t.Errorf("stats: headers %d rows %d hosts %d, pages %d", st.Headers, st.Rows, st.HostRows, st.Pages)
	}
	if len(st.Footers) != n || st.Footers[0] != fmt.Sprintf("Page 1 of %d", n) || st.Footers[n-1] != fmt.Sprintf("Page %d of %d", n, n) {
		t.Errorf("footers %q", st.Footers)
	}
	if el > 5*time.Second {
		t.Errorf("took %s, want < 5s", el)
	}
}

func TestPDFEveryCommandTable(t *testing.T) {
	for _, tb := range []Table{
		{Meta: Meta{Command: "ports", Version: "test"}, Columns: []Column{{Name: "host", Width: 50}, {Name: "port", Width: 15, Kind: "num"}, {Name: "state", Width: 35}},
			Hosts: []HostRows{{Host: "h", Rows: []Row{{Cells: []string{"h", "80", "open"}}}}}},
		{Meta: Meta{Command: "resolve", Version: "test", Interrupted: true}, Columns: []Column{{Name: "host", Width: 1}}},
		ScanTable(sample()),
	} {
		b, _, err := renderPDF(tb)
		if err != nil {
			t.Fatalf("%s: %v", tb.Command, err)
		}
		checkPDF(t, b)
	}
}

func TestPDFWrap(t *testing.T) {
	gp, err := newPDF(new(bool))
	if err != nil {
		t.Fatal(err)
	}
	p := &pdfWriter{gp: gp, widths: map[widthKey]float64{}}
	lines := p.wrap("http://example.com/a/very/long/path/that/needs/wrapping?x=1&y=2", 60, false, 8)
	if len(lines) < 2 || strings.Join(lines, "") != "http://example.com/a/very/long/path/that/needs/wrapping?x=1&y=2" {
		t.Fatalf("lines %q", lines)
	}
	for _, l := range lines {
		if w := p.width(l, false, 8); w > 60 {
			t.Errorf("line %q is %.1f wide", l, w)
		}
	}
	if got := p.wrap("one two three", 1000, false, 8); !slices.Equal(got, []string{"one two three"}) {
		t.Errorf("short text %q", got)
	}
	if got := p.wrap("", 50, false, 8); !slices.Equal(got, []string{""}) {
		t.Errorf("empty %q", got)
	}
	if got := p.wrap("aaaa bbbb", p.width("aaaa bb", false, 8), false, 8); !slices.Equal(got, []string{"aaaa", "bbbb"}) {
		t.Errorf("word wrap %q", got)
	}
}

func TestSafeRenderPDFRecovers(t *testing.T) {
	testHookPDF = func() { panic("boom") }
	t.Cleanup(func() { testHookPDF = nil })
	var buf bytes.Buffer
	err := SafeRenderPDF(&buf, sampleTable())
	if err == nil || !strings.Contains(err.Error(), "boom") || buf.Len() != 0 {
		t.Fatalf("err %v, %d bytes written", err, buf.Len())
	}
}

// A failed PDF export writes no report.pdf (and no temporary file) and
// every other selected file.
func TestWriteOutputsPDFFailure(t *testing.T) {
	testHookPDF = func() { panic(errors.New("forced")) }
	t.Cleanup(func() { testHookPDF = nil })
	dir := t.TempDir()
	all := Formats{CSV: true, JSON: true, HTML: true, PDF: true, TXT: true}
	tb := sampleTable()
	pdfErr, err := WriteOutputs(dir, all, Output{Table: tb, JSON: []int{}, CSVHeader: CSVHeader})
	if err != nil || pdfErr == nil || !strings.Contains(pdfErr.Error(), "forced") {
		t.Fatalf("pdfErr %v err %v", pdfErr, err)
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "findings.csv,findings.json,report.html,summary.txt" {
		t.Fatalf("files %v", names)
	}

	testHookPDF = nil
	pdfErr, err = WriteOutputs(dir, Formats{PDF: true}, Output{Table: tb})
	if err != nil || pdfErr != nil {
		t.Fatal(pdfErr, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, PDFFile))
	checkPDF(t, b)
	if st, _ := os.Stat(filepath.Join(dir, PDFFile)); runtime.GOOS != "windows" && st.Mode().Perm() != FileMode {
		t.Errorf("mode %v, want %v", st.Mode().Perm(), FileMode)
	}
}
