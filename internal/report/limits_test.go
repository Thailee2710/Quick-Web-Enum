package report

import (
	"bytes"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// hugeFindings returns n redirects whose URL, content type and Location
// (shown as title_or_error) are each 4,000 characters long.
func hugeFindings(n int) []probe.Finding {
	long := strings.Repeat("abcdefgh/", 445)[:4000]
	fs := make([]probe.Finding, n)
	for i := range fs {
		fs[i] = probe.Finding{
			URL: "http://a.test/" + long[:4000-14], Host: "a.test", Status: 302,
			ContentType: long, Location: long,
		}
	}
	return fs
}

// measurePDF renders tb and logs time, pages and allocation. TotalAlloc
// counts every allocation (most of it is gopdf's per-page compressor,
// freed at once); HeapSys is the heap the process holds.
func measurePDF(t *testing.T, name string, tb Table) ([]byte, pdfStats, time.Duration, uint64, uint64) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	b, st, err := renderPDF(tb)
	el := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	alloc := after.TotalAlloc - before.TotalAlloc
	t.Logf("%s: %d pages, %d bytes, %s, %d MiB allocated, %d mallocs, heap sys %d MiB",
		name, st.Pages, len(b), el, alloc>>20, after.Mallocs-before.Mallocs, after.HeapSys>>20)
	return b, st, el, alloc, after.HeapSys
}

// 1,000 rows of 4,000-character cells stay within the page cap, in
// reasonable time and memory.
func TestPDFHugeCellsBounded(t *testing.T) {
	b, st, el, alloc, heap := measurePDF(t, "1000 rows x 4000-char cells", FindingsTable(pdfMeta(), nil, hugeFindings(1000)))
	if st.Pages > maxPDFPages || st.Pages != checkPDF(t, b) {
		t.Errorf("%d pages, want <= %d", st.Pages, maxPDFPages)
	}
	if st.Rows != 1000 || st.Truncated || st.CutCells != 3000 {
		t.Errorf("stats: rows %d truncated %v cut cells %d", st.Rows, st.Truncated, st.CutCells)
	}
	if el > 30*time.Second {
		t.Errorf("took %s", el)
	}
	if alloc > 2<<30 || heap > 512<<20 {
		t.Errorf("allocated %d MiB, heap %d MiB", alloc>>20, heap>>20)
	}
}

// At the real cap: 3,000 such rows would need about 3,000 pages; the PDF
// stops at maxPDFPages with the truncation page last.
func TestPDFHugeCellsPageCap(t *testing.T) {
	if testing.Short() {
		t.Skip("renders 2,000 pages")
	}
	b, st, el, alloc, heap := measurePDF(t, "3000 rows x 4000-char cells", FindingsTable(pdfMeta(), nil, hugeFindings(3000)))
	if st.Pages != maxPDFPages || checkPDF(t, b) != maxPDFPages || !st.Truncated || st.Rows >= 3000 {
		t.Errorf("pages %d, stats rows %d truncated %v", st.Pages, st.Rows, st.Truncated)
	}
	if el > 60*time.Second || alloc > 4<<30 || heap > 512<<20 {
		t.Errorf("took %s, allocated %d MiB, heap %d MiB", el, alloc>>20, heap>>20)
	}
}

// A cell wraps to at most maxPDFCellLines lines plus the truncation mark.
func TestPDFCellLinesCap(t *testing.T) {
	gp, err := newPDF(new(bool))
	if err != nil {
		t.Fatal(err)
	}
	p := &pdfWriter{gp: gp, widths: map[widthKey]float64{}}
	long := strings.Repeat("abcdefgh/", 445)[:4000]
	lines := p.cellLines(long, 80, false, fsTable)
	if len(lines) <= maxPDFCellLines || len(lines) > maxPDFCellLines+3 ||
		!strings.HasPrefix(lines[maxPDFCellLines], "…") || p.stats.CutCells != 1 {
		t.Fatalf("%d lines, extra %q", len(lines), lines[maxPDFCellLines:])
	}
	if !strings.HasPrefix(long, strings.Join(lines[:maxPDFCellLines], "")) {
		t.Error("kept lines are not the start of the value")
	}
	short := p.cellLines("text/html", 80, false, fsTable)
	if len(short) != 1 || p.stats.CutCells != 1 {
		t.Errorf("short cell %q", short)
	}
	exact, cut := p.wrapN(strings.Repeat("abcdefgh/", 3), p.width("abcdefgh/", false, fsTable)+0.1, false, fsTable, 3)
	if len(exact) != 3 || cut {
		t.Errorf("exactly the limit: %q cut %v", exact, cut)
	}
}

// Past maxPDFPages the table stops, the last page says so, and
// WriteOutputs warns.
func TestPDFPageCap(t *testing.T) {
	old := maxPDFPages
	maxPDFPages = 6
	t.Cleanup(func() { maxPDFPages = old })
	fs := append(findings(1500, "a.test"), findings(1500, "b.test")...)
	tb := FindingsTable(pdfMeta(), nil, fs)
	b, st, err := renderPDF(tb)
	if err != nil {
		t.Fatal(err)
	}
	n := checkPDF(t, b)
	if n != 6 || st.Pages != 6 || !st.Truncated || st.Rows == 0 || st.Rows >= 3000 || st.TotalRows != 3000 {
		t.Fatalf("pages %d/%d stats %+v", n, st.Pages, st)
	}
	texts, _ := pdfPages(t, b)
	last := texts[len(texts)-1]
	if !strings.HasPrefix(last, pdfTruncatedNote(6)+"\n") ||
		!strings.Contains(last, fmt.Sprintf("%d of 3000 result rows are shown.", st.Rows)) ||
		strings.Contains(last, "http://") || !strings.HasSuffix(last, "Page 6 of 6") {
		t.Errorf("last page %q", last)
	}
	if got := strings.Count(strings.Join(texts, "\n"), "http://"); got != st.Rows {
		t.Errorf("%d URLs drawn, %d rows counted", got, st.Rows)
	}

	var warned []string
	dir := t.TempDir()
	pdfErr, err := WriteOutputs(dir, Formats{PDF: true}, Output{Table: tb, Warn: func(s string) { warned = append(warned, s) }})
	if pdfErr != nil || err != nil {
		t.Fatal(pdfErr, err)
	}
	want := fmt.Sprintf("report.pdf truncated at 6 pages (%d of 3000 result rows shown); use -format html for all results", st.Rows)
	if len(warned) != 1 || warned[0] != want {
		t.Errorf("warnings %q", warned)
	}

	// Under the cap: no truncation, no warning.
	warned = nil
	if _, err := WriteOutputs(dir, Formats{PDF: true}, Output{Table: sampleTable(), Warn: func(s string) { warned = append(warned, s) }}); err != nil || warned != nil {
		t.Errorf("err %v warnings %q", err, warned)
	}
}

// The PDF shows only the media type of content_type, so a common row
// takes one line; the other formats keep the full value.
func TestPDFContentTypeMediaType(t *testing.T) {
	tb := FindingsTable(pdfMeta(), nil, findings(3, "a.test"))
	if got := tb.Hosts[0].Rows[0].Cells[3]; got != "text/html; charset=utf-8" {
		t.Fatalf("table cell %q", got)
	}
	cells := pdfCells(tb.Columns, tb.Hosts[0].Rows[0].Cells)
	if cells[3] != "text/html" || tb.Hosts[0].Rows[0].Cells[3] != "text/html; charset=utf-8" {
		t.Errorf("pdf cells %q, table %q", cells, tb.Hosts[0].Rows[0].Cells)
	}
	b, err := RenderPDF(tb)
	if err != nil {
		t.Fatal(err)
	}
	texts, _ := pdfPages(t, b)
	if strings.Contains(texts[0], "charset") || strings.Count(texts[0], "\ntext/html\n") != 3 {
		t.Errorf("page 1 %q", texts[0])
	}
	// One line per row: the URL, status, size, media type and title.
	if !strings.Contains(texts[0], "http://a.test/path/00000\n200\n0\ntext/html\nPage 0\n") {
		t.Errorf("row 1 not on one line: %q", texts[0])
	}
	var h bytes.Buffer
	if err := RenderTableHTML(&h, tb); err != nil || !strings.Contains(h.String(), "text/html; charset=utf-8") {
		t.Errorf("html lost the full content type: %v", err)
	}
}
