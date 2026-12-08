package report

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// These tests read the PDF file itself: they inflate each page's content
// stream and decode its text. In the embedded Noto Sans the glyph id of a
// printable ASCII character is its code point minus 29 (the font is pinned
// by hash in fonts/SOURCE.md); other glyphs decode as '·'.

var (
	pdfStream = regexp.MustCompile(`(?s)<<([^>]*?/Filter\s*/FlateDecode[^>]*?)>>\s*stream\r?\n(.*?)\r?\nendstream`)
	pdfTJ     = regexp.MustCompile(`\[<([0-9A-Fa-f]*)>\] TJ`)
)

// headerBand is the fill colour of the result table header band.
const headerBand = "0.914 0.925 0.945 rg"

// pdfPages returns the decoded text of each page content stream (font
// streams are skipped), in file order, and the raw operators.
func pdfPages(t *testing.T, b []byte) (texts, ops []string) {
	t.Helper()
	for _, m := range pdfStream.FindAllSubmatch(b, -1) {
		if bytes.Contains(m[1], []byte("Length1")) || bytes.Contains(m[1], []byte("/Subtype")) {
			continue
		}
		r, err := zlib.NewReader(bytes.NewReader(m[2]))
		if err != nil {
			continue
		}
		data, err := io.ReadAll(r)
		if err != nil || !bytes.Contains(data, []byte(" TJ")) {
			continue
		}
		var lines []string
		for _, tj := range pdfTJ.FindAllSubmatch(data, -1) {
			var s strings.Builder
			for i := 0; i+4 <= len(tj[1]); i += 4 {
				gid, _ := strconv.ParseUint(string(tj[1][i:i+4]), 16, 16)
				if gid >= 3 && gid <= 0x7e-29 {
					s.WriteByte(byte(gid + 29))
				} else {
					s.WriteString("·")
				}
			}
			lines = append(lines, s.String())
		}
		texts = append(texts, strings.Join(lines, "\n"))
		ops = append(ops, string(data))
	}
	return texts, ops
}

func TestPDFFileManyRowsPages(t *testing.T) {
	fs := append(findings(1500, "a.test"), findings(1500, "b.test")...)
	var buf bytes.Buffer
	if err := SafeRenderPDF(&buf, FindingsTable(pdfMeta(), []Stat{{"Results", "3000"}}, fs)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), PDFFile)
	if err := WriteFile(path, buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	n := checkPDF(t, b)
	texts, ops := pdfPages(t, b)
	if len(texts) != n || n < 2 {
		t.Fatalf("%d content streams for %d pages", len(texts), n)
	}
	if !strings.HasPrefix(texts[0], "qwe report\n") {
		t.Errorf("page 1 starts with %.40q", texts[0])
	}
	rows := 0
	for i, text := range texts {
		// The header band and the column names on every page.
		if strings.Count(ops[i], headerBand) != 1 {
			t.Errorf("page %d: %d header bands", i+1, strings.Count(ops[i], headerBand))
		}
		const header = "url\nstatus\nsize\ncontent_type\ntitle_or_error\n"
		if i == 0 && !strings.Contains(text, "\nResults\n"+header) || i > 0 && !strings.HasPrefix(text, header) {
			t.Errorf("page %d: table header missing or not at the top: %.60q", i+1, text)
		}
		if !strings.HasSuffix(text, fmt.Sprintf("\nPage %d of %d", i+1, n)) {
			t.Errorf("page %d: footer %q", i+1, text[max(0, len(text)-20):])
		}
		rows += strings.Count(text, "http://")
	}
	if rows != 3000 {
		t.Errorf("%d URL rows across pages, want 3000", rows)
	}
	if !strings.Contains(texts[n-1], "http://b.test/path/01499") {
		t.Error("last row not on the last page")
	}
	t.Logf("%d pages, header and \"Page i of %d\" on each", n, n)
}

func TestPDFFileNote(t *testing.T) {
	for _, c := range []struct {
		title string
		note  bool
	}{{"Tiếng Việt", false}, {"中文 😀 👨‍👩‍👧", true}} {
		tb := FindingsTable(pdfMeta(), nil, findings(1, "a.test"))
		tb.Hosts[0].Rows[0].Cells[4] = c.title
		b, err := RenderPDF(tb)
		if err != nil {
			t.Fatal(err)
		}
		texts, _ := pdfPages(t, b)
		got := strings.Contains(texts[len(texts)-1], "\n"+PDFMissingGlyphNote+"\n")
		if got != c.note {
			t.Errorf("%q: note %v, want %v", c.title, got, c.note)
		}
	}
}
