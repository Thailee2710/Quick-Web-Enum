package report

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/signintech/gopdf"
)

// PDFMissingGlyphNote ends report.pdf when a character had no glyph in the
// embedded font and was drawn as '?'.
const PDFMissingGlyphNote = "Characters missing from the embedded font are shown as ?; see report.html"

// Page layout in points (A4 portrait).
const (
	pdfPageW      = 595.28
	pdfPageH      = 841.89
	pdfMarginX    = 40.0
	pdfMarginTop  = 40.0
	pdfMarginBot  = 44.0 // the footer sits inside the bottom margin
	pdfContentW   = pdfPageW - 2*pdfMarginX
	pdfBottom     = pdfPageH - pdfMarginBot
	pdfCellPad    = 2.5
	pdfLabelWidth = 110.0 // label column of the summary table

	fsTitle   = 18.0
	fsHeading = 11.0
	fsMeta    = 9.0
	fsTable   = 7.5
	fsFooter  = 7.5

	// maxPDFCell caps the characters of one cell: a hostile Location
	// header could otherwise fill hundreds of pages. The full value stays
	// in the other formats.
	maxPDFCell = 4000
	// maxPDFCellLines caps the lines one cell takes once wrapped, so a
	// result row never needs more than about half a page.
	maxPDFCellLines = 40
)

// maxPDFPages caps the pages of report.pdf, the truncation page included.
// Rows that do not fit are left out (they stay in the other formats). A
// variable so tests can lower it.
var maxPDFPages = 2000

// pdfTruncated marks a cell cut at maxPDFCell.
const pdfTruncated = " … [truncated, see report.html]"

// pdfLinesCut ends a cell cut at maxPDFCellLines.
const pdfLinesCut = "… [truncated, see report.html]"

// pdfTruncatedNote is the text of the last page when the results did not
// fit in maxPDFPages.
func pdfTruncatedNote(pages int) string {
	return fmt.Sprintf("PDF truncated at %d pages; see report.html for all results", pages)
}

// pdfFull stops the result table when the next page would pass
// maxPDFPages; results recovers it.
type pdfFull struct{}

// testHookPDF runs at the start of every PDF rendering; tests use it to
// force a failure.
var testHookPDF func()

type rgb struct{ r, g, b uint8 }

var (
	colText   = rgb{29, 31, 35}
	colMuted  = rgb{93, 100, 112}
	colLine   = rgb{220, 224, 230}
	colHeadBg = rgb{233, 236, 241}
	colHostBg = rgb{245, 247, 250}
	colStatus = map[string]rgb{
		"2xx": {29, 122, 58}, "3xx": {138, 90, 0}, "401": {155, 44, 155},
		"403": {179, 38, 30}, "err": {107, 111, 118},
	}
)

// pdfStats describes a rendered PDF; tests check it.
type pdfStats struct {
	Pages       int
	Headers     int // result table headers drawn (one per page the table is on)
	HostRows    int
	Rows        int
	Substituted bool // a character was drawn as '?'
	Note        bool // PDFMissingGlyphNote was written
	Footers     []string
	CutCells    int  // cells cut at maxPDFCellLines
	Truncated   bool // rows left out at maxPDFPages; Rows were drawn
	TotalRows   int  // result rows in the table
}

// SafeRenderPDF renders report.pdf for t into w. Any error or panic while
// building the document is returned as an error and nothing is written to
// w, so a failed export never leaves a partial file.
func SafeRenderPDF(w io.Writer, t Table) error {
	b, err := RenderPDF(t)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// RenderPDF renders report.pdf for t: A4, title, run metadata, summary
// table and the results per host with the table header repeated on every
// page and "Page i of N" footers. Text is drawn with the embedded Noto
// Sans subset; characters it lacks become '?' and add PDFMissingGlyphNote.
// It never panics.
func RenderPDF(t Table) ([]byte, error) {
	b, _, err := renderPDF(t)
	return b, err
}

func renderPDF(t Table) (b []byte, st pdfStats, err error) {
	defer func() {
		if r := recover(); r != nil {
			b, st, err = nil, pdfStats{}, fmt.Errorf("internal error: %v", r)
		}
	}()
	if testHookPDF != nil {
		testHookPDF()
	}
	b, st, missing, err := layoutPDF(t, false)
	if err == nil && missing && !st.Note {
		// gopdf substituted a glyph our own check did not see: render
		// again with the note.
		b, st, _, err = layoutPDF(t, true)
	}
	return b, st, err
}

// pdfWriter lays out one document.
type pdfWriter struct {
	gp      *gopdf.GoPdf
	widths  map[widthKey]float64
	glyphs  map[rune]bool
	font    widthKey // current font: rune unused
	y       float64
	fresh   bool // nothing drawn on the page below the header yet
	inTable bool // a new page starts with the result table header
	cols    []Column
	colW    []float64
	stats   pdfStats
}

type widthKey struct {
	r    rune
	bold bool
	size float64
}

// must turns a gopdf error into a panic; renderPDF recovers it.
func must(err error) {
	if err != nil {
		panic(err)
	}
}

func layoutPDF(t Table, forceNote bool) ([]byte, pdfStats, bool, error) {
	missing := false
	gp, err := newPDF(&missing)
	if err != nil {
		return nil, pdfStats{}, false, err
	}
	p := &pdfWriter{gp: gp, widths: map[widthKey]float64{}, glyphs: map[rune]bool{}}
	p.newPage()
	p.title(t)
	p.summary(t)
	p.results(t)
	if p.stats.Truncated {
		p.newPage()
		p.setFont(true, fsHeading)
		p.color(colText)
		p.textAt(pdfMarginX, p.y, pdfTruncatedNote(p.gp.GetNumberOfPages()))
		p.y += lineH(fsHeading) + 4
		p.setFont(false, fsMeta)
		p.color(colMuted)
		p.textAt(pdfMarginX, p.y, fmt.Sprintf("%d of %d result rows are shown.", p.stats.Rows, p.stats.TotalRows))
		p.y += lineH(fsMeta)
		p.fresh = false
	}
	if p.stats.Substituted || forceNote {
		p.inTable = false
		p.y += 10
		p.ensure(fsMeta * 1.3)
		p.setFont(false, fsMeta)
		p.color(colMuted)
		p.textAt(pdfMarginX, p.y, PDFMissingGlyphNote)
		p.stats.Note = true
	}
	p.footers(t)
	var buf bytes.Buffer
	if _, err := gp.WriteTo(&buf); err != nil {
		return nil, pdfStats{}, false, err
	}
	return buf.Bytes(), p.stats, missing, nil
}

func lineH(size float64) float64 { return size * 1.3 }

func (p *pdfWriter) setFont(bold bool, size float64) {
	k := widthKey{bold: bold, size: size}
	if p.font == k {
		return
	}
	style := ""
	if bold {
		style = "B"
	}
	must(p.gp.SetFont(fontFamily, style, size))
	p.font = k
}

func (p *pdfWriter) color(c rgb) { p.gp.SetTextColor(c.r, c.g, c.b) }

func (p *pdfWriter) textAt(x, y float64, s string) {
	if s == "" {
		return
	}
	p.gp.SetXY(x, y)
	must(p.gp.Cell(nil, s))
}

// newPage starts a page. Within the result table it stops the table
// (panics with pdfFull) when the page would leave no room for the
// truncation page under maxPDFPages.
func (p *pdfWriter) newPage() {
	if p.inTable && p.gp.GetNumberOfPages() >= maxPDFPages-1 {
		panic(pdfFull{})
	}
	p.gp.AddPage()
	p.y = pdfMarginTop
	p.fresh = true
	if p.inTable {
		p.header()
	}
}

// ensure starts a new page unless h more points fit on this one.
func (p *pdfWriter) ensure(h float64) {
	if p.y+h > pdfBottom && !p.fresh {
		p.newPage()
	}
}

// hasGlyph reports whether the embedded font draws r. Regular and Bold
// cover the same characters.
func (p *pdfWriter) hasGlyph(r rune) bool {
	ok, seen := p.glyphs[r]
	if !seen {
		var err error
		ok, err = p.gp.IsCurrFontContainGlyph(r)
		ok = ok && err == nil
		p.glyphs[r] = ok
	}
	return ok
}

// pdfText replaces every rune has rejects with '?'.
func pdfText(s string, has func(rune) bool) string {
	var b strings.Builder
	for _, r := range s {
		if has(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune(missingGlyph)
		}
	}
	return b.String()
}

// text prepares a value for drawing: probe.Sanitize (like every other
// format), the cell length cap, and '?' for characters without a glyph.
func (p *pdfWriter) text(s string) string {
	s = Cell(s)
	if utf8.RuneCountInString(s) > maxPDFCell {
		s = string([]rune(s)[:maxPDFCell]) + pdfTruncated
	}
	out := pdfText(s, p.hasGlyph)
	if out != s {
		p.stats.Substituted = true
	}
	return out
}

// runeWidth is the advance of r in the current font (no kerning).
func (p *pdfWriter) runeWidth(r rune) float64 {
	k := widthKey{r: r, bold: p.font.bold, size: p.font.size}
	w, ok := p.widths[k]
	if !ok {
		var err error
		w, err = p.gp.MeasureTextWidth(string(r))
		must(err)
		p.widths[k] = w
	}
	return w
}

func (p *pdfWriter) width(s string, bold bool, size float64) float64 {
	p.setFont(bold, size)
	w := 0.0
	for _, r := range s {
		w += p.runeWidth(r)
	}
	return w
}

// isBreak reports characters a line may break after.
func isBreak(r rune) bool { return strings.ContainsRune(" /-?&=_.,;:|", r) }

// wrap splits s into lines no wider than width, breaking after a space or
// URL separator when possible and anywhere otherwise (long URLs). It
// always returns at least one line.
func (p *pdfWriter) wrap(s string, width float64, bold bool, size float64) []string {
	lines, _ := p.wrapN(s, width, bold, size, 0)
	return lines
}

// cellLines wraps a prepared cell value and caps it at maxPDFCellLines,
// ending a cut cell with pdfLinesCut.
func (p *pdfWriter) cellLines(s string, width float64, bold bool, size float64) []string {
	lines, cut := p.wrapN(s, width, bold, size, maxPDFCellLines)
	if cut {
		p.stats.CutCells++
		lines = append(lines, p.wrap(pdfLinesCut, width, bold, size)...)
	}
	return lines
}

// wrapN is wrap that stops after limit lines (0: no limit); cut reports
// that text was left out.
func (p *pdfWriter) wrapN(s string, width float64, bold bool, size float64, limit int) (_ []string, cut bool) {
	p.setFont(bold, size)
	var lines []string
	var line []rune
	w := 0.0
	flush := func(n int) { // emit line[:n], keep the rest
		lines = append(lines, strings.TrimRight(string(line[:n]), " "))
		rest := line[n:]
		for len(rest) > 0 && rest[0] == ' ' {
			rest = rest[1:]
		}
		line = append([]rune(nil), rest...)
		w = 0
		for _, r := range line {
			w += p.runeWidth(r)
		}
	}
	for _, r := range s {
		rw := p.runeWidth(r)
		for len(line) > 0 && w+rw > width {
			brk := 0
			for i := len(line) - 1; i > 0; i-- {
				if isBreak(line[i-1]) {
					brk = i
					break
				}
			}
			if brk == 0 { // no break opportunity: cut anywhere
				brk = len(line)
			}
			flush(brk)
			if limit > 0 && len(lines) >= limit { // r is still to come
				return lines[:limit], true
			}
		}
		if r == ' ' && len(line) == 0 && len(lines) > 0 {
			continue
		}
		line = append(line, r)
		w += rw
	}
	if len(line) > 0 || len(lines) == 0 {
		lines = append(lines, strings.TrimRight(string(line), " "))
	}
	if limit > 0 && len(lines) > limit {
		return lines[:limit], true
	}
	return lines, false
}

func (p *pdfWriter) title(t Table) {
	p.setFont(true, fsTitle)
	p.color(colText)
	p.textAt(pdfMarginX, p.y, "qwe report")
	p.y += lineH(fsTitle) + 4
	meta := [][2]string{
		{"Version", t.Version},
		{"Command", t.Command},
		{"Started", t.Started.Format("2006-01-02 15:04:05")},
		{"Duration", fmt.Sprintf("%.2fs", t.Duration.Seconds())},
		{"Targets", strconv.Itoa(t.Targets)},
	}
	if t.Interrupted {
		meta = append(meta, [2]string{"Status", "interrupted, partial results"})
	}
	for _, m := range meta {
		p.setFont(true, fsMeta)
		p.color(colMuted)
		p.textAt(pdfMarginX, p.y, m[0]+":")
		p.setFont(false, fsMeta)
		p.color(colText)
		p.textAt(pdfMarginX+60, p.y, p.text(m[1]))
		p.y += lineH(fsMeta)
	}
}

func (p *pdfWriter) heading(s string) {
	p.y += 10
	p.ensure(lineH(fsHeading) + 4 + lineH(fsTable) + 2*pdfCellPad)
	p.setFont(true, fsHeading)
	p.color(colText)
	p.textAt(pdfMarginX, p.y, s)
	p.y += lineH(fsHeading) + 4
}

func (p *pdfWriter) summary(t Table) {
	p.heading("Summary")
	stats := append([]Stat{{"Rows", strconv.Itoa(t.RowCount())}}, t.Stats...)
	ws := []float64{pdfLabelWidth, pdfContentW - pdfLabelWidth}
	for _, s := range stats {
		p.cellsRow(ws, []string{s.Label, s.Value}, []bool{true, false}, nil)
	}
}

// cellsRow draws one table row at x = margin with column widths ws,
// splitting it across pages when it does not fit. color, if set, gives the
// text colour of column i.
func (p *pdfWriter) cellsRow(ws []float64, cells []string, bold []bool, color func(int) rgb) {
	lines := make([][]string, len(ws))
	n := 1
	for i := range ws {
		c := ""
		if i < len(cells) {
			c = cells[i]
		}
		lines[i] = p.cellLines(p.text(c), ws[i]-2*pdfCellPad, bold[i], fsTable)
		n = max(n, len(lines[i]))
	}
	lh := lineH(fsTable)
	fullPage := int((pdfBottom - pdfMarginTop - p.headerHeight() - 2*pdfCellPad) / lh)
	for start := 0; start < n; {
		avail := int((pdfBottom - p.y - 2*pdfCellPad) / lh)
		rest := n - start
		if avail < rest && !p.fresh && (avail < 1 || start == 0 && rest <= fullPage) {
			p.newPage()
			continue
		}
		k := max(1, min(avail, rest))
		h := float64(k)*lh + 2*pdfCellPad
		x := pdfMarginX
		for i, w := range ws {
			p.setFont(bold[i], fsTable)
			c := colText
			if color != nil {
				c = color(i)
			}
			p.color(c)
			for j := start; j < start+k && j < len(lines[i]); j++ {
				p.textAt(x+pdfCellPad, p.y+pdfCellPad+float64(j-start)*lh, lines[i][j])
			}
			x += w
		}
		p.gp.SetStrokeColor(colLine.r, colLine.g, colLine.b)
		p.gp.SetLineWidth(0.5)
		p.gp.Line(pdfMarginX, p.y+h, pdfMarginX+pdfContentW, p.y+h)
		p.y += h
		p.fresh = false
		start += k
	}
}

func (p *pdfWriter) headerHeight() float64 {
	if !p.inTable {
		return 0
	}
	return lineH(fsTable) + 2*pdfCellPad
}

// header draws the result table header (column names on a grey band).
func (p *pdfWriter) header() {
	h := p.headerHeight()
	p.gp.SetFillColor(colHeadBg.r, colHeadBg.g, colHeadBg.b)
	p.gp.RectFromUpperLeftWithStyle(pdfMarginX, p.y, pdfContentW, h, "F")
	p.setFont(true, fsTable)
	p.color(colText)
	x := pdfMarginX
	for i, c := range p.cols {
		name := c.Name
		if p.width(name, true, fsTable) > p.colW[i]-2*pdfCellPad {
			name = p.wrap(name, p.colW[i]-2*pdfCellPad, true, fsTable)[0]
		}
		p.textAt(x+pdfCellPad, p.y+pdfCellPad, name)
		x += p.colW[i]
	}
	p.y += h
	p.stats.Headers++
}

func (p *pdfWriter) results(t Table) {
	p.heading("Results")
	if len(t.Columns) == 0 || len(t.Hosts) == 0 {
		p.setFont(false, fsMeta)
		p.color(colMuted)
		p.textAt(pdfMarginX, p.y, "No results.")
		p.y += lineH(fsMeta)
		return
	}
	p.cols = t.Columns
	total := 0.0
	for _, c := range t.Columns {
		total += c.Width
	}
	p.colW = make([]float64, len(t.Columns))
	for i, c := range t.Columns {
		if total > 0 {
			p.colW[i] = pdfContentW * c.Width / total
		} else {
			p.colW[i] = pdfContentW / float64(len(t.Columns))
		}
	}
	p.stats.TotalRows = t.RowCount()
	p.inTable = true
	p.header()
	p.fresh = false
	defer func() {
		p.inTable = false
		if r := recover(); r != nil {
			if _, ok := r.(pdfFull); !ok {
				panic(r)
			}
			p.stats.Truncated = true
		}
	}()
	bold := make([]bool, len(p.cols))
	for _, h := range t.Hosts {
		p.hostRow(h.Host)
		for _, r := range h.Rows {
			group := r.Group
			p.cellsRow(p.colW, pdfCells(p.cols, r.Cells), bold, func(i int) rgb {
				if p.cols[i].Kind == "status" {
					if c, ok := colStatus[group]; ok {
						return c
					}
				}
				return colText
			})
			p.stats.Rows++
		}
	}
}

// pdfCells shortens cells for the PDF only: a "mime" column keeps the
// media type before ';' ("text/html; charset=utf-8" is "text/html").
func pdfCells(cols []Column, cells []string) []string {
	var out []string
	for i, c := range cols {
		if c.Kind != "mime" || i >= len(cells) {
			continue
		}
		if j := strings.IndexByte(cells[i], ';'); j >= 0 {
			if out == nil {
				out = slices.Clone(cells)
			}
			out[i] = strings.TrimSpace(cells[i][:j])
		}
	}
	if out == nil {
		return cells
	}
	return out
}

// hostRow draws the host band; it moves to a new page with the host's
// first row when they do not both fit.
func (p *pdfWriter) hostRow(host string) {
	lines := p.cellLines(p.text(host), pdfContentW-2*pdfCellPad, true, fsTable+0.5)
	lh := lineH(fsTable + 0.5)
	h := float64(len(lines))*lh + 2*pdfCellPad
	p.ensure(h + lineH(fsTable) + 2*pdfCellPad)
	p.gp.SetFillColor(colHostBg.r, colHostBg.g, colHostBg.b)
	p.gp.RectFromUpperLeftWithStyle(pdfMarginX, p.y, pdfContentW, h, "F")
	p.setFont(true, fsTable+0.5)
	p.color(colText)
	for i, l := range lines {
		p.textAt(pdfMarginX+pdfCellPad, p.y+pdfCellPad+float64(i)*lh, l)
	}
	p.y += h
	p.fresh = false
	p.stats.HostRows++
}

// footers writes "qwe report · <command>" and "Page i of N" on every page.
func (p *pdfWriter) footers(t Table) {
	n := p.gp.GetNumberOfPages()
	p.stats.Pages = n
	left := p.text("qwe report · " + t.Command + " · " + t.Version)
	y := pdfPageH - pdfMarginBot + 16
	for i := 1; i <= n; i++ {
		must(p.gp.SetPage(i))
		p.setFont(false, fsFooter)
		p.color(colMuted)
		p.textAt(pdfMarginX, y, left)
		label := fmt.Sprintf("Page %d of %d", i, n)
		p.textAt(pdfMarginX+pdfContentW-p.width(label, false, fsFooter), y, label)
		p.stats.Footers = append(p.stats.Footers, label)
	}
}
