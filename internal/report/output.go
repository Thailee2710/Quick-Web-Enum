package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// PDFFile is the PDF report written with -format pdf.
const PDFFile = "report.pdf"

// Meta describes one qwe run.
type Meta struct {
	Command     string // scan, check, resolve, ports or paths
	Version     string
	Started     time.Time
	Duration    time.Duration
	Targets     int
	Interrupted bool
}

// Stat is one line of a report's summary table.
type Stat struct{ Label, Value string }

// Column is a result table column.
type Column struct {
	Name  string
	Width float64 // relative width in the PDF
	Kind  string  // "url" (link in HTML), "num", "status", "mime" (media type only in the PDF) or ""
}

// Row is one result table row. Every cell has been through probe.Sanitize.
type Row struct {
	Cells []string
	Group string // status group (2xx, 3xx, 401, 403, 4xx, 5xx, other, err) for colour; "" none
}

// HostRows are the rows of one host.
type HostRows struct {
	Host string
	Rows []Row
}

// Table is the content of report.html (other than scan), report.pdf and
// summary.txt (other than scan): run metadata, a summary table and the
// results grouped by host.
type Table struct {
	Meta
	Stats   []Stat
	Columns []Column
	Hosts   []HostRows
}

// RowCount returns the number of result rows.
func (t Table) RowCount() int {
	n := 0
	for _, h := range t.Hosts {
		n += len(h.Rows)
	}
	return n
}

// ColWidths returns the share of each column as a percentage ("34.0%"),
// from Column.Width like the PDF. report.html uses it in every host's
// <colgroup> with table-layout:fixed, so the columns line up across hosts.
func (t Table) ColWidths() []string {
	total := 0.0
	for _, c := range t.Columns {
		total += c.Width
	}
	out := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		share := 100 / float64(len(t.Columns))
		if total > 0 {
			share = 100 * c.Width / total
		}
		out[i] = fmt.Sprintf("%.1f%%", share)
	}
	return out
}

// Cell cleans a value for a report cell: text received from the network
// goes through probe.Sanitize like every other output.
func Cell(s string) string { return probe.Sanitize(s) }

// GroupRows groups rows by host, keeping first-seen host order and the row
// order within each host. An empty host is shown as "(unknown)".
func GroupRows(hosts []string, rows []Row) []HostRows {
	idx := map[string]int{}
	var out []HostRows
	for i, r := range rows {
		h := Cell(hosts[i])
		if h == "" {
			h = "(unknown)"
		}
		j, ok := idx[h]
		if !ok {
			j = len(out)
			idx[h] = j
			out = append(out, HostRows{Host: h})
		}
		out[j].Rows = append(out[j].Rows, r)
	}
	return out
}

// FindingColumns are the result columns of scan, check and paths, named
// like the CSV header.
var FindingColumns = []Column{
	{Name: "url", Width: 34, Kind: "url"},
	{Name: "status", Width: 7, Kind: "status"},
	{Name: "size", Width: 7, Kind: "num"},
	{Name: "content_type", Width: 18, Kind: "mime"},
	{Name: "title_or_error", Width: 34},
}

// FindingsTable builds the table of findings, grouped by host and sorted
// like report.html (base URL, open port, paths; then by URL).
func FindingsTable(m Meta, stats []Stat, fs []probe.Finding) Table {
	t := Table{Meta: m, Stats: stats, Columns: FindingColumns}
	for _, g := range hostGroups(fs) {
		hr := HostRows{Host: Cell(g.Host)}
		for _, f := range g.Findings {
			hr.Rows = append(hr.Rows, Row{
				Cells: []string{Cell(f.URL), f.StatusText(), fmt.Sprint(f.Size), Cell(f.ContentType), Cell(f.Detail())},
				Group: f.Group(),
			})
		}
		t.Hosts = append(t.Hosts, hr)
	}
	return t
}

// statusOrder lists probe.Finding groups in display order.
var statusOrder = []string{"2xx", "3xx", "401", "403", "4xx", "5xx", "other", "err"}

// StatusCounts renders the number of findings per status group, e.g.
// "2xx=3 3xx=1 err=2"; groups without findings are left out.
func StatusCounts(fs []probe.Finding) string {
	n := map[string]int{}
	for _, f := range fs {
		n[f.Group()]++
	}
	var parts []string
	for _, g := range statusOrder {
		if n[g] > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", g, n[g]))
		}
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

// FindingsCSVRows renders findings as formula-safe v2 CSV rows.
func FindingsCSVRows(fs []probe.Finding) [][]string {
	rows := make([][]string, len(fs))
	for i, f := range fs {
		rows[i] = csvRow(f)
	}
	return rows
}

// ResultsJSON is findings.json of check, resolve, ports and paths.
type ResultsJSON struct {
	Command     string    `json:"command"`
	Version     string    `json:"version"`
	Started     time.Time `json:"started"`
	DurationSec float64   `json:"duration_seconds"`
	Targets     int       `json:"targets"`
	Interrupted bool      `json:"interrupted"`
	Results     any       `json:"results"`
}

// NewResultsJSON wraps the results of a run.
func NewResultsJSON(m Meta, results any) ResultsJSON {
	return ResultsJSON{
		Command: m.Command, Version: m.Version, Started: m.Started,
		DurationSec: m.Duration.Seconds(), Targets: m.Targets,
		Interrupted: m.Interrupted, Results: results,
	}
}

// TableSummaryText renders summary.txt for a command other than scan.
func TableSummaryText(t Table) string {
	var b strings.Builder
	title := "qwe " + t.Version + " " + t.Command + " summary"
	if t.Interrupted {
		title += " (interrupted, partial results)"
	}
	fmt.Fprintln(&b, title)
	fmt.Fprintf(&b, "%-14s%s\n", "Started:", t.Started.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "%-14s%s\n", "Duration:", t.Duration.Round(10*time.Millisecond))
	fmt.Fprintf(&b, "%-14s%d\n", "Targets:", t.Targets)
	for _, s := range t.Stats {
		fmt.Fprintf(&b, "%-14s%s\n", s.Label+":", s.Value)
	}
	return b.String()
}

// Output is what WriteOutputs needs to write any selected format.
type Output struct {
	Table     Table
	JSON      any                   // findings.json content
	CSVHeader []string              // findings.csv; nil: not written by WriteOutputs
	CSVRows   [][]string            // formula-safe rows
	Text      string                // summary.txt; "" uses TableSummaryText(Table)
	HTML      func(io.Writer) error // report.html; nil uses RenderTableHTML(Table)
	Warn      func(string)          // non-fatal notices (report.pdf truncated); nil drops them

	pdf *pdfResult // report.pdf already rendered from Table; nil renders it
}

// pdfResult is a rendered report.pdf.
type pdfResult struct {
	doc   []byte
	stats pdfStats
	err   error
}

// pdfTruncatedWarning is the Warn notice for a report.pdf cut at
// maxPDFPages.
func pdfTruncatedWarning(st pdfStats) string {
	return fmt.Sprintf("report.pdf truncated at %d pages (%d of %d result rows shown); use -format html for all results",
		st.Pages, st.Rows, st.TotalRows)
}

// WriteOutputs writes the selected formats into dir (created if needed).
// A failed PDF export is returned as pdfErr, a *PDFError: report.pdf is
// then not written, a report.pdf left there by an earlier run is deleted
// (regular files only), and every other selected file is still written.
// err joins the other write errors.
func WriteOutputs(dir string, f Formats, o Output) (pdfErr, err error) {
	if err := MkdirAll(dir); err != nil {
		return nil, err
	}
	var errs []error
	if f.CSV && o.CSVHeader != nil {
		errs = append(errs, writeCSVRows(filepath.Join(dir, CSVFile), o.CSVHeader, o.CSVRows))
	}
	if f.JSON {
		js, err := json.MarshalIndent(o.JSON, "", "  ")
		if err == nil {
			err = WriteFile(filepath.Join(dir, JSONFile), append(js, '\n'))
		}
		errs = append(errs, err)
	}
	if f.TXT {
		text := o.Text
		if text == "" {
			text = TableSummaryText(o.Table)
		}
		errs = append(errs, WriteFile(filepath.Join(dir, SummaryFile), []byte(text)))
	}
	if f.HTML {
		render := o.HTML
		if render == nil {
			render = func(w io.Writer) error { return RenderTableHTML(w, o.Table) }
		}
		var page bytes.Buffer
		err := render(&page)
		if err == nil {
			err = WriteFile(filepath.Join(dir, HTMLFile), page.Bytes())
		}
		errs = append(errs, err)
	}
	if f.PDF {
		if o.pdf == nil {
			o.pdf = &pdfResult{}
			o.pdf.doc, o.pdf.stats, o.pdf.err = renderPDF(o.Table)
		}
		doc, st, err := o.pdf.doc, o.pdf.stats, o.pdf.err
		if err != nil {
			pe := &PDFError{Err: err}
			pe.Removed, pe.RemoveErr = removeStalePDF(filepath.Join(dir, PDFFile))
			pdfErr = pe
		} else {
			err = WriteFile(filepath.Join(dir, PDFFile), doc)
			errs = append(errs, err)
			if err == nil && st.Truncated && o.Warn != nil {
				o.Warn(pdfTruncatedWarning(st))
			}
		}
	}
	return pdfErr, errors.Join(errs...)
}

// PDFError is a failed PDF export returned by WriteOutputs: report.pdf
// was not written.
type PDFError struct {
	Err error
	// Removed is the report.pdf of an earlier run that was deleted from
	// the output directory so it is not taken for this run's report; ""
	// when there was none.
	Removed string
	// RemoveErr tells why an earlier report.pdf was left in place (not a
	// regular file, or it could not be deleted).
	RemoveErr error
}

func (e *PDFError) Error() string { return e.Err.Error() }
func (e *PDFError) Unwrap() error { return e.Err }

// removeStalePDF deletes path when it is a regular file. It never follows
// a symlink (os.Lstat) and leaves anything else in place.
func removeStalePDF(path string) (removed string, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file; left in place", path)
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	return path, nil
}

// writeCSVRows writes a CSV file with header and rows.
func writeCSVRows(path string, header []string, rows [][]string) error {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(header)
	for _, r := range rows {
		_ = w.Write(r)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return WriteFile(path, buf.Bytes())
}
