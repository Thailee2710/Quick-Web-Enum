// Package report writes scan results: CSV (v2 header), JSON, a plain text
// summary and a self-contained HTML report rendered with html/template.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// CSVHeader is the v2 CSV header.
var CSVHeader = []string{"url", "status", "size", "content_type", "title_or_error"}

// File names written by WriteAll.
const (
	HTMLFile    = "report.html"
	JSONFile    = "findings.json"
	CSVFile     = "findings.csv"
	SummaryFile = "summary.txt"
)

// Groups lists the path groups shown in summaries, in display order.
var Groups = []string{"2xx", "3xx", "401", "403", "other"}

// Summary describes a scan.
type Summary struct {
	Version     string         `json:"version"`
	Started     time.Time      `json:"started"`
	Duration    time.Duration  `json:"-"`
	DurationSec float64        `json:"duration_seconds"`
	Targets     int            `json:"targets"`
	Skipped     int            `json:"skipped"`
	LiveHosts   int            `json:"live_hosts"`
	LiveURLs    []string       `json:"live_urls"`
	OpenPorts   []string       `json:"open_ports"`
	NoHTTP      int            `json:"open_ports_without_http"`      // open ports that gave no HTTP(S) response (plain HTTP on TLS not included)
	PlainTLS    int            `json:"open_ports_plain_http_on_tls"` // open ports whose TLS probe was answered with plain HTTP
	Paths       map[string]int `json:"paths"`
	Filtered    int            `json:"soft404_filtered"`
	Requests    int            `json:"requests"`
	Interrupted bool           `json:"interrupted"`
	Report      string         `json:"report,omitempty"`
}

// PlainHTTPOnTLSLabel starts the title_or_error of an open-port row whose
// https probe was answered with plain HTTP, e.g. "open port, plain HTTP on
// TLS probe (https: server answered with HTTP; http: timeout)".
const PlainHTTPOnTLSLabel = "open port, plain HTTP on TLS probe"

// IsPlainHTTPOnTLS reports whether f is an open-port row whose https probe
// was answered with plain HTTP (QA-G1-R2-01). Such rows are counted in
// Summary.PlainTLS, not in Summary.NoHTTP.
func IsPlainHTTPOnTLS(f probe.Finding) bool {
	return f.Kind == "port" && strings.HasPrefix(f.Error, PlainHTTPOnTLSLabel)
}

// Data is everything a report needs.
type Data struct {
	Summary  Summary         `json:"summary"`
	Findings []probe.Finding `json:"findings"`
}

// PathGroup maps a finding to its summary group (2xx, 3xx, 401, 403, other).
func PathGroup(f probe.Finding) string {
	switch g := f.Group(); g {
	case "2xx", "3xx", "401", "403":
		return g
	default:
		return "other"
	}
}

// CountPaths counts path findings per summary group.
func CountPaths(fs []probe.Finding) map[string]int {
	m := map[string]int{}
	for _, g := range Groups {
		m[g] = 0
	}
	for _, f := range fs {
		if f.Kind == "path" {
			m[PathGroup(f)]++
		}
	}
	return m
}

// SafeJoin joins name to dir and refuses anything that would escape dir.
func SafeJoin(dir, name string) (string, error) {
	if !filepath.IsLocal(name) || strings.ContainsAny(name, `/\`) {
		return "", fmt.Errorf("unsafe output file name %q", name)
	}
	return filepath.Join(dir, name), nil
}

// Output permissions: results may reveal internal hosts, so they are
// private to the user running qwe.
const (
	DirMode  os.FileMode = 0o700
	FileMode os.FileMode = 0o600
)

// MkdirAll creates dir (and parents) with DirMode.
func MkdirAll(dir string) error { return os.MkdirAll(dir, DirMode) }

// testHookBeforeReplace runs between the Lstat check and the write in
// WriteFile; tests use it to swap the target for a symlink (SEC-G1-R1-02).
var testHookBeforeReplace func(path string)

// WriteFile writes data to path with FileMode. An existing path that is not
// a regular file (a planted symlink, a directory …) is refused. The data is
// written to a temporary file in the same directory (os.CreateTemp, 0600),
// synced, closed and then renamed over path. Rename replaces the directory
// entry itself and never follows a symlink, so a file swapped in after the
// check cannot redirect or truncate a file outside the output directory
// (SEC-G1-R1-02); readers see either the old or the new content.
func WriteFile(path string, data []byte) error {
	st, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case !st.Mode().IsRegular():
		return fmt.Errorf("refusing to write %s: not a regular file (%s)", path, st.Mode().Type())
	}
	if testHookBeforeReplace != nil {
		testHookBeforeReplace(path)
	}
	return replaceFile(path, data)
}

// replaceFile writes data to a temporary file next to path and renames it
// over path. The temporary file is removed on any error.
func replaceFile(path string, data []byte) (err error) {
	dir, base := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	_, werr := f.Write(data) // os.CreateTemp creates the file with mode 0600 (FileMode)
	if err = errors.Join(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	if st, serr := os.Lstat(path); serr == nil && st.IsDir() {
		return fmt.Errorf("refusing to write %s: is a directory", path)
	}
	return os.Rename(tmp, path)
}

// CSVCell neutralises spreadsheet formula injection (OWASP "CSV
// Injection"): a cell starting with =, +, -, @, TAB or CR gets a leading
// single quote.
func CSVCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// csvRow is the v2 row with formula-safe content_type and title_or_error
// (the cells that carry title, Location and Content-Type from the target).
// A redirect without a title reads "redirect -> <Location>" so the cell
// starts with a letter instead of "-" (which CSVCell would quote); stdout,
// JSON and HTML keep the v2 "-> <Location>" form from probe.Detail.
func csvRow(f probe.Finding) []string {
	row := f.CSVRow()
	row[3] = CSVCell(row[3])
	if f.Status != 0 && strings.TrimSpace(f.Title) == "" && f.Location != "" {
		row[4] = "redirect " + row[4] // row[4] is probe.Detail(): "-> <Location>"
	}
	row[4] = CSVCell(row[4])
	return row
}

// WriteCSV writes findings with the v2 header.
func WriteCSV(path string, fs []probe.Finding) error {
	if err := MkdirAll(filepath.Dir(path)); err != nil {
		return err
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write(CSVHeader)
	for _, x := range fs {
		_ = w.Write(csvRow(x))
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	return WriteFile(path, buf.Bytes())
}

// SummaryText renders the human readable summary.
func SummaryText(s Summary) string {
	var b strings.Builder
	title := "qwe " + s.Version + " scan summary"
	if s.Interrupted {
		title += " (interrupted, partial results)"
	}
	fmt.Fprintln(&b, title)
	fmt.Fprintf(&b, "Started:      %s\n", s.Started.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "Duration:     %s\n", s.Duration.Round(10*time.Millisecond))
	fmt.Fprintf(&b, "Targets:      %d (skipped %d)\n", s.Targets, s.Skipped)
	fmt.Fprintf(&b, "Live hosts:   %d (%d web services)\n", s.LiveHosts, len(s.LiveURLs))
	op := "-"
	if len(s.OpenPorts) > 0 {
		op = strings.Join(s.OpenPorts, ", ")
	}
	fmt.Fprintf(&b, "Open ports:   %d (%s)\n", len(s.OpenPorts), op)
	if s.NoHTTP > 0 {
		fmt.Fprintf(&b, "No HTTP:      %d open port(s) gave no HTTP(S) response (kind=port rows, reason in title_or_error)\n", s.NoHTTP)
	}
	if s.PlainTLS > 0 {
		fmt.Fprintf(&b, "Plain HTTP:   %d open port(s) answered the TLS probe with plain HTTP (kind=port rows)\n", s.PlainTLS)
	}
	var parts []string
	total := 0
	for _, g := range Groups {
		parts = append(parts, fmt.Sprintf("%s=%d", g, s.Paths[g]))
		total += s.Paths[g]
	}
	fmt.Fprintf(&b, "Paths:        %d (%s)\n", total, strings.Join(parts, " "))
	fmt.Fprintf(&b, "Soft-404:     %d filtered\n", s.Filtered)
	fmt.Fprintf(&b, "Requests:     %d\n", s.Requests)
	if s.Report != "" {
		fmt.Fprintf(&b, "Report:       %s\n", s.Report)
	}
	return b.String()
}

// WriteAll writes report.html, findings.json, findings.csv and summary.txt
// into dir (created if needed) and returns the report.html path.
func WriteAll(dir string, d Data) (string, error) {
	if err := MkdirAll(dir); err != nil {
		return "", err
	}
	htmlPath := filepath.Join(dir, HTMLFile)
	d = prepare(d, htmlPath)

	var errs []error
	errs = append(errs, WriteCSV(filepath.Join(dir, CSVFile), d.Findings))

	js, err := json.MarshalIndent(d, "", "  ")
	if err == nil {
		err = WriteFile(filepath.Join(dir, JSONFile), append(js, '\n'))
	}
	errs = append(errs, err)
	errs = append(errs, WriteFile(filepath.Join(dir, SummaryFile), []byte(SummaryText(d.Summary))))

	var page bytes.Buffer
	err = RenderHTML(&page, d)
	if err == nil {
		err = WriteFile(htmlPath, page.Bytes())
	}
	errs = append(errs, err)
	return htmlPath, errors.Join(errs...)
}

// prepare fills the derived summary fields and replaces nil slices so the
// JSON has [] instead of null.
func prepare(d Data, reportPath string) Data {
	d.Summary.Report = reportPath
	d.Summary.DurationSec = d.Summary.Duration.Seconds()
	if d.Findings == nil {
		d.Findings = []probe.Finding{}
	}
	if d.Summary.LiveURLs == nil {
		d.Summary.LiveURLs = []string{}
	}
	if d.Summary.OpenPorts == nil {
		d.Summary.OpenPorts = []string{}
	}
	return d
}

// WriteScan writes the scan files selected with -format into dir. The
// returned report path, also written as summary.report and the "Report:"
// line, is the main file written: see MainReport. A failed PDF export is
// returned as pdfErr (see WriteOutputs).
func WriteScan(dir string, d Data, f Formats, warn func(string)) (reportPath string, pdfErr, err error) {
	d = prepare(d, "")
	o := Output{
		Table:     ScanTable(d), // does not show the report path
		CSVHeader: CSVHeader,
		CSVRows:   FindingsCSVRows(d.Findings),
		Warn:      warn,
	}
	pdfOK := false
	if f.PDF {
		// Rendered first so a failed export is not named as the report.
		o.pdf = &pdfResult{}
		o.pdf.doc, o.pdf.stats, o.pdf.err = renderPDF(o.Table)
		pdfOK = o.pdf.err == nil
	}
	reportPath = MainReport(dir, f, pdfOK)
	d = prepare(d, reportPath)
	o.JSON = d
	o.Text = SummaryText(d.Summary)
	o.HTML = func(w io.Writer) error { return RenderHTML(w, d) }
	pdfErr, err = WriteOutputs(dir, f, o)
	return reportPath, pdfErr, err
}

// MainReport is the path of the main report among the formats f writes
// into dir, in the order report.html, report.pdf (when pdfOK), findings.json,
// findings.csv, summary.txt; dir when none is selected.
func MainReport(dir string, f Formats, pdfOK bool) string {
	switch {
	case f.HTML:
		return filepath.Join(dir, HTMLFile)
	case f.PDF && pdfOK:
		return filepath.Join(dir, PDFFile)
	case f.JSON:
		return filepath.Join(dir, JSONFile)
	case f.CSV:
		return filepath.Join(dir, CSVFile)
	case f.TXT:
		return filepath.Join(dir, SummaryFile)
	}
	return dir
}

// ScanTable is the report.pdf content of a scan: the summary.txt figures
// and the findings as in findings.csv.
func ScanTable(d Data) Table {
	s := d.Summary
	stats := []Stat{
		{"Skipped", strconv.Itoa(s.Skipped)},
		{"Live hosts", fmt.Sprintf("%d (%d web services)", s.LiveHosts, len(s.LiveURLs))},
	}
	op := "-"
	if len(s.OpenPorts) > 0 {
		op = strings.Join(s.OpenPorts, ", ")
	}
	stats = append(stats, Stat{"Open ports", fmt.Sprintf("%d (%s)", len(s.OpenPorts), op)})
	if s.NoHTTP > 0 {
		stats = append(stats, Stat{"No HTTP", fmt.Sprintf("%d open port(s) gave no HTTP(S) response", s.NoHTTP)})
	}
	if s.PlainTLS > 0 {
		stats = append(stats, Stat{"Plain HTTP", fmt.Sprintf("%d open port(s) answered the TLS probe with plain HTTP", s.PlainTLS)})
	}
	var parts []string
	total := 0
	for _, g := range Groups {
		parts = append(parts, fmt.Sprintf("%s=%d", g, s.Paths[g]))
		total += s.Paths[g]
	}
	stats = append(stats,
		Stat{"Paths", fmt.Sprintf("%d (%s)", total, strings.Join(parts, " "))},
		Stat{"Soft-404", fmt.Sprintf("%d filtered", s.Filtered)},
		Stat{"Requests", strconv.Itoa(s.Requests)},
	)
	m := Meta{
		Command: "scan", Version: s.Version, Started: s.Started, Duration: s.Duration,
		Targets: s.Targets, Interrupted: s.Interrupted,
	}
	return FindingsTable(m, stats, d.Findings)
}

// hostGroups groups findings by host, keeping first-seen host order and
// sorting each host's findings by URL.
func hostGroups(fs []probe.Finding) []hostGroup {
	idx := map[string]int{}
	var out []hostGroup
	for _, f := range fs {
		h := f.Host
		if h == "" {
			h = "(unknown)"
		}
		i, ok := idx[h]
		if !ok {
			i = len(out)
			idx[h] = i
			out = append(out, hostGroup{Host: h})
		}
		out[i].Findings = append(out[i].Findings, f)
	}
	for i := range out {
		sort.SliceStable(out[i].Findings, func(a, b int) bool {
			fa, fb := out[i].Findings[a], out[i].Findings[b]
			if ra, rb := kindRank(fa.Kind), kindRank(fb.Kind); ra != rb {
				return ra < rb
			}
			return fa.URL < fb.URL
		})
	}
	return out
}

// kindRank orders a host's rows: base URL, open port without HTTP, paths.
func kindRank(kind string) int {
	switch kind {
	case "base":
		return 0
	case "port":
		return 1
	default:
		return 2
	}
}

type hostGroup struct {
	Host     string
	Findings []probe.Finding
}
