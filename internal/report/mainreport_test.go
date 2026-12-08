package report

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainReport(t *testing.T) {
	for _, c := range []struct {
		f     Formats
		pdfOK bool
		want  string
	}{
		{Formats{CSV: true, JSON: true, HTML: true, PDF: true, TXT: true}, true, "report.html"},
		{Formats{CSV: true, JSON: true, PDF: true, TXT: true}, true, "report.pdf"},
		{Formats{CSV: true, JSON: true, PDF: true, TXT: true}, false, "findings.json"},
		{Formats{CSV: true, TXT: true}, true, "findings.csv"},
		{Formats{TXT: true}, true, "summary.txt"},
		{Formats{PDF: true}, false, ""},
	} {
		want := filepath.Join("out", c.want)
		if got := MainReport("out", c.f, c.pdfOK); got != want {
			t.Errorf("%+v pdfOK=%v: %s, want %s", c.f, c.pdfOK, got, want)
		}
	}
}

// When report.pdf would be the main report but its export fails, the next
// format written is named instead.
func TestWriteScanReportPathPDFFailure(t *testing.T) {
	testHookPDF = func() { panic(errors.New("forced")) }
	t.Cleanup(func() { testHookPDF = nil })
	dir := t.TempDir()
	path, pdfErr, err := WriteScan(dir, sample(), Formats{PDF: true, JSON: true, TXT: true}, nil)
	want := filepath.Join(dir, JSONFile)
	if err != nil || pdfErr == nil || path != want {
		t.Fatalf("path %s pdfErr %v err %v", path, pdfErr, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, JSONFile))
	var js struct{ Summary struct{ Report string } }
	if err := json.Unmarshal(b, &js); err != nil || js.Summary.Report != want {
		t.Errorf("summary.report %q: %v", js.Summary.Report, err)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, SummaryFile))
	if !strings.Contains(string(txt), "Report:       "+want+"\n") {
		t.Errorf("summary.txt %q", txt)
	}

	testHookPDF = nil
	path, pdfErr, err = WriteScan(dir, sample(), Formats{PDF: true, JSON: true}, nil)
	if err != nil || pdfErr != nil || path != filepath.Join(dir, PDFFile) {
		t.Fatalf("path %s pdfErr %v err %v", path, pdfErr, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Error(err)
	}
}
