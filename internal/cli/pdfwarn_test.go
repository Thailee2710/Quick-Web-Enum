package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/report"
)

// Notices of report.WriteOutputs (report.pdf truncated) are warnings on
// stderr, shown even with -silent.
func TestWarner(t *testing.T) {
	var out, errs strings.Builder
	con := &console{stdout: &out, stderr: &errs, silent: true}
	warner(con)("report.pdf truncated at 2000 pages (10 of 20 result rows shown);\nuse -format html for all results")
	want := "qwe: warning: report.pdf truncated at 2000 pages (10 of 20 result rows shown); use -format html for all results\n"
	if errs.String() != want || out.Len() != 0 {
		t.Fatalf("stderr %q stdout %q", errs.String(), out.String())
	}
}

// After a failed export the warning says an old report.pdf was deleted,
// or why it was left in place.
func TestWarnPDFStale(t *testing.T) {
	var e strings.Builder
	con := &console{stdout: &e, stderr: &e, silent: true}
	warnPDF(con, &report.PDFError{Err: errors.New("boom"), Removed: "out/report.pdf"})
	warnPDF(con, &report.PDFError{Err: errors.New("boom"), RemoveErr: errors.New("out/report.pdf is not a regular file; left in place")})
	warnPDF(con, &report.PDFError{Err: errors.New("boom")})
	want := "qwe: warning: PDF export failed: boom (use -format html); deleted the old out/report.pdf from an earlier run\n" +
		"qwe: warning: PDF export failed: boom (use -format html); old report.pdf not deleted: out/report.pdf is not a regular file; left in place\n" +
		"qwe: warning: PDF export failed: boom (use -format html)\n"
	if e.String() != want {
		t.Fatalf("got %q", e.String())
	}
}
