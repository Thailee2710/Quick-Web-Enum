package cli

import (
	"strings"
	"testing"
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
