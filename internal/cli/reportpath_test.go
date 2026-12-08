package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Without html in -format, "Report:" (summary on stderr and summary.txt)
// and summary.report in findings.json name the main report file, picked in
// the order html > pdf > json > csv > txt, never the directory.
func TestScanReportPathMainFile(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "w.txt", "admin\n")
	for _, c := range []struct{ format, want string }{
		{"html,pdf,json", "report.html"},
		{"pdf,json,csv,txt", "report.pdf"},
		{"txt,json", "findings.json"},
		{"txt,csv", "findings.csv"},
		{"txt", "summary.txt"},
	} {
		out := filepath.Join(t.TempDir(), "scan")
		r := run(hostport(srv), "-w", words, "-o", out, "-timeout", "2", "-format", c.format)
		if r.code != 0 {
			t.Fatalf("%s: %+v", c.format, r)
		}
		want := filepath.Join(out, c.want)
		if !strings.Contains(r.stderr, "Report:       "+want+"\n") {
			t.Errorf("-format %s: summary %q, want Report: %s", c.format, r.stderr, want)
		}
		if strings.Contains(c.format, "json") {
			js := readJSON(t, filepath.Join(out, "findings.json"))
			if got := js["summary"].(map[string]any)["report"]; got != want {
				t.Errorf("-format %s: summary.report %v, want %s", c.format, got, want)
			}
		}
		if strings.Contains(c.format, "txt") {
			txt, err := os.ReadFile(filepath.Join(out, "summary.txt"))
			if err != nil || !strings.Contains(string(txt), "Report:       "+want+"\n") {
				t.Errorf("-format %s: summary.txt %q", c.format, txt)
			}
		}
	}
}
