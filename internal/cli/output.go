package cli

import (
	"errors"
	"path/filepath"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/report"
)

// defaultOutHelp describes the computed -o default of scan, check, resolve
// and ports.
const defaultOutHelp = "qwe-out/<YYYYmmdd-HHMMSS> under the current directory"

// outDir returns -o, or qwe-out/<started> when it was not given.
func outDir(o *options, started time.Time) string {
	if o.out != "" {
		return o.out
	}
	return filepath.Join("qwe-out", started.Format("20060102-150405"))
}

// warnOutWithoutFormat tells check, resolve and ports users that -o alone
// writes nothing (their 1.0.1 output is stdout only).
func warnOutWithoutFormat(con *console, o *options) {
	if o.out != "" && !o.format.set {
		con.Warn("-o has no effect without -format")
	}
}

// warnPDF reports a failed PDF export. It is shown even with -silent: the
// user asked for a file that was not written.
// A report.pdf from an earlier run in the same directory has then been
// deleted, and the warning says so.
func warnPDF(con *console, err error) {
	if err == nil {
		return
	}
	msg := "qwe: warning: PDF export failed: " + oneLine(err.Error()) + " (use -format html)"
	var pe *report.PDFError
	if errors.As(err, &pe) {
		if pe.Removed != "" {
			msg += "; deleted the old " + pe.Removed + " from an earlier run"
		}
		if pe.RemoveErr != nil {
			msg += "; old report.pdf not deleted: " + oneLine(pe.RemoveErr.Error())
		}
	}
	con.Err(msg)
}

// warner prints the non-fatal notices of report.WriteOutputs (report.pdf
// truncated) as warnings, shown even with -silent like warnPDF.
func warner(con *console) func(string) {
	return func(msg string) { con.Err("qwe: warning: " + oneLine(msg)) }
}

// writeFormats writes the files selected with -format into dir. A failed
// PDF export is only a warning; other write errors are returned.
func writeFormats(con *console, dir string, f report.Formats, out report.Output) error {
	out.Warn = warner(con)
	pdfErr, err := report.WriteOutputs(dir, f, out)
	warnPDF(con, pdfErr)
	return err
}

// findingsOutput is the -format output of check and paths: findings.csv in
// the v2 CSV layout, findings.json with the findings as results.
func findingsOutput(m report.Meta, stats []report.Stat, fs []probe.Finding) report.Output {
	if fs == nil {
		fs = []probe.Finding{}
	}
	return report.Output{
		Table:     report.FindingsTable(m, stats, fs),
		JSON:      report.NewResultsJSON(m, fs),
		CSVHeader: report.CSVHeader,
		CSVRows:   report.FindingsCSVRows(fs),
	}
}

// runMeta describes a finished run of cmd.
func runMeta(env Env, cmd string, started time.Time, targets int, interrupted bool) report.Meta {
	return report.Meta{
		Command: cmd, Version: VersionString(), Started: started,
		Duration: env.Now().Sub(started), Targets: targets, Interrupted: interrupted,
	}
}
