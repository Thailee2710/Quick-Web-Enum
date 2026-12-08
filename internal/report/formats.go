package report

import (
	"errors"
	"fmt"
	"strings"
)

// FormatNames lists the -format values in display order.
const FormatNames = "csv, json, html, pdf or txt"

// Formats is a set of output formats chosen with -format.
type Formats struct {
	CSV  bool // findings.csv (paths: <target>.csv and summary.csv)
	JSON bool // findings.json
	HTML bool // report.html
	PDF  bool // report.pdf
	TXT  bool // summary.txt
}

// ParseFormats parses a comma separated, case-insensitive format list such
// as "html,pdf". Empty items are ignored; an unknown name or an empty list
// is an error.
func ParseFormats(s string) (Formats, error) {
	var f Formats
	n := 0
	for _, p := range strings.Split(s, ",") {
		switch name := strings.ToLower(strings.TrimSpace(p)); name {
		case "":
			continue
		case "csv":
			f.CSV = true
		case "json":
			f.JSON = true
		case "html":
			f.HTML = true
		case "pdf":
			f.PDF = true
		case "txt":
			f.TXT = true
		default:
			return Formats{}, fmt.Errorf("unknown format %q (want %s)", strings.TrimSpace(p), FormatNames)
		}
		n++
	}
	if n == 0 {
		return Formats{}, errors.New("no format given (want " + FormatNames + ")")
	}
	return f, nil
}

// String renders the set as a -format value, e.g. "csv,pdf".
func (f Formats) String() string {
	var s []string
	for _, x := range []struct {
		on   bool
		name string
	}{{f.CSV, "csv"}, {f.JSON, "json"}, {f.HTML, "html"}, {f.PDF, "pdf"}, {f.TXT, "txt"}} {
		if x.on {
			s = append(s, x.name)
		}
	}
	return strings.Join(s, ",")
}
