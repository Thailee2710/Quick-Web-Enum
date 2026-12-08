package report

import (
	"strings"
	"testing"
)

func TestParseFormats(t *testing.T) {
	ok := []struct {
		in   string
		want Formats
	}{
		{"csv", Formats{CSV: true}},
		{"json", Formats{JSON: true}},
		{"html", Formats{HTML: true}},
		{"pdf", Formats{PDF: true}},
		{"txt", Formats{TXT: true}},
		{"html,pdf", Formats{HTML: true, PDF: true}},
		{" HTML , Pdf ,csv", Formats{HTML: true, PDF: true, CSV: true}},
		{"csv,json,html,pdf,txt", Formats{CSV: true, JSON: true, HTML: true, PDF: true, TXT: true}},
		{"pdf,pdf", Formats{PDF: true}},
		{"json,", Formats{JSON: true}},
	}
	for _, c := range ok {
		got, err := ParseFormats(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseFormats(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}
	bad := []struct{ in, msg string }{
		{"xml", `unknown format "xml" (want csv, json, html, pdf or txt)`},
		{"html,xml", `unknown format "xml" (want csv, json, html, pdf or txt)`},
		{"html;pdf", `unknown format "html;pdf" (want csv, json, html, pdf or txt)`},
		{"", "no format given (want csv, json, html, pdf or txt)"},
		{" , ", "no format given (want csv, json, html, pdf or txt)"},
	}
	for _, c := range bad {
		got, err := ParseFormats(c.in)
		if err == nil || err.Error() != c.msg || got != (Formats{}) {
			t.Errorf("ParseFormats(%q) = %+v, %v; want error %q", c.in, got, err, c.msg)
		}
	}
}

func TestFormatsString(t *testing.T) {
	f := Formats{PDF: true, CSV: true, TXT: true}
	if got := f.String(); got != "csv,pdf,txt" {
		t.Fatalf("String() = %q", got)
	}
	if !strings.Contains(FormatNames, "html") {
		t.Fatal(FormatNames)
	}
}
