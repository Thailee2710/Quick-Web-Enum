package cli

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dirFiles lists the file names in dir, sorted.
func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return m
}

func TestFormatFlagErrors(t *testing.T) {
	for _, cmd := range []string{"scan", "check", "resolve", "ports", "paths"} {
		for _, v := range []string{"xml", "html,xml", "", "HTML;PDF"} {
			r := run(cmd, "-format", v, "-o", t.TempDir(), "127.0.0.1")
			if r.code != 2 {
				t.Errorf("%s -format %q: exit %d, want 2 (stderr %q)", cmd, v, r.code, r.stderr)
				continue
			}
			ls := lines(r.stderr)
			if len(ls) != 1 || !strings.HasPrefix(ls[0], "qwe: error: invalid value") || !strings.Contains(ls[0], "-format") {
				t.Errorf("%s -format %q: stderr %q", cmd, v, r.stderr)
			}
		}
	}
	r := run("check", "-format", "xml", "127.0.0.1")
	want := `qwe: error: invalid value "xml" for flag -format: unknown format "xml" (want csv, json, html, pdf or txt) (see 'qwe check -h')` + "\n"
	if r.stderr != want {
		t.Errorf("stderr %q\nwant   %q", r.stderr, want)
	}
}

func TestFormatHelp(t *testing.T) {
	for _, cmd := range []string{"scan", "check", "resolve", "ports", "paths"} {
		r := run(cmd, "-h")
		if !strings.Contains(r.stdout, "  -format list") || !strings.Contains(r.stdout, "  -o dir") {
			t.Errorf("%s -h lacks -format/-o:\n%s", cmd, r.stdout)
		}
	}
}

func TestCheckFormatFiles(t *testing.T) {
	srv, _ := site(t, "Hello")
	plain := run("check", "-timeout", "2", hostport(srv))
	out := filepath.Join(t.TempDir(), "res")
	r := run("check", "-timeout", "2", "-format", "CSV,json,txt", "-o", out, hostport(srv))
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	if r.stdout != plain.stdout {
		t.Errorf("stdout changed with -format:\n%q\n%q", r.stdout, plain.stdout)
	}
	if got := strings.Join(dirFiles(t, out), ","); got != "findings.csv,findings.json,summary.txt" {
		t.Fatalf("files %s", got)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if len(rows) != 3 || strings.Join(rows[0], ",") != "url,status,size,content_type,title_or_error" {
		t.Fatalf("csv %v", rows)
	}
	// Same order as stdout: https first, then http.
	if rows[1][0] != "https://"+hostport(srv)+"/" || rows[1][1] != "" {
		t.Errorf("csv row %v", rows[1])
	}
	if rows[2][0] != "http://"+hostport(srv)+"/" || rows[2][1] != "200" || rows[2][4] != "Hello" {
		t.Errorf("csv row %v", rows[2])
	}
	js := readJSON(t, filepath.Join(out, "findings.json"))
	if js["command"] != "check" || js["targets"] != 1.0 || js["interrupted"] != false || len(js["results"].([]any)) != 2 {
		t.Errorf("json %v", js)
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.txt"))
	for _, want := range []string{"qwe " + VersionString() + " check summary\n", "Targets:      1\n", "Results:      2 (2xx=1 err=1)\n"} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("summary.txt lacks %q:\n%s", want, sum)
		}
	}
}

func TestNoFormatWritesNothing(t *testing.T) {
	srv, _ := site(t, "x")
	dir := t.TempDir()
	t.Chdir(dir)
	for _, args := range [][]string{
		{"check", hostport(srv)},
		{"resolve", "allowed.test"},
		{"ports", "-ports", port(srv), "127.0.0.1"},
	} {
		if r := run(args...); r.code != 0 || r.stderr != "" {
			t.Fatalf("%v: %+v", args, r)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("files written without -format: %v", ents)
	}
	// -o alone does not write either, but says so.
	r := run("check", "-o", "res", hostport(srv))
	if r.code != 0 || r.stderr != "qwe: warning: -o has no effect without -format\n" {
		t.Fatalf("got %+v", r)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("files written without -format: %v", ents)
	}
}

func TestFormatDefaultOutputDir(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	r := run("resolve", "-format", "txt", "allowed.test")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	ents, err := os.ReadDir(filepath.Join(dir, "qwe-out"))
	if err != nil || len(ents) != 1 || len(ents[0].Name()) != len("20060102-150405") {
		t.Fatalf("qwe-out: %v %v", ents, err)
	}
	if got := dirFiles(t, filepath.Join(dir, "qwe-out", ents[0].Name())); strings.Join(got, ",") != "summary.txt" {
		t.Fatalf("files %v", got)
	}
}

func TestScanFormatOnlySelected(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "w.txt", "admin\nlogin\n")
	plain := run(hostport(srv), "-w", words, "-o", t.TempDir(), "-timeout", "2")
	out := filepath.Join(t.TempDir(), "scan")
	r := run(hostport(srv), "-w", words, "-o", out, "-timeout", "2", "-format", "json")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	if got := strings.Join(dirFiles(t, out), ","); got != "findings.json" {
		t.Fatalf("files %s", got)
	}
	if len(lines(r.stdout)) != 3 || len(lines(plain.stdout)) != 3 {
		t.Errorf("stdout %q vs %q", r.stdout, plain.stdout)
	}
	// Without html the main report is the first selected file (here
	// findings.json), not the directory.
	if !strings.Contains(r.stderr, "Report:       "+filepath.Join(out, "findings.json")+"\n") {
		t.Errorf("summary: %s", r.stderr)
	}
	js := readJSON(t, filepath.Join(out, "findings.json"))
	if len(js["findings"].([]any)) != 3 || js["summary"].(map[string]any)["report"] != filepath.Join(out, "findings.json") {
		t.Errorf("json %v", js)
	}

	out2 := filepath.Join(t.TempDir(), "scan")
	r = run(hostport(srv), "-w", words, "-o", out2, "-timeout", "2", "-format", "html,csv,txt")
	if r.code != 0 || !strings.Contains(r.stderr, "Report:       "+filepath.Join(out2, "report.html")+"\n") {
		t.Fatalf("got %+v", r)
	}
	if got := strings.Join(dirFiles(t, out2), ","); got != "findings.csv,report.html,summary.txt" {
		t.Fatalf("files %s", got)
	}
}

func TestResolveFormatFiles(t *testing.T) {
	out := t.TempDir()
	r := run("resolve", "-format", "csv,json", "-o", out, "dual.test", "missing.test")
	if r.code != 1 || r.stdout != "dual.test\t127.0.0.1\tlocalhost\ndual.test\t::1\n" {
		t.Fatalf("got %+v", r)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	want := [][]string{
		{"host", "address", "ptr", "error"},
		{"dual.test", "127.0.0.1", "localhost", ""},
		{"dual.test", "::1", "", ""},
	}
	if len(rows) != 4 || !slices.Equal(rows[0], want[0]) || !slices.Equal(rows[1], want[1]) || !slices.Equal(rows[2], want[2]) {
		t.Fatalf("csv %q", rows)
	}
	if rows[3][0] != "missing.test" || rows[3][1] != "" || rows[3][3] == "" {
		t.Errorf("error row %q", rows[3])
	}
	js := readJSON(t, filepath.Join(out, "findings.json"))
	res := js["results"].([]any)
	if js["command"] != "resolve" || js["targets"] != 2.0 || len(res) != 3 {
		t.Fatalf("json %v", js)
	}
	if first := res[0].(map[string]any); first["host"] != "dual.test" || first["address"] != "127.0.0.1" || first["ptr"] != "localhost" {
		t.Errorf("json first %v", first)
	}
}

func TestPortsFormatFiles(t *testing.T) {
	srv, _ := site(t, "x")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closed, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	out := t.TempDir()
	r := run("ports", "-ports", closed+","+port(srv), "-timeout", "1", "-format", "csv,json", "-o", out, "127.0.0.1", "localhost")
	if r.code != 0 {
		t.Fatalf("got %+v", r)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if len(rows) != 3 || strings.Join(rows[0], ",") != "host,port,state" ||
		strings.Join(rows[1], ",") != "127.0.0.1,"+port(srv)+",open" {
		t.Fatalf("csv %q", rows)
	}
	js := readJSON(t, filepath.Join(out, "findings.json"))
	if js["command"] != "ports" || len(js["results"].([]any)) != 2 {
		t.Fatalf("json %v", js)
	}

	r = run("ports", "-ports", closed, "-format", "csv", "-o", out, "127.0.0.1")
	rows = readCSV(t, filepath.Join(out, "findings.csv"))
	if r.code != 0 || len(rows) != 2 || strings.Join(rows[1], ",") != "127.0.0.1,,no open ports in requested set" {
		t.Fatalf("got %+v csv %q", r, rows)
	}
}

func TestHTMLForEveryCommand(t *testing.T) {
	srv, _ := site(t, "Trang chủ <b>")
	words := writeFile(t, "w.txt", "admin\n")
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"check", hostport(srv)}, []string{" · check · ", "<th>title_or_error</th>", "Trang chủ &lt;b&gt;"}},
		{[]string{"resolve", "allowed.test"}, []string{" · resolve · ", "<th>ptr</th>", "<td>localhost</td>"}},
		{[]string{"ports", "-ports", port(srv), "127.0.0.1"}, []string{" · ports · ", "<th>state</th>", "<td>open</td>"}},
		{[]string{"paths", "-w", words, "http://" + hostport(srv)}, []string{" · paths · ", "<td>Admin</td>"}},
	} {
		out := t.TempDir()
		args := append(c.args, "-format", "html", "-o", out)
		r := run(args...)
		if r.code != 0 {
			t.Fatalf("%v: %+v", args, r)
		}
		if got := strings.Join(dirFiles(t, out), ","); got != "report.html" {
			t.Fatalf("%v: files %s", args, got)
		}
		b, _ := os.ReadFile(filepath.Join(out, "report.html"))
		for _, w := range append(c.want, "<h1>qwe report</h1>", "Content-Security-Policy") {
			if !strings.Contains(string(b), w) {
				t.Errorf("%v: report.html lacks %q", args, w)
			}
		}
	}
}

func TestPDFForEveryCommand(t *testing.T) {
	srv, _ := site(t, "Tiếng Việt 中文 😀")
	words := writeFile(t, "w.txt", "admin\n")
	for _, args := range [][]string{
		{hostport(srv), "-w", words},
		{"check", hostport(srv)},
		{"resolve", "allowed.test"},
		{"ports", "-ports", port(srv), "127.0.0.1"},
		{"paths", "-w", words, "http://" + hostport(srv)},
	} {
		out := t.TempDir()
		args := append(args, "-format", "pdf", "-o", out)
		r := run(args...)
		if r.code != 0 || strings.Contains(r.stderr, "PDF export failed") {
			t.Fatalf("%v: %+v", args, r)
		}
		if got := strings.Join(dirFiles(t, out), ","); got != "report.pdf" {
			t.Fatalf("%v: files %s", args, got)
		}
		b, _ := os.ReadFile(filepath.Join(out, "report.pdf"))
		if !strings.HasPrefix(string(b), "%PDF-") || !strings.HasSuffix(strings.TrimRight(string(b), "\r\n"), "%%EOF") {
			t.Errorf("%v: not a PDF", args)
		}
	}
}

func TestWarnPDF(t *testing.T) {
	var e strings.Builder
	con := &console{stdout: &e, stderr: &e, silent: true}
	warnPDF(con, nil)
	warnPDF(con, errors.New("internal error:\n boom"))
	if got := e.String(); got != "qwe: warning: PDF export failed: internal error: boom (use -format html)\n" {
		t.Fatalf("got %q", got)
	}
}

func TestPathsFormatFiles(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "words.txt", "admin\nlogin\nprivate\nold\nmissing\n")
	tg := "http://" + hostport(srv)

	// csv only: the 1.0.1 files, nothing else.
	out := t.TempDir()
	plain := run("paths", tg, "-w", words, "-o", out, "-timeout", "2")
	csvOut := t.TempDir()
	r := run("paths", tg, "-w", words, "-o", csvOut, "-timeout", "2", "-format", "csv")
	if r.code != 0 || r.stdout != strings.ReplaceAll(plain.stdout, out, csvOut) {
		t.Fatalf("got %+v want stdout %q", r, plain.stdout)
	}
	if a, b := dirFiles(t, out), dirFiles(t, csvOut); !slices.Equal(a, b) {
		t.Fatalf("files %v vs %v", a, b)
	}

	// json and txt: no CSV, stdout shows "-" for the CSV path.
	out = t.TempDir()
	r = run("paths", tg, "-w", words, "-o", out, "-timeout", "2", "-format", "json,txt")
	if r.code != 0 || r.stdout != tg+"\t4 findings\t-\n" {
		t.Fatalf("got %+v", r)
	}
	if got := strings.Join(dirFiles(t, out), ","); got != "findings.json,summary.txt" {
		t.Fatalf("files %s", got)
	}
	js := readJSON(t, filepath.Join(out, "findings.json"))
	if js["command"] != "paths" || len(js["results"].([]any)) != 4 {
		t.Fatalf("json %v", js)
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.txt"))
	if !strings.Contains(string(sum), "Findings:     4 (2xx=1 3xx=1 401=1 403=1)\n") {
		t.Errorf("summary.txt:\n%s", sum)
	}
}
