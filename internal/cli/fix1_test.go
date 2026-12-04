package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// countingResolver fails every lookup and counts them.
type countingResolver struct{ n atomic.Int64 }

func (c *countingResolver) LookupIP(context.Context, string) ([]net.IP, error) {
	c.n.Add(1)
	return nil, fmt.Errorf("lookup refused in test")
}

func (c *countingResolver) LookupAddr(context.Context, string) ([]string, error) {
	c.n.Add(1)
	return nil, fmt.Errorf("lookup refused in test")
}

// SEC-G1-01: terminal escape sequences in a title never reach any output.
func TestControlCharsNeverReachOutputs(t *testing.T) {
	srv, _ := site(t, "\x1b]0;PWNED\a\x1b[2J")
	words := writeFile(t, "w.txt", "admin\n")
	out := filepath.Join(t.TempDir(), "scan")
	r := run(hostport(srv), "-w", words, "-o", out, "-timeout", "2")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, "]0;PWNED [2J") {
		t.Fatalf("title not printed: %q", r.stdout)
	}
	outputs := map[string][]byte{"scan stdout": []byte(r.stdout), "scan stderr": []byte(r.stderr)}
	for _, f := range []string{"report.html", "findings.json", "findings.csv", "summary.txt"} {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		outputs[f] = b
	}
	for _, args := range [][]string{{"check", hostport(srv)}, {"check", "-json", hostport(srv)}} {
		c := run(args...)
		outputs[strings.Join(args[:len(args)-1], " ")+" stdout"] = []byte(c.stdout)
	}
	pd := filepath.Join(t.TempDir(), "paths")
	run("paths", "-w", words, "-o", pd, "http://"+hostport(srv))
	b, _ := os.ReadFile(filepath.Join(pd, "summary.csv"))
	outputs["paths summary.csv"] = b
	for name, b := range outputs {
		if bytes.IndexByte(b, 0x1b) >= 0 || bytes.IndexByte(b, 0x07) >= 0 {
			t.Errorf("%s contains ESC/BEL: %q", name, b)
		}
	}
}

// QA-G1-01: a misspelt command is an error, not a scan target.
func TestCommandTypo(t *testing.T) {
	cases := map[string]string{"chek": "check", "scna": "scan", "path": "paths", "doctr": "doctor", "resolv": "resolve", "prots": "ports", "CHEK": "check"}
	for typo, want := range cases {
		res := &countingResolver{}
		r := runRes(res, typo, "example.com")
		msg := fmt.Sprintf("qwe: error: unknown command %q (did you mean %q?)\n", typo, want)
		if r.code != ExitUsage || r.stderr != msg || r.stdout != "" {
			t.Errorf("%s: %+v, want %q", typo, r, msg)
		}
		if n := res.n.Load(); n != 0 {
			t.Errorf("%s: %d DNS lookups before failing", typo, n)
		}
	}
	// A label unlike any command stays a target; the invalid second target
	// then fails input validation, still before any lookup.
	res := &countingResolver{}
	r := runRes(res, "frobnicate", "127.0.0.1:x")
	if r.code != ExitUsage || strings.Contains(r.stderr, "unknown command") || r.stderr != "qwe: error: invalid target \"127.0.0.1:x\"\n" {
		t.Errorf("frobnicate: %+v", r)
	}
	if res.n.Load() != 0 {
		t.Error("frobnicate: DNS lookups before failing")
	}
	// Names with '.', ':' or '/', IPs and flags are never typos.
	for _, w := range []string{"chek.lan", "chek:80", "http://chek", "10.0.0.1", "-chek", "frobnicate"} {
		if g := typoOf(w); g != "" {
			t.Errorf("typoOf(%q) = %q", w, g)
		}
	}
	// An existing file with a command-like name is a target list.
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.WriteFile(filepath.Join(dir, "chek"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if g := typoOf("chek"); g != "" {
		t.Errorf("existing file treated as typo of %q", g)
	}
}

// SEC-G1-07 / QA-G1-02: equivalent targets are probed and listed once.
func TestScanMergesEquivalentTargets(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		if r.URL.Path == "/" || r.URL.Path == "/admin" {
			fmt.Fprint(w, "<title>x</title>")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	words := writeFile(t, "w.txt", "admin\n")
	out := t.TempDir()
	hp := hostport(srv)
	r := run(hp, "http://"+hp+"/", "http://"+hp, "-w", words, "-o", out, "-timeout", "2")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	if ls := lines(r.stdout); len(ls) != 2 {
		t.Fatalf("want base + 1 path, got %q", ls)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits["/"] != 1 || hits["/admin"] != 1 {
		t.Errorf("hits %v", hits)
	}
	if rows := readCSV(t, filepath.Join(out, "findings.csv")); len(rows) != 3 {
		t.Errorf("findings.csv rows %v", rows)
	}
	if !strings.Contains(r.stderr, "Open ports:   1 ") || !strings.Contains(r.stderr, "(1 web services)") {
		t.Errorf("summary:\n%s", r.stderr)
	}
}

// QA-G1-02: CSV names never collide and never replace summary.csv.
func TestPathsCSVNameCollisions(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "w.txt", "admin\n")
	out := t.TempDir()
	hp := hostport(srv)
	_, p, _ := net.SplitHostPort(hp)
	r := run("paths", "-w", words, "-o", out, "-timeout", "1",
		"http://"+hp, "http://"+hp+"/", "summary", "SUMMARY")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	base := "http_127.0.0.1_" + p
	for _, name := range []string{base + ".csv", base + "-2.csv", "summary-2.csv", "SUMMARY-3.csv"} {
		if !strings.Contains(r.stdout, filepath.Join(out, name)+"\n") {
			t.Errorf("stdout lacks %s:\n%s", name, r.stdout)
		}
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if rows := readCSV(t, filepath.Join(out, base+".csv")); len(rows) != 2 {
		t.Errorf("first csv rows %v", rows)
	}
	if rows := readCSV(t, filepath.Join(out, base+"-2.csv")); len(rows) != 2 {
		t.Errorf("second csv rows %v", rows)
	}
	// summary.csv is the aggregate of both live targets, not a target file.
	if rows := readCSV(t, filepath.Join(out, "summary.csv")); len(rows) != 3 {
		t.Errorf("summary.csv rows %v", rows)
	}
}

// QA-G1-05: an open port that never answers HTTP is reported with a reason.
func TestScanOpenPortWithoutHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var conns sync.WaitGroup
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() { // accept and stay silent
				defer conns.Done()
				<-done
				c.Close()
			}()
		}
	}()
	defer func() { ln.Close(); close(done); conns.Wait() }()
	out := t.TempDir()
	addr := ln.Addr().String()
	r := run(addr, "-w", writeFile(t, "w.txt", "admin\n"), "-o", out, "-timeout", "0.3")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	want := "ERR\t0\t\thttps://" + addr + "/\topen port, no HTTP response: https timeout; http timeout"
	if strings.TrimSpace(r.stdout) != want {
		t.Errorf("stdout %q\nwant   %q", r.stdout, want)
	}
	if !strings.Contains(r.stderr, "No HTTP:      1 open port(s)") {
		t.Errorf("summary:\n%s", r.stderr)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if len(rows) != 2 || !strings.HasPrefix(rows[1][4], "open port, no HTTP response: https timeout") {
		t.Errorf("csv %v", rows)
	}
	js, _ := os.ReadFile(filepath.Join(out, "findings.json"))
	if !bytes.Contains(js, []byte(`"kind": "port"`)) || !bytes.Contains(js, []byte(`"open_ports_without_http": 1`)) {
		t.Errorf("json:\n%s", js)
	}
	html, _ := os.ReadFile(filepath.Join(out, "report.html"))
	if !bytes.Contains(html, []byte("open port, no HTTP response: https timeout; http timeout")) ||
		!bytes.Contains(html, []byte("Open ports without HTTP response: 1")) {
		t.Error("report.html lacks the no-HTTP row")
	}
}

// QA-G1-06: scan -h documents the computed -o default.
func TestScanHelpShowsOutputDefault(t *testing.T) {
	for _, args := range [][]string{{"scan", "-h"}, {"help", "scan"}} {
		r := run(args...)
		if !strings.Contains(r.stdout, "output dir (default qwe-out/<YYYYmmdd-HHMMSS> under the current directory)") {
			t.Errorf("%v: %s", args, r.stdout)
		}
		if !strings.Contains(r.stdout, "169.254.169.254") {
			t.Errorf("%v: scope rules missing", args)
		}
	}
	if r := run("paths", "-h"); !strings.Contains(r.stdout, "(default output/endpoints)") && !strings.Contains(r.stdout, "(default output\\endpoints)") {
		t.Errorf("paths -h: %s", r.stdout)
	}
}

// QA-G2-01: -h states the -ports default of each command: scan takes the
// profile's ports, qwe ports the full profile list.
func TestHelpShowsPortsDefault(t *testing.T) {
	scanWant := "(default from -profile: quick 80,443,8080,8443,8000,8888; full 80,443,8080,8443,8000,3000,5000,9000)"
	if r := run("scan", "-h"); !strings.Contains(r.stdout, scanWant) {
		t.Errorf("scan -h lacks %q:\n%s", scanWant, r.stdout)
	}
	portsWant := "(default 80,443,8080,8443,8000,3000,5000,9000)"
	if r := run("ports", "-h"); !strings.Contains(r.stdout, portsWant) {
		t.Errorf("ports -h lacks %q:\n%s", portsWant, r.stdout)
	}
	if r := run("doctor", "-h"); !strings.Contains(r.stdout, "output dir (default qwe-out)") {
		t.Errorf("doctor -h lacks the -o default:\n%s", r.stdout)
	}
}
