package cli

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
)

var testResolver = dns.Map{
	Hosts: map[string][]string{
		"allowed.test": {"127.0.0.1"},
		"evil.test":    {"127.0.0.1"},
		"dual.test":    {"127.0.0.1", "::1"},
	},
	PTR: map[string][]string{"127.0.0.1": {"localhost."}},
}

type result struct {
	code           int
	stdout, stderr string
}

func runCtx(ctx context.Context, args ...string) result {
	var o, e bytes.Buffer
	code := Run(ctx, args, Env{Stdout: &o, Stderr: &e, Resolver: testResolver})
	return result{code, o.String(), e.String()}
}

func run(args ...string) result { return runCtx(context.Background(), args...) }

func lines(s string) []string {
	s = strings.TrimRight(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// site is a small fake web application.
func site(t *testing.T, title string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprintf(w, "<html><title>%s</title></html>", title)
		case "/admin":
			fmt.Fprint(w, "<title>Admin</title>")
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		case "/private":
			w.WriteHeader(http.StatusForbidden)
		case "/old":
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, &conns
}

func hostport(srv *httptest.Server) string { return srv.Listener.Addr().String() }

func port(srv *httptest.Server) string {
	_, p, _ := net.SplitHostPort(hostport(srv))
	return p
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHelpAndVersion(t *testing.T) {
	r := run()
	if r.code != 0 || !strings.Contains(r.stdout, "Usage:") {
		t.Fatalf("no args: %+v", r)
	}
	for _, args := range [][]string{{"-h"}, {"check", "-h"}, {"resolve", "-h"}, {"ports", "-h"}, {"paths", "-h"}, {"scan", "-h"}, {"doctor", "-h"}, {"help", "paths"}} {
		r := run(args...)
		if r.code != 0 || !strings.Contains(r.stdout, "Examples:") {
			t.Errorf("%v: code %d stdout %q", args, r.code, r.stdout)
		}
	}
	r = run("-version")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "qwe "+VersionString()+" "+runtime.GOOS+"/"+runtime.GOARCH+" go") {
		t.Fatalf("version: %+v", r)
	}
}

func TestInputErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.txt")
	cases := [][]string{
		{"check"},
		{"check", "-timeout", "abc", "example.com"},
		{"check", "-timeout", "-1", "example.com"},
		{"check", "http://"},
		{"check", "-nope", "x"},
		{"check", "-c", "0", "x"},
		{"check", "-rate", "-1", "x"},
		{"check", "-scope", missing, "x"},
		{"check", "-l", missing},
		{"ports", "-ports", "0", "x"},
		{"ports", "-ports", "10-5", "x"},
		{"paths", "-w", missing, "x"},
		{"paths", "-statuses", "abc", "x"},
		{"paths", "-profile", "weird", "x"},
		{"example.com:99999"},
		{"-profile", "weird", "example.com"},
		{"doctor", "extra"},
	}
	for _, args := range cases {
		r := run(args...)
		if r.code != 2 {
			t.Errorf("%v: exit %d, want 2 (stderr %q)", args, r.code, r.stderr)
			continue
		}
		ls := lines(r.stderr)
		if len(ls) != 1 || !strings.HasPrefix(ls[0], "qwe: error: ") {
			t.Errorf("%v: stderr %q, want one 'qwe: error:' line", args, r.stderr)
		}
	}
}

func TestCheckFormat(t *testing.T) {
	srv, _ := site(t, "Hello\n  World")
	r := run("check", "-timeout", "2", hostport(srv), "http://"+hostport(srv)+"/old")
	if r.code != 0 {
		t.Fatalf("code %d: %s", r.code, r.stderr)
	}
	ls := lines(r.stdout)
	if len(ls) != 3 {
		t.Fatalf("lines %q", ls)
	}
	// Unknown port: https first (fails on a plain HTTP server), then http.
	https := strings.Split(ls[0], "\t")
	if https[0] != "ERR" || https[1] != "0" || https[3] != "https://"+hostport(srv)+"/" || len(https) != 5 {
		t.Errorf("https line %q", ls[0])
	}
	want := "200\t41\ttext/html\thttp://" + hostport(srv) + "/\tHello World"
	if ls[1] != want {
		t.Errorf("got  %q\nwant %q", ls[1], want)
	}
	redir := strings.Split(ls[2], "\t")
	if redir[0] != "301" || !strings.HasSuffix(ls[2], "-> /new") {
		t.Errorf("redirect line %q", ls[2])
	}

	r = run("check", "-json", "http://"+hostport(srv)+"/admin")
	var f map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(r.stdout)), &f); err != nil || f["status"].(float64) != 200 {
		t.Fatalf("json %q: %v", r.stdout, err)
	}
}

func TestResolveFormat(t *testing.T) {
	r := run("resolve", "dual.test", "127.0.0.1")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	want := []string{"dual.test\t127.0.0.1\tlocalhost", "dual.test\t::1", "127.0.0.1\t127.0.0.1\tlocalhost"}
	if got := lines(r.stdout); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q", got)
	}
	r = run("resolve", "missing.test", "allowed.test")
	if r.code != 1 || !strings.HasPrefix(r.stderr, "ERR\tmissing.test\t") || r.stdout != "allowed.test\t127.0.0.1\tlocalhost\n" {
		t.Fatalf("failure case %+v", r)
	}
}

func TestPortsFormat(t *testing.T) {
	srv, _ := site(t, "x")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closed, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()

	r := run("ports", "-ports", closed+","+port(srv), "-timeout", "1", "127.0.0.1")
	if r.code != 0 || r.stdout != "127.0.0.1:"+port(srv)+"\n" {
		t.Fatalf("got %+v", r)
	}
	r = run("ports", "-ports", closed, "127.0.0.1")
	if r.stdout != "127.0.0.1\tno open ports in requested set\n" {
		t.Fatalf("got %q", r.stdout)
	}
	// IPv6 loopback, when available.
	if ln6, err := net.Listen("tcp", "[::1]:0"); err == nil {
		defer ln6.Close()
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		_, p6, _ := net.SplitHostPort(ln6.Addr().String())
		r = run("ports", "-ports", p6, "[::1]:8080")
		if r.stdout != "[::1]:"+p6+"\n" {
			t.Fatalf("ipv6 got %q", r.stdout)
		}
	}
}

func readCSV(t *testing.T, p string) [][]string {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestPathsFormat(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "words.txt", "# comment\n\n/admin\nlogin\nprivate\nold\nmissing\nadmin\n")
	out := filepath.Join(t.TempDir(), "out", "endpoints")
	tg := "http://" + hostport(srv)
	r := run("paths", tg, "-w", words, "-o", out, "-timeout", "2")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	csvPath := filepath.Join(out, "http_127.0.0.1_"+port(srv)+".csv")
	if want := tg + "\t4 findings\t" + csvPath + "\n"; r.stdout != want {
		t.Fatalf("stdout %q want %q", r.stdout, want)
	}
	rows := readCSV(t, csvPath)
	if strings.Join(rows[0], ",") != "url,status,size,content_type,title_or_error" || len(rows) != 5 {
		t.Fatalf("rows %v", rows)
	}
	if rows[1][0] != tg+"/admin" || rows[1][1] != "200" || rows[1][4] != "Admin" {
		t.Errorf("row %v", rows[1])
	}
	if rows[4][1] != "301" || rows[4][4] != "redirect -> /new" { // 1.0.1: untitled redirect cell reads "redirect -> <Location>"
		t.Errorf("redirect row %v", rows[4])
	}
	if sum := readCSV(t, filepath.Join(out, "summary.csv")); len(sum) != 5 {
		t.Errorf("summary rows %d", len(sum))
	}
}

func TestPathsUnreachableLikeV2(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	words := writeFile(t, "words.txt", "admin\nhealth\n")
	out := filepath.Join(t.TempDir(), "out")
	r := run("paths", addr, "-w", words, "-o", out, "--timeout", "0.1")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	rows := readCSV(t, filepath.Join(out, "summary.csv"))
	if len(rows) != 1 || strings.Join(rows[0], ",") != "url,status,size,content_type,title_or_error" {
		t.Fatalf("rows %v", rows)
	}
}

func TestPathsOutputNameCannotEscape(t *testing.T) {
	srv, _ := site(t, "x")
	words := writeFile(t, "w.txt", "admin\n")
	root := t.TempDir()
	out := filepath.Join(root, "out")
	r := run("paths", "-w", words, "-o", out, "http://"+hostport(srv)+"/../../../etc/x")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 1 || entries[0].Name() != "out" {
		t.Fatalf("files written outside -o: %v", entries)
	}
	files, _ := os.ReadDir(out)
	for _, f := range files {
		if strings.Contains(f.Name(), "..") {
			t.Errorf("unsafe name %q", f.Name())
		}
	}
}

func TestPathsEmbeddedWordlistFromOtherDir(t *testing.T) {
	srv, _ := site(t, "x")
	t.Chdir(t.TempDir()) // no common.txt / small.txt here
	r := run("paths", "-o", "res", "-rate", "0", "http://"+hostport(srv))
	// admin, login, private and old are in the embedded small list.
	if r.code != 0 || !strings.Contains(r.stdout, "\t4 findings\t") {
		t.Fatalf("got %+v", r)
	}
	rows := readCSV(t, filepath.Join("res", "http_127.0.0.1_"+port(srv)+".csv"))
	if len(rows) != 5 || !strings.HasSuffix(rows[1][0], "/admin") {
		t.Fatalf("rows %v", rows)
	}
}

func TestScanEndToEnd(t *testing.T) {
	srv, _ := site(t, "<script>alert(1)</script>")
	words := writeFile(t, "w.txt", "admin\nlogin\nprivate\nold\nnothing\n")
	out := filepath.Join(t.TempDir(), "scan")
	r := run(hostport(srv), "-w", words, "-o", out, "-timeout", "2")
	if r.code != 0 {
		t.Fatalf("code %d stderr %s", r.code, r.stderr)
	}
	for _, f := range []string{"report.html", "findings.json", "findings.csv", "summary.txt"} {
		if st, err := os.Stat(filepath.Join(out, f)); err != nil || st.Size() == 0 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	for _, want := range []string{"Live hosts:   1", "Open ports:   1", "2xx=1 3xx=1 401=1 403=1", "Report:       " + filepath.Join(out, "report.html")} {
		if !strings.Contains(r.stderr, want) {
			t.Errorf("summary lacks %q:\n%s", want, r.stderr)
		}
	}
	if n := len(lines(r.stdout)); n != 5 { // base + 4 paths
		t.Errorf("stdout lines %d: %q", n, r.stdout)
	}
	html, _ := os.ReadFile(filepath.Join(out, "report.html"))
	if bytes.Contains(html, []byte("<script>alert(1)</script>")) || !bytes.Contains(html, []byte("&lt;script&gt;alert(1)&lt;/script&gt;")) {
		t.Fatal("title not escaped in report.html")
	}
	for _, l := range strings.Split(string(html), "\n") {
		if strings.Contains(l, "alert(1)") {
			t.Logf("report.html: %s", strings.TrimSpace(l))
		}
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if strings.Join(rows[0], ",") != "url,status,size,content_type,title_or_error" || len(rows) != 6 {
		t.Fatalf("csv %v", rows)
	}
}

func TestScanDefaultOutputDir(t *testing.T) {
	srv, _ := site(t, "x")
	dir := t.TempDir()
	t.Chdir(dir)
	words := writeFile(t, "w.txt", "admin\n")
	r := run("scan", "-silent", "-w", words, hostport(srv))
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("got %+v", r)
	}
	ents, err := os.ReadDir(filepath.Join(dir, "qwe-out"))
	if err != nil || len(ents) != 1 || len(ents[0].Name()) != len("20060102-150405") {
		t.Fatalf("qwe-out: %v %v", ents, err)
	}
}

func TestScanWildcardSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<title>SPA</title>%s%s", strings.Repeat("z", 2000), r.URL.Path)
	}))
	defer srv.Close()
	words := writeFile(t, "w.txt", "admin\nlogin\nbackup\n.env\napi\n")
	out := t.TempDir()
	r := run(hostport(srv), "-w", words, "-o", out)
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	if !strings.Contains(r.stderr, "Soft-404:     5 filtered") || !strings.Contains(r.stderr, "Paths:        0 ") {
		t.Fatalf("summary:\n%s", r.stderr)
	}
	if n := len(lines(r.stdout)); n != 1 { // only the base URL
		t.Fatalf("stdout %q", r.stdout)
	}
}

func runRes(res dns.Resolver, args ...string) result {
	var o, e bytes.Buffer
	code := Run(context.Background(), args, Env{Stdout: &o, Stderr: &e, Resolver: res})
	return result{code, o.String(), e.String()}
}

func TestScanScopeSendsNothingOutOfScope(t *testing.T) {
	outSrv, outConns := site(t, "out")
	op := port(outSrv)
	// evil.test points at the out-of-scope server; internal.test is a scoped
	// name that resolves to unlisted loopback (SEC-G1-03); allowed.test is a
	// scoped name on ::1, which is listed explicitly.
	res := dns.Map{Hosts: map[string][]string{
		"evil.test":     {"127.0.0.1"},
		"internal.test": {"127.0.0.1"},
		"allowed.test":  {"::1"},
	}}
	scopeFile := writeFile(t, "scope.txt", "# authorised\nallowed.test\ninternal.test\n::1\n10.0.0.0/8\n")
	list := writeFile(t, "targets.txt", "evil.test:"+op+"\n127.0.0.1:"+op+"\ninternal.test:"+op+"\n")
	words := writeFile(t, "w.txt", "admin\nlogin\n")
	out := t.TempDir()
	args := []string{"-scope", scopeFile, "-l", list, "-w", words, "-o", out, "http://evil.test:" + op + "/"}

	// The in-scope site redirects to the out-of-scope one: must not be followed.
	var inSrv *httptest.Server
	if ln6, err := net.Listen("tcp", "[::1]:0"); err == nil {
		inSrv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://evil.test:"+op+"/", http.StatusFound)
		}))
		inSrv.Listener.Close()
		inSrv.Listener = ln6
		inSrv.Start()
		defer inSrv.Close()
		args = append(args, "allowed.test:"+port(inSrv))
	} else {
		t.Logf("IPv6 loopback unavailable (%v): in-scope redirect part skipped", err)
	}

	r := runRes(res, args...)
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	if n := outConns.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d connections", n)
	}
	if c := strings.Count(r.stderr, "out of scope, skipped"); c != 3 {
		t.Errorf("want 3 out-of-scope warnings, got %d:\n%s", c, r.stderr)
	}
	wantInternal := "internal.test:" + op + ": out of scope (name is in scope but resolves to loopback address 127.0.0.1; domain entries do not cover internal addresses, list the IP/CIDR in -scope to allow it), skipped"
	if !strings.Contains(r.stderr, wantInternal) {
		t.Errorf("internal-address warning missing:\n%s", r.stderr)
	}
	if inSrv != nil && (!strings.Contains(r.stdout, "302\t") || !strings.Contains(r.stdout, "-> http://evil.test:")) {
		t.Errorf("in-scope redirect not reported: %q", r.stdout)
	}
	// Same check for the standalone commands.
	for _, cmd := range []string{"check", "ports", "paths"} {
		args := []string{cmd, "-scope", scopeFile, "-l", list, "-w", words, "-o", out, "-ports", op}
		args = filterFlags(cmd, args)
		r := runRes(res, args...)
		if !strings.Contains(r.stderr, "resolves to loopback address 127.0.0.1") {
			t.Errorf("%s: internal-address warning missing:\n%s", cmd, r.stderr)
		}
	}
	if n := outConns.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d connections from standalone commands", n)
	}
	// Listing the loopback address restores access for the scoped name.
	scope2 := writeFile(t, "scope2.txt", "internal.test\n127.0.0.1\n")
	r = runRes(res, "check", "-scope", scope2, "http://internal.test:"+op+"/")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "200\t") || outConns.Load() == 0 {
		t.Errorf("listed loopback not reachable: %+v", r)
	}
}

// filterFlags drops flags a command does not accept.
func filterFlags(cmd string, args []string) []string {
	allowed := map[string]map[string]bool{
		"check": {"-scope": true, "-l": true},
		"ports": {"-scope": true, "-l": true, "-ports": true},
		"paths": {"-scope": true, "-l": true, "-w": true, "-o": true},
	}[cmd]
	out := []string{cmd}
	for i := 1; i+1 < len(args); i += 2 {
		if allowed[args[i]] {
			out = append(out, args[i], args[i+1])
		}
	}
	return out
}

func TestRateLimitEndToEnd(t *testing.T) {
	var mu sync.Mutex
	var first, last time.Time
	var n int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		now := time.Now()
		if n == 0 {
			first = now
		}
		last = now
		n++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer srv.Close()
	var sb strings.Builder
	for i := range 40 {
		sb.WriteString("w" + strconv.Itoa(i) + "\n")
	}
	words := writeFile(t, "w.txt", sb.String())
	const rps = 50.0
	r := run("paths", "-rate", "50", "-c", "30", "-w", words, "-o", t.TempDir(), "http://"+hostport(srv))
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	mu.Lock()
	defer mu.Unlock()
	if n != 44 { // base + 3 calibration + 40 words
		t.Fatalf("requests %d", n)
	}
	el := last.Sub(first).Seconds()
	got := float64(n-1) / el
	if got < rps*0.8 || got > rps*1.2 {
		t.Fatalf("measured %.1f req/s, want %.0f ±20%%", got, rps)
	}
	t.Logf("measured %.1f req/s over %d requests (limit %.0f)", got, n, rps)
}

func TestScanInterruptWritesPartialResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/a") {
			fmt.Fprintf(w, "<title>%s</title>", r.URL.Path)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	r := runCtx(ctx, hostport(srv), "-profile", "full", "-rate", "100", "-o", out)
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("interrupt took %v", el)
	}
	if r.code != ExitInterrupted {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	sum, err := os.ReadFile(filepath.Join(out, "summary.txt"))
	if err != nil || !strings.Contains(string(sum), "interrupted") {
		t.Fatalf("summary %q %v", sum, err)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if len(rows) < 2 {
		t.Fatalf("expected partial findings, got %v", rows)
	}
}

func TestDoctor(t *testing.T) {
	target := filepath.Join(t.TempDir(), "not", "yet")
	r := run("doctor", "-o", target)
	if r.code != 0 {
		t.Fatalf("code %d %s %s", r.code, r.stdout, r.stderr)
	}
	for _, want := range []string{"qwe        " + VersionString() + "\n", "wordlist   small   ok   2000 words", "wordlist   common  ok", "output     ok", "(will be created)", "nmap", "masscan", "ffuf"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("doctor output lacks %q:\n%s", want, r.stdout)
		}
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Error("doctor must not create the output dir")
	}
}
