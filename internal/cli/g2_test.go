package cli

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// Version: "dev" unless set at link time or built from a plain release tag.
func TestVersionFrom(t *testing.T) {
	cases := []struct{ linked, module, want string }{
		{"dev", "", "dev"},
		{"dev", "(devel)", "dev"},
		{"dev", "v1.0.0", "1.0.0"},
		{"dev", "v1.0.0+dirty", "dev"},
		{"dev", "v0.0.0-20261204120000-d751447abcde", "dev"},
		{"dev", "v1.1.0-rc.1", "dev"},
		{"dev", "v1.0", "dev"},
		{"1.0.0", "", "1.0.0"},
		{"1.0.0", "v2.0.0", "1.0.0"},
		{"1.0.0-test", "(devel)", "1.0.0-test"},
		{"", "", "dev"},
	}
	for _, c := range cases {
		if got := versionFrom(c.linked, c.module); got != c.want {
			t.Errorf("versionFrom(%q, %q) = %q, want %q", c.linked, c.module, got, c.want)
		}
	}
	if strings.Contains(VersionString(), "3.0.0") {
		t.Errorf("old version number: %q", VersionString())
	}
}

// The User-Agent is "qwe/<version>" on every request.
func TestUserAgentIsQweVersion(t *testing.T) {
	want := "qwe/" + VersionString()
	if probe.UserAgent != want {
		t.Fatalf("probe.UserAgent = %q, want %q", probe.UserAgent, want)
	}
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.UserAgent())
		mu.Unlock()
	}))
	defer srv.Close()
	if r := run("check", hostport(srv)); r.code != 0 {
		t.Fatalf("check: %+v", r)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 {
		t.Fatal("no request seen")
	}
	for _, ua := range got {
		if ua != want {
			t.Errorf("User-Agent %q, want %q", ua, want)
		}
	}
}

// QA-G1-R2-01: a scan of a port that answers TLS with plain HTTP counts it
// under "Plain HTTP:" (summary) / open_ports_plain_http_on_tls with the
// "plain HTTP on TLS" chip, and no longer under open_ports_without_http.
func TestScanCountsPlainHTTPOnTLSSeparately(t *testing.T) {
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
			go func() {
				defer conns.Done()
				defer c.Close()
				b := make([]byte, 1)
				if _, err := c.Read(b); err == nil && b[0] == 0x16 { // TLS handshake record
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
					return
				}
				<-done // plain HTTP request: stay silent
			}()
		}
	}()
	defer func() { ln.Close(); close(done); conns.Wait() }()

	out := t.TempDir()
	r := run(ln.Addr().String(), "-w", writeFile(t, "w.txt", "admin\n"), "-o", out, "-timeout", "0.5")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.txt"))
	for name, s := range map[string]string{"stderr": r.stderr, "summary.txt": string(sum)} {
		if !strings.Contains(s, "\nPlain HTTP:   1 open port(s) answered the TLS probe with plain HTTP (kind=port rows)\n") {
			t.Errorf("%s lacks the plain HTTP on TLS line:\n%s", name, s)
		}
		if strings.Contains(s, "No HTTP:") {
			t.Errorf("%s still counts the port as no HTTP:\n%s", name, s)
		}
	}
	js, _ := os.ReadFile(filepath.Join(out, "findings.json"))
	for _, want := range []string{`"open_ports_plain_http_on_tls": 1`, `"open_ports_without_http": 0`, `"kind": "port"`} {
		if !bytes.Contains(js, []byte(want)) {
			t.Errorf("findings.json lacks %s:\n%s", want, js)
		}
	}
	html, _ := os.ReadFile(filepath.Join(out, "report.html"))
	for _, want := range []string{`<span class="kind">plain HTTP on TLS</span>`, `<li>Plain HTTP on TLS port: 1</li>`} {
		if !bytes.Contains(html, []byte(want)) {
			t.Errorf("report.html lacks %s", want)
		}
	}
	for _, bad := range []string{`<span class="kind">open port, no HTTP</span>`, "Open ports without HTTP response:"} {
		if bytes.Contains(html, []byte(bad)) {
			t.Errorf("report.html still has %s", bad)
		}
	}
}
