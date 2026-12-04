package cli

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
)

// QA-G1-R1-01: an open port that answers the TLS ClientHello with plain
// HTTP (400) and stays silent for the http probe is labelled as plain HTTP
// on the TLS probe, not "no HTTP response", in stdout, findings and report.
func TestScanPlainHTTPOnTLSProbeLabel(t *testing.T) {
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
	addr := ln.Addr().String()
	r := run(addr, "-w", writeFile(t, "w.txt", "admin\n"), "-o", out, "-timeout", "0.5")
	if r.code != 0 {
		t.Fatalf("code %d %s", r.code, r.stderr)
	}
	label := "open port, plain HTTP on TLS probe (https: server answered with HTTP; http: timeout)"
	want := "ERR\t0\t\thttps://" + addr + "/\t" + label
	if strings.TrimSpace(r.stdout) != want {
		t.Errorf("stdout %q\nwant   %q", r.stdout, want)
	}
	rows := readCSV(t, filepath.Join(out, "findings.csv"))
	if len(rows) != 2 || rows[1][4] != label {
		t.Errorf("csv %v", rows)
	}
	js, _ := os.ReadFile(filepath.Join(out, "findings.json"))
	if !bytes.Contains(js, []byte(`"error": "`+label+`"`)) || !bytes.Contains(js, []byte(`"kind": "port"`)) {
		t.Errorf("json:\n%s", js)
	}
	html, _ := os.ReadFile(filepath.Join(out, "report.html"))
	if !bytes.Contains(html, []byte(label)) {
		t.Error("report.html lacks the label")
	}
	for name, b := range map[string][]byte{"stdout": []byte(r.stdout), "csv": []byte(rows[1][4]), "json": js, "html": html} {
		if bytes.Contains(b, []byte("no HTTP response:")) || bytes.Contains(b, []byte("gave HTTP response to HTTPS client")) {
			t.Errorf("%s still has the old wording", name)
		}
	}
}

// QA-G1-R1-01: each scheme keeps its own reason; the old label stays for
// ports that gave no HTTP at all.
func TestNoHTTPFindingLabels(t *testing.T) {
	f := func(u, e string) probe.Finding { return probe.Finding{URL: u, Host: "h:1", Error: e} }
	plain := "http: " + plainHTTPOnTLS
	cases := []struct {
		failed []probe.Finding
		want   string
	}{
		{[]probe.Finding{f("https://h:1/", plain)},
			"open port, plain HTTP on TLS probe (https: server answered with HTTP)"},
		{[]probe.Finding{f("https://h:1/", plain), f("http://h:1/", "connection reset by peer")},
			"open port, plain HTTP on TLS probe (https: server answered with HTTP; http: connection reset by peer)"},
		{[]probe.Finding{f("http://h:1/", "timeout"), f("https://h:1/", plain)},
			"open port, plain HTTP on TLS probe (http: timeout; https: server answered with HTTP)"},
		{[]probe.Finding{f("https://h:1/", "timeout"), f("http://h:1/", "timeout")},
			"open port, no HTTP response: https timeout; http timeout"},
	}
	for _, c := range cases {
		got := noHTTPFinding(c.failed)
		if got.Error != c.want || got.Kind != "port" || got.URL != c.failed[0].URL {
			t.Errorf("got %+v\nwant %q", got, c.want)
		}
	}
}

// SEC-G1-R1-01: a scoped domain that resolves into one of the new internal
// ranges is skipped with the kind in the warning; nothing is dialled.
func TestScopeSkipsNewInternalRanges(t *testing.T) {
	res := dns.Map{Hosts: map[string][]string{
		"meta.corp.test":  {"100.100.100.200"},
		"bench.corp.test": {"198.18.0.1"},
		"zero.corp.test":  {"0.1.2.3"},
		"nat.corp.test":   {"64:ff9b::7f00:1"},
		"six.corp.test":   {"2002:808:808::1"},
		"site.corp.test":  {"fec0::1"},
	}}
	scopeFile := writeFile(t, "scope.txt", "*.corp.test\n")
	start := time.Now()
	r := runRes(res, "check", "-scope", scopeFile, "-timeout", "1",
		"meta.corp.test", "bench.corp.test", "zero.corp.test", "nat.corp.test", "six.corp.test", "site.corp.test")
	if r.stdout != "" {
		t.Errorf("stdout %q", r.stdout)
	}
	for _, w := range []string{
		"resolves to shared (CGNAT) address 100.100.100.200",
		"resolves to benchmark address 198.18.0.1",
		"resolves to this-network address 0.1.2.3",
		"resolves to loopback address 64:ff9b::7f00:1",
		"resolves to 6to4 address 2002:808:808::1",
		"resolves to site-local address fec0::1",
	} {
		if !strings.Contains(r.stderr, w) {
			t.Errorf("warning %q missing:\n%s", w, r.stderr)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Error("check took too long: something was dialled")
	}
}
