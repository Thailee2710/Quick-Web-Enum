package scope

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
)

func mustParse(t *testing.T, s string) *Scope {
	t.Helper()
	sc, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

func TestParseAndMatch(t *testing.T) {
	sc := mustParse(t, `
# comment line
example.com
*.corp.example   # trailing comment

10.0.0.1
192.168.0.0/16
2001:db8::/32
`)
	names := map[string]bool{
		"example.com": true, "EXAMPLE.com.": true, "www.example.com": false,
		"a.corp.example": true, "a.b.corp.example": true, "corp.example": false,
		"evil-example.com": false, "10.0.0.1": false,
	}
	for n, want := range names {
		if got := sc.AllowName(n); got != want {
			t.Errorf("AllowName(%q) = %v", n, got)
		}
	}
	ips := map[string]bool{
		"10.0.0.1": true, "10.0.0.2": false, "192.168.5.5": true,
		"2001:db8::1": true, "::1": false, "::ffff:10.0.0.1": true,
	}
	for s, want := range ips {
		if got := sc.AllowIP(net.ParseIP(s)); got != want {
			t.Errorf("AllowIP(%q) = %v", s, got)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{"", "# only comments\n", "10.0.0.0/33", "*.", "bad name", "http://x"} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("Parse(%q) succeeded", s)
		}
	}
}

func TestResolveFiltersAddresses(t *testing.T) {
	r := dns.Map{Hosts: map[string][]string{
		"in.example":    {"203.0.113.7"},
		"other.example": {"127.0.0.1"},
		"mixed.example": {"127.0.0.1", "10.0.0.5"},
		"lan.example":   {"10.1.2.3"}, // private but inside 10.0.0.0/8
	}}
	sc := mustParse(t, "in.example\nlan.example\n10.0.0.0/8\n")
	ctx := context.Background()

	if ips, err := sc.Resolve(ctx, r, "in.example"); err != nil || len(ips) != 1 {
		t.Errorf("in-scope name: %v %v", ips, err)
	}
	// Name not in scope and its address outside every CIDR.
	if _, err := sc.Resolve(ctx, r, "other.example"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("other.example: %v", err)
	}
	// Only the in-CIDR address survives.
	ips, err := sc.Resolve(ctx, r, "mixed.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "10.0.0.5" {
		t.Errorf("mixed.example: %v %v", ips, err)
	}
	if _, err := sc.Resolve(ctx, r, "::1"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("::1: %v", err)
	}
	// Private address explicitly covered by a CIDR entry stays allowed.
	if ips, err := sc.Resolve(ctx, r, "lan.example"); err != nil || len(ips) != 1 {
		t.Errorf("lan.example: %v %v", ips, err)
	}
	var none *Scope
	if _, err := none.Resolve(ctx, r, "other.example"); err != nil {
		t.Errorf("nil scope must allow: %v", err)
	}
}

// SEC-G1-03: a domain entry does not reach internal addresses unless the
// address is listed too.
func TestDomainEntryBlocksInternalAddresses(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1":       "loopback",
		"127.8.9.10":      "loopback",
		"::1":             "loopback",
		"169.254.169.254": "link-local",
		"fe80::1":         "link-local",
		"10.0.0.1":        "private",
		"172.16.5.4":      "private",
		"192.168.1.1":     "private",
		"fd00::1":         "private",
		"0.0.0.0":         "unspecified",
		"::":              "unspecified",
		"::ffff:10.0.0.1": "private",
		"203.0.113.7":     "",
		"8.8.8.8":         "",
		"2001:db8::1":     "",
	}
	hosts := map[string][]string{}
	for ip := range cases {
		hosts["h-"+strings.NewReplacer(":", "-", ".", "-").Replace(ip)+".example"] = []string{ip}
	}
	r := dns.Map{Hosts: hosts}
	sc := mustParse(t, "*.example\n")
	ctx := context.Background()
	for ip, kind := range cases {
		if got := InternalKind(net.ParseIP(ip)); got != kind {
			t.Errorf("InternalKind(%s) = %q, want %q", ip, got, kind)
		}
		host := "h-" + strings.NewReplacer(":", "-", ".", "-").Replace(ip) + ".example"
		_, err := sc.Resolve(ctx, r, host)
		if kind == "" {
			if err != nil {
				t.Errorf("%s -> %s: %v", host, ip, err)
			}
			continue
		}
		var ie *InternalError
		if !errors.As(err, &ie) || !errors.Is(err, ErrOutOfScope) || ie.Kind != kind {
			t.Errorf("%s -> %s: err %v, want InternalError(%s)", host, ip, err, kind)
			continue
		}
		if !strings.Contains(err.Error(), kind+" address "+net.ParseIP(ip).String()) || !strings.Contains(err.Error(), "add that IP/CIDR") {
			t.Errorf("unclear reason: %v", err)
		}
	}

	// Listing the address (or a CIDR around it) re-allows it.
	sc2 := mustParse(t, "*.example\n127.0.0.1\n169.254.0.0/16\n")
	for _, h := range []string{"h-127-0-0-1.example", "h-169-254-169-254.example"} {
		if _, err := sc2.Resolve(ctx, r, h); err != nil {
			t.Errorf("%s with IP listed: %v", h, err)
		}
	}
	if _, err := sc2.Resolve(ctx, r, "h-10-0-0-1.example"); err == nil {
		t.Error("10.0.0.1 not listed but allowed")
	}

	// Mixed answers keep the public address and report the dropped one.
	mixed := dns.Map{Hosts: map[string][]string{"m.example": {"10.0.0.1", "203.0.113.9"}}}
	ok, dropped, err := sc.ResolveDetail(ctx, mixed, "m.example")
	if err != nil || len(ok) != 1 || ok[0].String() != "203.0.113.9" || len(dropped) != 1 || dropped[0].String() != "10.0.0.1" {
		t.Errorf("mixed: ok=%v dropped=%v err=%v", ok, dropped, err)
	}

	// Without a scope nothing changes.
	var none *Scope
	if _, err := none.Resolve(ctx, r, "h-127-0-0-1.example"); err != nil {
		t.Errorf("nil scope: %v", err)
	}
}

// countingListener accepts and counts connections on 127.0.0.1.
func countingListener(t *testing.T) (net.Listener, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, &n
}

func TestDialerNeverConnectsOutOfScope(t *testing.T) {
	ln, count := countingListener(t)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	r := dns.Map{Hosts: map[string][]string{
		"allowed.test": {"127.0.0.1"},
		"evil.test":    {"127.0.0.1"}, // DNS points at the same server
	}}
	sc := mustParse(t, "allowed.test\n10.0.0.0/8\n")
	d := &Dialer{Scope: sc, Resolver: r, Timeout: time.Second}
	ctx := context.Background()

	// allowed.test matches a domain entry but points at loopback, which is
	// not listed: refused too (SEC-G1-03).
	for _, host := range []string{"evil.test", "127.0.0.1", "localhost", "allowed.test"} {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
		if err == nil {
			conn.Close()
			t.Fatalf("dial %s succeeded, want out of scope", host)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := count.Load(); n != 0 {
		t.Fatalf("out-of-scope dials reached the server %d times", n)
	}

	// Listing the loopback address explicitly allows the in-scope name.
	d.Scope = mustParse(t, "allowed.test\n127.0.0.1\n")
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("allowed.test", port))
	if err != nil {
		t.Fatalf("in-scope dial: %v", err)
	}
	conn.Close()
	deadline := time.Now().Add(time.Second)
	for count.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := count.Load(); n != 1 {
		t.Fatalf("in-scope connections = %d, want 1", n)
	}
}
