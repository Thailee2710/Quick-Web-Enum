package scope

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
)

// SEC-G1-R1-01: the extra internal ranges, and IPv6 ranges that embed an
// IPv4 address, are blocked for domain entries unless listed in the scope.
func TestInternalKindExtraRanges(t *testing.T) {
	cases := []struct{ ip, kind string }{
		// 0.0.0.0/8
		{"0.1.2.3", "this-network"},
		{"0.255.255.255", "this-network"},
		// 100.64.0.0/10 CGNAT, incl. Alibaba Cloud metadata
		{"100.64.0.1", "shared (CGNAT)"},
		{"100.100.100.200", "shared (CGNAT)"},
		{"100.127.255.254", "shared (CGNAT)"},
		{"100.63.255.255", ""},
		{"100.128.0.1", ""},
		// 198.18.0.0/15 benchmark
		{"198.18.0.1", "benchmark"},
		{"198.19.255.254", "benchmark"},
		{"198.17.255.255", ""},
		{"198.20.0.1", ""},
		// 64:ff9b::/96 NAT64
		{"64:ff9b::8.8.8.8", "nat64"},
		{"64:ff9b::127.0.0.1", "loopback"},
		{"64:ff9b::169.254.169.254", "link-local"},
		{"64:ff9b::100.100.100.200", "shared (CGNAT)"},
		{"64:ff9b::10.0.0.1", "private"},
		// 64:ff9b:1::/48 local-use NAT64 (/96 and /48 embeddings)
		{"64:ff9b:1::8.8.8.8", "nat64"},
		{"64:ff9b:1::10.0.0.1", "private"},
		{"64:ff9b:1:a00:0:100::", "private"}, // 10.0.0.1 in bytes 6-7, 9-10
		{"64:ff9b:1:808:0:808::", "nat64"},   // 8.8.8.8 in bytes 6-7, 9-10
		{"64:ff9b::", "nat64"},
		// 2002::/16 6to4
		{"2002:808:808::1", "6to4"},
		{"2002:7f00:1::1", "loopback"},
		{"2002:c0a8:101::1", "private"},
		{"2002:a9fe:a9fe::", "link-local"},
		// ::a.b.c.d IPv4-compatible
		{"::8.8.8.8", "ipv4-compatible"},
		{"::127.0.0.1", "loopback"},
		{"::10.0.0.1", "private"},
		{"::100.100.100.200", "shared (CGNAT)"},
		// fec0::/10 site-local
		{"fec0::1", "site-local"},
		{"feff:ffff::1", "site-local"},
		// IPv4-mapped is how Go stores every IPv4 address: classified by the IPv4.
		{"::ffff:8.8.8.8", ""},
		{"::ffff:100.100.100.200", "shared (CGNAT)"},
		{"::ffff:198.18.0.1", "benchmark"},
		// unchanged
		{"::", "unspecified"},
		{"::1", "loopback"},
		{"2001:4860:4860::8888", ""},
		{"64:ff9c::1", ""},
	}
	name := func(ip string) string {
		return "h-" + strings.NewReplacer(":", "-", ".", "-").Replace(ip) + ".example"
	}
	hosts := map[string][]string{}
	for _, c := range cases {
		hosts[name(c.ip)] = []string{c.ip}
	}
	r := dns.Map{Hosts: hosts}
	ctx := context.Background()
	sc := mustParse(t, "*.example\n")
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		if ip == nil {
			t.Fatalf("bad test IP %s", c.ip)
		}
		if got := InternalKind(ip); got != c.kind {
			t.Errorf("InternalKind(%s) = %q, want %q", c.ip, got, c.kind)
		}
		_, err := sc.Resolve(ctx, r, name(c.ip))
		if c.kind == "" {
			if err != nil {
				t.Errorf("%s -> %s: %v", name(c.ip), c.ip, err)
			}
			continue
		}
		var ie *InternalError
		if !errors.As(err, &ie) || !errors.Is(err, ErrOutOfScope) || ie.Kind != c.kind {
			t.Errorf("%s -> %s: err %v, want InternalError(%s)", name(c.ip), c.ip, err, c.kind)
			continue
		}
		if !strings.Contains(err.Error(), c.kind+" address "+ip.String()) {
			t.Errorf("unclear reason: %v", err)
		}
		// Listing the exact address re-allows it.
		listed := mustParse(t, "*.example\n"+c.ip+"\n")
		if _, err := listed.Resolve(ctx, r, name(c.ip)); err != nil {
			t.Errorf("%s with IP listed: %v", c.ip, err)
		}
		// The Dialer's connect-time check applies the same rule.
		if sc.Allow(name(c.ip), ip) || !listed.Allow(name(c.ip), ip) {
			t.Errorf("Allow(%s) disagrees with Resolve", c.ip)
		}
	}

	// A CIDR entry re-allows the whole range; the embedded IPv4 being listed
	// does not.
	cidr := mustParse(t, "*.example\n64:ff9b::/96\n100.64.0.0/10\n8.8.8.8\n")
	for _, ip := range []string{"64:ff9b::8.8.8.8", "64:ff9b::127.0.0.1", "100.100.100.200"} {
		if _, err := cidr.Resolve(ctx, r, name(ip)); err != nil {
			t.Errorf("%s with CIDR listed: %v", ip, err)
		}
	}
	for _, ip := range []string{"2002:808:808::1", "::8.8.8.8"} {
		if _, err := cidr.Resolve(ctx, r, name(ip)); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s allowed because its IPv4 is listed: %v", ip, err)
		}
	}
}
