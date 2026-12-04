// Package scope enforces the authorised scan scope. A Scope is loaded from a
// file of domains, *.domains, IPs and CIDRs; the scope-aware Dialer is the
// only way qwe opens network connections, so every packet is checked at dial
// time against the resolved IP address. A domain entry never reaches an
// internal address (loopback, link-local, private, unspecified, CGNAT,
// NAT64, 6to4 … see InternalKind) unless that address is also covered by an
// IP/CIDR entry.
package scope

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
)

// ErrOutOfScope is returned when a host or address is outside the scope.
var ErrOutOfScope = errors.New("out of scope")

// Scope is a set of allowed names and networks. A nil *Scope allows
// everything.
type Scope struct {
	domains   map[string]bool // exact names
	wildcards []string        // ".example.com" suffixes from "*.example.com"
	prefixes  []netip.Prefix  // IPs are stored as /32 or /128
}

// Load reads a scope file.
func Load(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Parse reads scope entries, one per line. Empty lines and text after '#'
// are ignored.
func Parse(r io.Reader) (*Scope, error) {
	s := &Scope{domains: map[string]bool{}}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := s.Add(line); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if s.Empty() {
		return nil, errors.New("scope file has no entries")
	}
	return s, nil
}

// Add adds one entry: example.com, *.example.com, 10.0.0.1, ::1, 10.0.0.0/8.
func (s *Scope) Add(entry string) error {
	e := strings.ToLower(strings.TrimSpace(entry))
	if strings.Contains(e, "/") {
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("invalid CIDR %q", entry)
		}
		s.prefixes = append(s.prefixes, p.Masked())
		return nil
	}
	if a, err := netip.ParseAddr(strings.Trim(e, "[]")); err == nil {
		a = a.Unmap()
		s.prefixes = append(s.prefixes, netip.PrefixFrom(a, a.BitLen()))
		return nil
	}
	e = strings.TrimSuffix(e, ".")
	if rest, ok := strings.CutPrefix(e, "*."); ok {
		if !validName(rest) {
			return fmt.Errorf("invalid wildcard domain %q", entry)
		}
		s.wildcards = append(s.wildcards, "."+rest)
		return nil
	}
	if !validName(e) {
		return fmt.Errorf("invalid scope entry %q", entry)
	}
	s.domains[e] = true
	return nil
}

func validName(n string) bool {
	if n == "" || len(n) > 253 || strings.HasPrefix(n, ".") || strings.Contains(n, "..") {
		return false
	}
	for _, r := range n {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_':
		default:
			return false
		}
	}
	return true
}

// Empty reports whether the scope has no entries.
func (s *Scope) Empty() bool {
	return s == nil || len(s.domains) == 0 && len(s.wildcards) == 0 && len(s.prefixes) == 0
}

// AllowName reports whether a host name matches a domain entry. IP
// literals never match domain entries.
func (s *Scope) AllowName(name string) bool {
	if s == nil {
		return true
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if s.domains[n] {
		return true
	}
	for _, w := range s.wildcards {
		if strings.HasSuffix(n, w) && len(n) > len(w) {
			return true
		}
	}
	return false
}

// AllowIP reports whether ip is inside an IP or CIDR entry.
func (s *Scope) AllowIP(ip net.IP) bool {
	if s == nil {
		return true
	}
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Internal ranges beyond the netip predicates (SEC-G1-R1-01).
var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	sharedCGNAT = netip.MustParsePrefix("100.64.0.0/10") // incl. 100.100.100.200 (Alibaba Cloud metadata)
	benchmark   = netip.MustParsePrefix("198.18.0.0/15")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour   = netip.MustParsePrefix("2002::/16")
	v4Compat    = netip.MustParsePrefix("::/96")
	siteLocal   = netip.MustParsePrefix("fec0::/10")
)

// InternalKind classifies addresses a domain entry may not reach on its
// own: "loopback", "link-local" (incl. 169.254.169.254 cloud metadata),
// "private" (RFC 1918, fc00::/7), "unspecified", "this-network"
// (0.0.0.0/8), "shared (CGNAT)" (100.64.0.0/10, incl. 100.100.100.200),
// "benchmark" (198.18.0.0/15), "site-local" (fec0::/10) and the IPv6
// ranges that carry an IPv4 address: "nat64" (64:ff9b::/96,
// 64:ff9b:1::/48), "6to4" (2002::/16) and "ipv4-compatible" (::a.b.c.d).
// For those the embedded IPv4 address is classified first and its kind is
// returned when it is internal; otherwise the IPv6 range kind is returned,
// so they are blocked even when the embedded IPv4 is public. IPv4-mapped
// addresses (::ffff:a.b.c.d) are the form Go uses for every IPv4 address,
// so they are classified by their IPv4 address only. It returns "" for any
// other address.
func InternalKind(ip net.IP) string {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return ""
	}
	return internalKind(a.Unmap())
}

func internalKind(a netip.Addr) string {
	switch {
	case a.IsLoopback():
		return "loopback"
	case a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast():
		return "link-local"
	case a.IsPrivate():
		return "private"
	case a.IsUnspecified():
		return "unspecified"
	case thisNetwork.Contains(a):
		return "this-network"
	case sharedCGNAT.Contains(a):
		return "shared (CGNAT)"
	case benchmark.Contains(a):
		return "benchmark"
	case siteLocal.Contains(a):
		return "site-local"
	}
	if !a.Is6() {
		return ""
	}
	b := a.As16()
	var kind string
	var inner []netip.Addr
	switch {
	case nat64.Contains(a):
		kind = "nat64"
		inner = append(inner, netip.AddrFrom4([4]byte(b[12:16])))
	case nat64Local.Contains(a):
		// RFC 6052: a /48 prefix puts the IPv4 address in bytes 6-7 and
		// 9-10; networks inside it that use a /96 put it in bytes 12-15.
		kind = "nat64"
		inner = append(inner,
			netip.AddrFrom4([4]byte{b[6], b[7], b[9], b[10]}),
			netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFour.Contains(a):
		kind = "6to4"
		inner = append(inner, netip.AddrFrom4([4]byte(b[2:6])))
	case v4Compat.Contains(a): // :: and ::1 are matched above
		kind = "ipv4-compatible"
		inner = append(inner, netip.AddrFrom4([4]byte(b[12:16])))
	default:
		return ""
	}
	for _, v4 := range inner {
		if v4.IsUnspecified() { // the unused embedding position
			continue
		}
		if k := internalKind(v4); k != "" {
			return k
		}
	}
	return kind
}

// Allow is the combined rule: a name matching a domain entry may use the
// addresses it resolves to, except internal ones (see InternalKind); an
// address inside an IP/CIDR entry is always allowed. This stops a
// scoped domain whose DNS points at 127.0.0.1, 10.x or 169.254.169.254 from
// turning qwe against internal services that are not listed in the scope.
func (s *Scope) Allow(name string, ip net.IP) bool {
	if s == nil {
		return true
	}
	if s.AllowIP(ip) {
		return true
	}
	return name != "" && s.AllowName(name) && InternalKind(ip) == ""
}

// InternalError reports a host that matches a domain entry but resolves only
// to internal addresses that are not listed in the scope. It wraps
// ErrOutOfScope.
type InternalError struct {
	Host string
	IP   net.IP
	Kind string
}

func (e *InternalError) Error() string {
	return fmt.Sprintf("%s: %v: resolves to %s address %s; add that IP/CIDR to the scope file to allow it",
		e.Host, ErrOutOfScope, e.Kind, e.IP)
}

func (e *InternalError) Unwrap() error { return ErrOutOfScope }

// Resolve resolves host and returns only the addresses allowed for it. It
// fails with an error wrapping ErrOutOfScope when nothing is allowed (an
// *InternalError when the name is in scope but every address is internal).
func (s *Scope) Resolve(ctx context.Context, r dns.Resolver, host string) ([]net.IP, error) {
	ok, _, err := s.ResolveDetail(ctx, r, host)
	return ok, err
}

// ResolveDetail is Resolve that also returns the internal addresses dropped
// from a name matching a domain entry, so callers can warn about them.
func (s *Scope) ResolveDetail(ctx context.Context, r dns.Resolver, host string) (ok, dropped []net.IP, err error) {
	ips, err := r.LookupIP(ctx, host)
	if err != nil {
		return nil, nil, err
	}
	if len(ips) == 0 {
		return nil, nil, fmt.Errorf("%s: no addresses", host)
	}
	if s == nil {
		return ips, nil, nil
	}
	name := host
	if net.ParseIP(host) != nil {
		name = ""
	}
	nameOK := name != "" && s.AllowName(name)
	for _, ip := range ips {
		switch {
		case s.Allow(name, ip):
			ok = append(ok, ip)
		case nameOK:
			dropped = append(dropped, ip)
		}
	}
	if len(ok) == 0 {
		if len(dropped) > 0 {
			return nil, dropped, &InternalError{Host: host, IP: dropped[0], Kind: InternalKind(dropped[0])}
		}
		return nil, nil, fmt.Errorf("%s: %w", host, ErrOutOfScope)
	}
	return ok, dropped, nil
}

// Dialer opens TCP connections only to in-scope addresses. Names are
// resolved with Resolver, filtered by Scope and the resulting IP is dialled
// directly; the socket address is checked again in the Control hook just
// before connect(2).
type Dialer struct {
	Scope    *Scope // nil allows everything
	Resolver dns.Resolver
	Timeout  time.Duration
}

// DialContext implements the http.Transport DialContext signature.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if _, err := strconv.Atoi(port); err != nil {
		return nil, fmt.Errorf("invalid port in %q", addr)
	}
	ips, err := d.Scope.Resolve(ctx, d.Resolver, host)
	if err != nil {
		return nil, err
	}
	name := host
	if net.ParseIP(host) != nil {
		name = ""
	}
	nd := net.Dialer{
		Timeout: d.Timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(h)
			if ip == nil || !d.Scope.Allow(name, ip) {
				return fmt.Errorf("%s: %w", address, ErrOutOfScope)
			}
			return nil
		},
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := nd.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}
