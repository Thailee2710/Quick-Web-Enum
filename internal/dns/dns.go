// Package dns defines the injectable resolver used by every network
// component of qwe. Tests use Map so they never touch the system resolver.
package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
)

// Resolver resolves names and addresses.
type Resolver interface {
	// LookupIP returns the addresses of host. IP literals are returned as is.
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
	// LookupAddr returns PTR names for an address.
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// System uses the operating system resolver via net.Resolver.
type System struct{ R *net.Resolver }

// NewSystem returns the default system resolver.
func NewSystem() System { return System{R: net.DefaultResolver} }

// LookupIP implements Resolver.
func (s System) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := s.R.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	return unique(addrs), nil
}

// LookupAddr implements Resolver.
func (s System) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return s.R.LookupAddr(ctx, addr)
}

func unique(addrs []net.IPAddr) []net.IP {
	seen := map[string]bool{}
	var out []net.IP
	for _, a := range addrs {
		k := a.IP.String()
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, a.IP)
	}
	return out
}

// Map is a static resolver backed by maps; useful for tests and for
// pinning names to addresses. Unknown names fail with a "no such host"
// error. It never performs network lookups.
type Map struct {
	Hosts map[string][]string // name -> addresses
	PTR   map[string][]string // address -> names
}

// LookupIP implements Resolver.
func (m Map) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, ok := m.Hosts[strings.ToLower(strings.TrimSuffix(host, "."))]
	if !ok || len(addrs) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ip := net.ParseIP(a)
		if ip == nil {
			return nil, fmt.Errorf("dns.Map: bad address %q for %s", a, host)
		}
		out = append(out, ip)
	}
	return out, nil
}

// LookupAddr implements Resolver.
func (m Map) LookupAddr(_ context.Context, addr string) ([]string, error) {
	names, ok := m.PTR[addr]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
	}
	return names, nil
}

// Cache memoises LookupIP results of another resolver for the lifetime of a
// run so that scope checks and later dials see the same addresses.
type Cache struct {
	R  Resolver
	mu sync.Mutex
	m  map[string]cacheEntry
}

type cacheEntry struct {
	ips []net.IP
	err error
}

// NewCache wraps r.
func NewCache(r Resolver) *Cache { return &Cache{R: r, m: map[string]cacheEntry{}} }

// LookupIP implements Resolver.
func (c *Cache) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	key := strings.ToLower(host)
	c.mu.Lock()
	e, ok := c.m[key]
	c.mu.Unlock()
	if ok {
		return e.ips, e.err
	}
	ips, err := c.R.LookupIP(ctx, host)
	if ctx.Err() != nil {
		return ips, err // do not cache cancellations
	}
	c.mu.Lock()
	c.m[key] = cacheEntry{ips: ips, err: err}
	c.mu.Unlock()
	return ips, err
}

// LookupAddr implements Resolver.
func (c *Cache) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return c.R.LookupAddr(ctx, addr)
}
