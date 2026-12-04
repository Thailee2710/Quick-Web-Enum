package dns

import (
	"context"
	"errors"
	"net"
	"testing"
)

type countingResolver struct {
	Map
	n int
}

func (c *countingResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	c.n++
	return c.Map.LookupIP(ctx, host)
}

func TestMap(t *testing.T) {
	m := Map{Hosts: map[string][]string{"a.test": {"127.0.0.1", "::1"}}, PTR: map[string][]string{"127.0.0.1": {"localhost."}}}
	ctx := context.Background()
	ips, err := m.LookupIP(ctx, "A.TEST.")
	if err != nil || len(ips) != 2 {
		t.Fatalf("%v %v", ips, err)
	}
	if ips, err := m.LookupIP(ctx, "10.1.2.3"); err != nil || ips[0].String() != "10.1.2.3" {
		t.Fatalf("ip literal: %v %v", ips, err)
	}
	_, err = m.LookupIP(ctx, "missing.test")
	var de *net.DNSError
	if !errors.As(err, &de) || !de.IsNotFound {
		t.Fatalf("missing: %v", err)
	}
	if names, err := m.LookupAddr(ctx, "127.0.0.1"); err != nil || names[0] != "localhost." {
		t.Fatalf("ptr: %v %v", names, err)
	}
}

func TestCache(t *testing.T) {
	r := &countingResolver{Map: Map{Hosts: map[string][]string{"a.test": {"127.0.0.1"}}}}
	c := NewCache(r)
	for range 5 {
		if _, err := c.LookupIP(context.Background(), "a.test"); err != nil {
			t.Fatal(err)
		}
		_, _ = c.LookupIP(context.Background(), "missing.test")
	}
	if r.n != 2 {
		t.Fatalf("underlying lookups %d, want 2", r.n)
	}
}
