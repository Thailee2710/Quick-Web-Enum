package ports

import (
	"context"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
	"github.com/Thailee2710/Quick-Web-Enum/internal/rate"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
)

func listen(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	n, _ := strconv.Atoi(p)
	return n
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	n, _ := strconv.Atoi(p)
	return n
}

func TestScan(t *testing.T) {
	a, b, c := listen(t), listen(t), closedPort(t)
	o := Options{
		Dialer:      &scope.Dialer{Resolver: dns.Map{}, Timeout: time.Second},
		Limiter:     rate.New(0),
		Concurrency: 4,
	}
	got := Scan(context.Background(), "127.0.0.1", []int{c, b, a}, o)
	want := []int{min(a, b), max(a, b)}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("open %v want %v", got, want)
	}
}

func TestScanRespectsScope(t *testing.T) {
	a := listen(t)
	sc, err := scope.Parse(strings.NewReader("10.0.0.0/8\n"))
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Dialer: &scope.Dialer{Scope: sc, Resolver: dns.Map{}, Timeout: time.Second}}
	if got := Scan(context.Background(), "127.0.0.1", []int{a}, o); len(got) != 0 {
		t.Fatalf("out-of-scope port reported open: %v", got)
	}
}
