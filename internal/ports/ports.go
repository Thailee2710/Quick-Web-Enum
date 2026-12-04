// Package ports implements a small TCP connect scanner that dials through
// the scope-aware dialer and the global rate limiter.
package ports

import (
	"context"
	"net"
	"sort"
	"strconv"
	"sync"

	"github.com/Thailee2710/Quick-Web-Enum/internal/rate"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
)

// Quick and Full are the scan profiles' web ports.
var (
	Quick = []int{80, 443, 8080, 8443, 8000, 8888}
	Full  = []int{80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
	// Default matches DEFAULT_PORTS of v2 (used by "qwe ports").
	Default = []int{80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
)

// Options configures a scan.
type Options struct {
	Dialer      *scope.Dialer
	Limiter     *rate.Limiter
	Concurrency int
	OnDone      func() // called after each port attempt (progress)
}

// Scan tries a TCP connection to every port of host and returns the open
// ones in ascending order.
func Scan(ctx context.Context, host string, ports []int, o Options) []int {
	conc := o.Concurrency
	if conc <= 0 {
		conc = 10
	}
	if conc > len(ports) {
		conc = len(ports)
	}
	jobs := make(chan int)
	var (
		mu   sync.Mutex
		open []int
		wg   sync.WaitGroup
	)
	for range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if Check(ctx, host, p, o) {
					mu.Lock()
					open = append(open, p)
					mu.Unlock()
				}
				if o.OnDone != nil {
					o.OnDone()
				}
			}
		}()
	}
loop:
	for _, p := range ports {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
	sort.Ints(open)
	return open
}

// Check reports whether a TCP connection to host:port succeeds.
func Check(ctx context.Context, host string, port int, o Options) bool {
	if err := o.Limiter.Wait(ctx); err != nil {
		return false
	}
	conn, err := o.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
