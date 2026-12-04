package cli

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// console serialises writes to stdout/stderr and owns the progress line so
// that result lines never get mixed with it.
type console struct {
	mu     sync.Mutex
	stdout io.Writer
	stderr io.Writer
	tty    bool // stderr is a terminal: progress enabled
	silent bool
	drawn  bool // a progress line is currently displayed
}

func (c *console) clearLocked() {
	if c.drawn {
		fmt.Fprint(c.stderr, "\r\033[K")
		c.drawn = false
	}
}

// Out prints one result line on stdout.
func (c *console) Out(line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearLocked()
	fmt.Fprintln(c.stdout, line)
}

// Err prints one line on stderr (always shown, used for errors and v2
// resolve failures).
func (c *console) Err(line string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearLocked()
	fmt.Fprintln(c.stderr, line)
}

// Warn prints a warning unless -silent.
func (c *console) Warn(format string, a ...any) {
	if c.silent {
		return
	}
	c.Err("qwe: warning: " + fmt.Sprintf(format, a...))
}

// Info prints an informational line unless -silent.
func (c *console) Info(format string, a ...any) {
	if c.silent {
		return
	}
	c.Err("qwe: " + fmt.Sprintf(format, a...))
}

// Block prints a multi-line block on stderr unless -silent.
func (c *console) Block(s string) {
	if c.silent {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clearLocked()
	fmt.Fprint(c.stderr, s)
}

type progress struct {
	c     *console
	phase string
	total int64
	done  atomic.Int64
	start time.Time
	stop  chan struct{}
	wg    sync.WaitGroup
}

// Phase starts a progress phase; it is a no-op when stderr is not a
// terminal or -silent is set. The returned func ends the phase.
func (c *console) Phase(name string, total int) *progress {
	p := &progress{c: c, phase: name, total: int64(total), start: time.Now(), stop: make(chan struct{})}
	if !c.tty || c.silent || total <= 0 {
		return p
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(200 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				p.draw()
			}
		}
	}()
	return p
}

// Inc marks one unit of work as done.
func (p *progress) Inc() {
	if p != nil {
		p.done.Add(1)
	}
}

func (p *progress) draw() {
	done := p.done.Load()
	el := time.Since(p.start).Seconds()
	rate := 0.0
	if el > 0 {
		rate = float64(done) / el
	}
	eta := "?"
	if rate > 0 && done <= p.total {
		eta = time.Duration(float64(p.total-done) / rate * float64(time.Second)).Round(time.Second).String()
	}
	pct := 0.0
	if p.total > 0 {
		pct = 100 * float64(done) / float64(p.total)
	}
	p.c.mu.Lock()
	fmt.Fprintf(p.c.stderr, "\r\033[K[%s] %d/%d (%.0f%%)  %.1f req/s  ETA %s", p.phase, done, p.total, pct, rate, eta)
	p.c.drawn = true
	p.c.mu.Unlock()
}

// End stops the phase and clears the progress line.
func (p *progress) End() {
	if p == nil {
		return
	}
	select {
	case <-p.stop:
		return
	default:
		close(p.stop)
	}
	p.wg.Wait()
	p.c.mu.Lock()
	p.c.clearLocked()
	p.c.mu.Unlock()
}
