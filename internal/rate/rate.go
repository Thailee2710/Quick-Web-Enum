// Package rate implements the global request rate limiter shared by every
// network operation of a qwe run.
package rate

import (
	"context"
	"sync"
	"time"
)

// Limiter spaces events evenly at a fixed rate (no bursts beyond one event).
// A nil *Limiter or one created with rps <= 0 never blocks.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// New returns a limiter allowing rps events per second; rps <= 0 means
// unlimited.
func New(rps float64) *Limiter {
	if rps <= 0 {
		return &Limiter{}
	}
	return &Limiter{interval: time.Duration(float64(time.Second) / rps)}
}

// Unlimited reports whether the limiter never blocks.
func (l *Limiter) Unlimited() bool { return l == nil || l.interval <= 0 }

// Wait blocks until the next slot or until ctx is done.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.Unlimited() {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	slot := l.next
	if slot.Before(now) {
		slot = now
	}
	l.next = slot.Add(l.interval)
	l.mu.Unlock()

	d := time.Until(slot)
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
