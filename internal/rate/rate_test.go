package rate

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestLimiterRateWithin20Percent(t *testing.T) {
	const rps, n = 100.0, 51
	l := New(rps)
	start := time.Now()
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Wait(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	el := time.Since(start)
	// n events at rps: first immediate, then n-1 intervals.
	want := time.Duration(float64(n-1) / rps * float64(time.Second))
	if diff := el - want; diff < -want/5 || diff > want/5 {
		t.Fatalf("elapsed %v, want %v ±20%%", el, want)
	}
}

func TestUnlimited(t *testing.T) {
	l := New(0)
	start := time.Now()
	for range 10000 {
		_ = l.Wait(context.Background())
	}
	if time.Since(start) > time.Second {
		t.Fatal("unlimited limiter blocked")
	}
	var nilL *Limiter
	if err := nilL.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestWaitCancel(t *testing.T) {
	l := New(1)
	_ = l.Wait(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); err == nil {
		t.Fatal("expected cancellation error")
	}
}
