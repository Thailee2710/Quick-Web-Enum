// Package paths enumerates wordlist paths on a live base URL with
// soft-404 (wildcard) filtering.
package paths

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/target"
)

// DefaultStatuses are the interesting statuses of v2.
var DefaultStatuses = []int{200, 204, 301, 302, 307, 308, 401, 403}

// Options configures an enumeration.
type Options struct {
	Client      *probe.Client
	Concurrency int
	Statuses    map[int]bool
	OnDone      func()              // called after every word (progress)
	OnFinding   func(probe.Finding) // called for every kept finding
}

// Result of enumerating one base URL.
type Result struct {
	Base        string
	Findings    []probe.Finding // kept findings, in wordlist order
	Filtered    int             // findings dropped as soft-404
	Requests    int             // word requests completed
	Calibration []probe.Finding // soft-404 calibration responses
}

// Fingerprint describes a soft-404 response.
type Fingerprint struct {
	Status int
	Size   int
	Title  string
}

// Matches reports whether f looks like the fingerprint: same status, same
// title and size within ±5%.
func (fp Fingerprint) Matches(f probe.Finding) bool {
	if f.Status != fp.Status || f.Title != fp.Title {
		return false
	}
	a, b := f.Size, fp.Size
	if a == b {
		return true
	}
	hi := max(a, b)
	diff := a - b
	if diff < 0 {
		diff = -diff
	}
	return float64(diff) <= 0.05*float64(hi)
}

// LiveBase probes the candidate URLs of t in preference order and returns
// the first one that answers with any HTTP response ("live scheme first").
func LiveBase(ctx context.Context, c *probe.Client, t target.Target) (probe.Finding, bool) {
	f, failed, ok := FirstLive(ctx, c, target.ProbeURLs(t))
	if !ok && len(failed) > 0 {
		f = failed[len(failed)-1]
	}
	return f, ok
}

// FirstLive probes urls in order and returns the first finding with an HTTP
// response, plus the failed attempts made before it (or all of them).
func FirstLive(ctx context.Context, c *probe.Client, urls []string) (live probe.Finding, failed []probe.Finding, ok bool) {
	for _, u := range urls {
		f := c.Probe(ctx, u)
		if f.OK() {
			return f, failed, true
		}
		failed = append(failed, f)
		if ctx.Err() != nil {
			break
		}
	}
	return probe.Finding{}, failed, false
}

// Encode percent-encodes a word like Python's urllib.parse.quote with
// safe="/%:@" (the v2 behaviour).
func Encode(word string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(word); i++ {
		c := word[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '_', c == '.', c == '-', c == '~', c == '/', c == '%', c == ':', c == '@':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

// JoinURL appends an (already cleaned) word to a base URL.
func JoinURL(base, word string) string {
	return strings.TrimRight(base, "/") + "/" + Encode(word)
}

func randomWord() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Calibrate requests three random, non-existent paths and returns the
// fingerprints of the responses whose status is interesting.
func Calibrate(ctx context.Context, base string, o Options) ([]Fingerprint, []probe.Finding) {
	words := []string{
		"qwe-" + randomWord(),
		randomWord() + ".html",
		randomWord() + "/" + randomWord(),
	}
	var fps []Fingerprint
	var cal []probe.Finding
	for _, w := range words {
		f := o.Client.Probe(ctx, JoinURL(base, w))
		cal = append(cal, f)
		if f.OK() && o.Statuses[f.Status] {
			fps = append(fps, Fingerprint{Status: f.Status, Size: f.Size, Title: f.Title})
		}
	}
	return fps, cal
}

// Enumerate calibrates soft-404 detection then probes every word on base.
// words must already be cleaned (see wordlist.Clean). On cancellation the
// findings gathered so far are returned.
func Enumerate(ctx context.Context, base string, words []string, o Options) Result {
	res := Result{Base: base}
	if o.Statuses == nil {
		o.Statuses = map[int]bool{}
		for _, s := range DefaultStatuses {
			o.Statuses[s] = true
		}
	}
	fps, cal := Calibrate(ctx, base, o)
	res.Calibration = cal

	conc := o.Concurrency
	if conc <= 0 {
		conc = 10
	}
	if conc > len(words) {
		conc = len(words)
	}
	type slot struct {
		f    probe.Finding
		keep bool
	}
	slots := make([]slot, len(words))
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	jobs := make(chan int)
	for range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				f := o.Client.Probe(ctx, JoinURL(base, words[i]))
				if ctx.Err() != nil && !f.OK() {
					continue // interrupted, not a real result
				}
				f.Kind = "path"
				keep := false
				mu.Lock()
				res.Requests++
				if f.OK() && o.Statuses[f.Status] {
					if soft(fps, f) {
						res.Filtered++
					} else {
						keep = true
					}
				}
				slots[i] = slot{f: f, keep: keep}
				mu.Unlock()
				if keep && o.OnFinding != nil {
					o.OnFinding(f)
				}
				if o.OnDone != nil {
					o.OnDone()
				}
			}
		}()
	}
loop:
	for i := range words {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
	for _, s := range slots {
		if s.keep {
			res.Findings = append(res.Findings, s.f)
		}
	}
	return res
}

func soft(fps []Fingerprint, f probe.Finding) bool {
	for _, fp := range fps {
		if fp.Matches(f) {
			return true
		}
	}
	return false
}
