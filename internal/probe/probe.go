// Package probe performs single HTTP(S) GET probes and turns responses into
// findings. Redirects are never followed and no proxy is ever used.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Thailee2710/Quick-Web-Enum/internal/rate"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
)

// MaxBody is the maximum number of body bytes read per response.
const MaxBody = 1_000_000

// UserAgent is sent with every request: "qwe/<version>". The cli package
// sets it at start-up from its version ("qwe/1.0.0", manual builds
// "qwe/dev").
var UserAgent = "qwe/dev"

// Finding is the result of probing one URL.
type Finding struct {
	URL         string `json:"url"`
	Host        string `json:"host"`
	Status      int    `json:"status"` // 0 when the request failed
	Size        int    `json:"size"`
	ContentType string `json:"content_type"`
	Title       string `json:"title,omitempty"`
	Location    string `json:"location,omitempty"`
	Error       string `json:"error,omitempty"`
	Kind        string `json:"kind,omitempty"` // "base", "path" or "port" (open, no HTTP), set by callers
}

// OK reports whether an HTTP response was received.
func (f Finding) OK() bool { return f.Status != 0 }

// StatusText returns the status code, or "ERR" on error.
func (f Finding) StatusText() string {
	if f.Status == 0 {
		return "ERR"
	}
	return strconv.Itoa(f.Status)
}

// Detail returns the v2 "title-or-error" field; redirects get
// " -> <Location>" appended.
func (f Finding) Detail() string {
	if f.Status == 0 {
		return f.Error
	}
	d := f.Title
	if f.Location != "" {
		d = strings.TrimSpace(d + " -> " + f.Location)
	}
	return d
}

// TSV renders the v2 check line: status, size, content-type, url, detail.
func (f Finding) TSV() string {
	line := strings.Join([]string{
		f.StatusText(), strconv.Itoa(f.Size), clean(f.ContentType), f.URL, clean(f.Detail()),
	}, "\t")
	return strings.TrimRight(line, " \t\r\n")
}

// CSVRow renders the v2 CSV row: url,status,size,content_type,title_or_error.
func (f Finding) CSVRow() []string {
	st := ""
	if f.Status != 0 {
		st = strconv.Itoa(f.Status)
	}
	return []string{f.URL, st, strconv.Itoa(f.Size), f.ContentType, f.Detail()}
}

// Group returns the report group of the finding: 2xx, 3xx, 401, 403, 4xx,
// 5xx, other or err.
func (f Finding) Group() string {
	switch s := f.Status; {
	case s == 0:
		return "err"
	case s >= 200 && s < 300:
		return "2xx"
	case s >= 300 && s < 400:
		return "3xx"
	case s == 401:
		return "401"
	case s == 403:
		return "403"
	case s >= 400 && s < 500:
		return "4xx"
	case s >= 500 && s < 600:
		return "5xx"
	default:
		return "other"
	}
}

// Sanitize makes text received from a scanned site safe to print on a
// terminal and to store in TSV/CSV/JSON/HTML: invalid UTF-8 is dropped and
// every control character (C0 including tab/CR/LF, DEL, C1), every format
// character (unicode.Cf: bidi overrides/isolates U+202A-U+202E and
// U+2066-U+2069, marks U+200E/U+200F/U+061C, zero-width space U+200B, BOM
// U+FEFF …) and the line/paragraph separators U+2028/U+2029 become a space.
// U+200C/U+200D (ZWNJ/ZWJ) are kept: emoji sequences and Indic scripts need
// them. This blocks terminal escape sequences (ESC, BEL), Trojan-Source
// style reordering and invisible text.
func Sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || isFormat(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
}

// isFormat reports invisible format characters and line/paragraph
// separators, except ZWNJ (U+200C) and ZWJ (U+200D).
func isFormat(r rune) bool {
	if r == 0x200C || r == 0x200D {
		return false
	}
	return unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

func clean(s string) string { return Sanitize(s) }

// Options configures a Client.
type Options struct {
	Timeout     time.Duration
	Insecure    bool // skip TLS certificate verification
	Dialer      *scope.Dialer
	Limiter     *rate.Limiter
	Concurrency int // idle connections kept per host
}

// Client probes URLs.
type Client struct {
	hc  *http.Client
	lim *rate.Limiter
}

// New builds a Client. The transport never uses a proxy, never follows
// redirects and dials only through the scope-aware dialer.
func New(o Options) *Client {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 10
	}
	d := o.Dialer
	if d == nil {
		panic("probe.New: Dialer is required")
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: o.Insecure}, //nolint:gosec // opt-in via -insecure
		TLSHandshakeTimeout:   o.Timeout,
		ResponseHeaderTimeout: o.Timeout,
		MaxIdleConns:          o.Concurrency * 4,
		MaxIdleConnsPerHost:   o.Concurrency,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	return &Client{
		hc: &http.Client{
			Transport: tr,
			Timeout:   o.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		lim: o.Limiter,
	}
}

// CloseIdle closes idle keep-alive connections.
func (c *Client) CloseIdle() { c.hc.CloseIdleConnections() }

// Probe sends one GET request and returns the finding. It never returns an
// error: failures are reported in Finding.Error with Status 0.
func (c *Client) Probe(ctx context.Context, rawURL string) Finding {
	f := Finding{URL: rawURL}
	if u, err := url.Parse(rawURL); err == nil {
		f.Host = u.Host
	}
	if err := c.lim.Wait(ctx); err != nil {
		f.Error = errText(err)
		return f
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		f.Error = errText(err)
		return f
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := c.hc.Do(req)
	if err != nil {
		f.Error = errText(err)
		return f
	}
	defer resp.Body.Close()
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	f.Status = resp.StatusCode
	f.Size = len(body)
	f.ContentType = clean(resp.Header.Get("Content-Type"))
	f.Title = ExtractTitle(body) // sanitized
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		f.Location = clean(resp.Header.Get("Location"))
	}
	if rerr != nil && len(body) == 0 {
		// Headers arrived but the body failed (e.g. timeout); keep the status.
		f.Error = errText(rerr)
	}
	return f
}

func errText(err error) string {
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return clean(err.Error())
}

var (
	reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reSpace = regexp.MustCompile(`\s+`)
)

// ExtractTitle returns the collapsed text of the first <title> element
// within the first 50 kB of body, truncated to 200 characters.
func ExtractTitle(body []byte) string {
	if len(body) > 50_000 {
		body = body[:50_000]
	}
	text := strings.ToValidUTF8(string(body), "")
	m := reTitle.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	t := strings.TrimSpace(reSpace.ReplaceAllString(Sanitize(m[1]), " "))
	if utf8.RuneCountInString(t) > 200 {
		r := []rune(t)
		t = string(r[:200])
	}
	return t
}
