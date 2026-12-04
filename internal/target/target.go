// Package target parses user supplied targets (hosts, IPs, host:port, URLs),
// builds probe URLs and produces safe output file names.
package target

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Target is a normalised network target.
type Target struct {
	Raw    string
	Host   string // hostname or IP literal, without brackets
	Scheme string // "http", "https" or ""
	Port   int    // 0 when not given
	Path   string // always starts with "/"
}

// HostPort returns host:port (IPv6 bracketed) or just the host when no port
// was given.
func (t Target) HostPort() string {
	if t.Port == 0 {
		if strings.Contains(t.Host, ":") {
			return "[" + t.Host + "]"
		}
		return t.Host
	}
	return net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
}

// IsIP reports whether the host is an IP literal.
func (t Target) IsIP() bool { return net.ParseIP(t.Host) != nil }

// WithPort returns a copy of t with the given port.
func (t Target) WithPort(p int) Target {
	t.Port = p
	return t
}

// Parse normalises a host/IP/URL string. Accepted examples: example.com,
// 10.0.0.1:8080, [::1]:8080, ::1, https://example.com/admin.
func Parse(value string) (Target, error) {
	raw := strings.TrimSpace(value)
	if raw == "" {
		return Target{}, errors.New("empty target")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return Target{}, fmt.Errorf("invalid target %q: contains whitespace", value)
	}
	// Bare IPv6 literal such as ::1 or fe80::1 (without brackets/port).
	if ip := net.ParseIP(raw); ip != nil && strings.Contains(raw, ":") {
		return Target{Raw: raw, Host: ip.String(), Path: "/"}, nil
	}
	candidate := raw
	hasScheme := strings.Contains(raw, "://")
	if !hasScheme {
		candidate = "//" + raw
	}
	u, err := url.Parse(candidate)
	if err != nil {
		return Target{}, fmt.Errorf("invalid target %q", value)
	}
	scheme := strings.ToLower(u.Scheme)
	if hasScheme && scheme != "http" && scheme != "https" {
		return Target{}, fmt.Errorf("invalid target %q: unsupported scheme %q", value, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return Target{}, fmt.Errorf("invalid target %q: missing host", value)
	}
	if strings.ContainsAny(host, "/\\@") {
		return Target{}, fmt.Errorf("invalid target %q", value)
	}
	port := 0
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p < 1 || p > 65535 {
			return Target{}, fmt.Errorf("invalid port in target %q", value)
		}
		port = p
	} else if strings.HasSuffix(u.Host, ":") {
		return Target{}, fmt.Errorf("invalid port in target %q", value)
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return Target{Raw: raw, Host: host, Scheme: scheme, Port: port, Path: path}, nil
}

var (
	httpsPorts = map[int]bool{443: true, 8443: true}
	httpPorts  = map[int]bool{80: true, 8080: true, 8000: true, 3000: true, 5000: true, 9000: true}
)

// ProbeURLs builds the HTTP(S) URLs to probe for a target, in preference
// order, exactly like build_probe_urls in v2:
//   - explicit scheme: only that scheme;
//   - port 443/8443: https then http;
//   - port 80/8080/8000/3000/5000/9000: http then https;
//   - other explicit port: https then http;
//   - no port: http then https.
func ProbeURLs(t Target) []string {
	path := t.Path
	if path == "" {
		path = "/"
	}
	if t.Scheme != "" {
		return []string{FormatURL(t.Scheme, t.Host, t.Port, path)}
	}
	var schemes []string
	switch {
	case httpsPorts[t.Port]:
		schemes = []string{"https", "http"}
	case httpPorts[t.Port]:
		schemes = []string{"http", "https"}
	case t.Port != 0:
		schemes = []string{"https", "http"}
	default:
		schemes = []string{"http", "https"}
	}
	out := make([]string, 0, 2)
	for _, s := range schemes {
		out = append(out, FormatURL(s, t.Host, t.Port, path))
	}
	return out
}

// DefaultPort returns the default port for a scheme.
func DefaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// FormatURL builds scheme://host[:port]path, omitting default ports and
// bracketing IPv6 literals.
func FormatURL(scheme, host string, port int, path string) string {
	h := host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if port != 0 && port != DefaultPort(scheme) {
		h += ":" + strconv.Itoa(port)
	}
	return scheme + "://" + h + path
}

// ReadLines reads non-empty, non-comment lines from a text file.
func ReadLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// Collect gathers raw target strings from positional arguments and an
// optional list file. A positional argument naming an existing regular file
// is read as a target list too. Duplicates are removed, order is kept.
func Collect(args []string, listFile string) ([]string, error) {
	var raw []string
	for _, a := range args {
		if st, err := os.Stat(a); err == nil && st.Mode().IsRegular() {
			lines, err := ReadLines(a)
			if err != nil {
				return nil, err
			}
			raw = append(raw, lines...)
			continue
		}
		raw = append(raw, a)
	}
	if listFile != "" {
		lines, err := ReadLines(listFile)
		if err != nil {
			return nil, err
		}
		raw = append(raw, lines...)
	}
	seen := map[string]bool{}
	out := raw[:0:0]
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	return out, nil
}

// ParseAll parses raw targets, failing on the first invalid one.
func ParseAll(raw []string) ([]Target, error) {
	out := make([]Target, 0, len(raw))
	for _, r := range raw {
		t, err := Parse(r)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

var (
	reSepRun = regexp.MustCompile(`[\\/\s:]+`)
	reOdd    = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
)

// SafeOutputName makes a stable file name fragment from a URL/host, like
// safe_output_name in v2. The result never contains path separators or "..".
func SafeOutputName(value string) string {
	v := strings.ReplaceAll(strings.TrimSpace(value), "://", "_")
	v = reSepRun.ReplaceAllString(v, "_")
	v = reOdd.ReplaceAllString(v, "_")
	v = strings.Trim(v, "._-")
	for strings.Contains(v, "..") {
		v = strings.ReplaceAll(v, "..", ".")
	}
	if v == "" {
		return "target"
	}
	return v
}

// ParsePorts parses ports like "80,443,8000-8003" into a sorted, unique list.
func ParsePorts(value string) ([]int, error) {
	set := map[int]bool{}
	for _, chunk := range strings.Split(value, ",") {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		if a, b, ok := strings.Cut(chunk, "-"); ok {
			start, err1 := strconv.Atoi(strings.TrimSpace(a))
			end, err2 := strconv.Atoi(strings.TrimSpace(b))
			if err1 != nil || err2 != nil {
				return nil, fmt.Errorf("invalid port range: %s", chunk)
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range: %s", chunk)
			}
			if start < 1 || end > 65535 {
				return nil, fmt.Errorf("invalid port range: %s", chunk)
			}
			for p := start; p <= end; p++ {
				set[p] = true
			}
			continue
		}
		p, err := strconv.Atoi(chunk)
		if err != nil {
			return nil, fmt.Errorf("invalid port: %s", chunk)
		}
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port: %d", p)
		}
		set[p] = true
	}
	if len(set) == 0 {
		return nil, errors.New("no ports given")
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}
