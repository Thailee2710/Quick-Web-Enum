package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/report"
)

// usageError marks invalid user input; it maps to exit code 2.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func usagef(format string, a ...any) error { return usageError{fmt.Sprintf(format, a...)} }

func isUsage(err error) bool {
	var u usageError
	return errors.As(err, &u)
}

// durationFlag accepts Go durations ("500ms", "2s") or plain seconds ("0.5").
type durationFlag struct{ d time.Duration }

func (f *durationFlag) String() string {
	if f == nil {
		return ""
	}
	return f.d.String()
}

func (f *durationFlag) Set(s string) error {
	s = strings.TrimSpace(s)
	if v, err := strconv.ParseFloat(s, 64); err == nil {
		if v <= 0 {
			return errors.New("must be > 0")
		}
		f.d = time.Duration(v * float64(time.Second))
		return nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return errors.New("want seconds (e.g. 5 or 0.5) or a duration (e.g. 500ms)")
	}
	if d <= 0 {
		return errors.New("must be > 0")
	}
	f.d = d
	return nil
}

// formatFlag is -format: a comma separated list of output formats. set
// tells "-format not given" (1.0.1 outputs) from an explicit list.
type formatFlag struct {
	set bool
	f   report.Formats
}

func (x *formatFlag) String() string {
	if x == nil || !x.set {
		return ""
	}
	return x.f.String()
}

func (x *formatFlag) Set(s string) error {
	f, err := report.ParseFormats(s)
	if err != nil {
		return err
	}
	x.f, x.set = f, true
	return nil
}

// options holds every flag; each command registers the subset it uses.
type options struct {
	format   formatFlag
	list     string
	timeout  durationFlag
	insecure bool
	ports    string
	wordlist string
	out      string
	statuses string
	conc     int
	rate     float64
	scope    string
	profile  string
	json     bool
	silent   bool
}

type flagSet uint

const (
	fTargets flagSet = 1 << iota
	fTimeout
	fInsecure
	fPorts
	fWordlist
	fOut
	fStatuses
	fNet // -c -rate -scope
	fProfile
	fOutput // -json -silent
	fFormat // -format
)

// formatHelp is the -format usage line; the command adds what is written
// without it.
const formatHelp = "write the result files in this comma separated `list` into -o: csv, json, html, pdf, txt (summary.txt)"

type command struct {
	name      string
	summary   string
	usage     string
	examples  []string
	flags     flagSet
	timeout   time.Duration
	out       string
	outHelp   string // describes a computed -o default (c.out is then "")
	noFormat  string // what the command writes when -format is not given
	ports     string
	portsHelp string // describes a computed -ports default (c.ports is then "")
}

// scopeHelp explains the -scope rules in every command that accepts it.
const scopeHelp = `
Scope (-scope file, one entry per line, # comments):
  example.com      exactly this name
  *.example.com    any subdomain (not the apex)
  10.0.0.5, ::1    this address
  10.0.0.0/8       this network
  A name matching a domain entry may not reach loopback, link-local
  (incl. 169.254.169.254), private (RFC 1918, fc00::/7), unspecified,
  0.0.0.0/8, CGNAT 100.64.0.0/10 (incl. 100.100.100.200), 198.18.0.0/15,
  site-local fec0::/10, NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4
  2002::/16 or IPv4-compatible ::a.b.c.d addresses unless that IP/CIDR is
  listed too; qwe warns and skips them.
  Targets outside the scope are skipped before any packet is sent.
`

func (c command) newFlagSet(o *options) *flag.FlagSet {
	fs := flag.NewFlagSet("qwe "+c.name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	if c.flags&fTargets != 0 {
		fs.StringVar(&o.list, "l", "", "read targets from `file` (one per line, # comments)")
		fs.StringVar(&o.list, "f", "", "alias of -l (v2 compatibility)")
	}
	if c.flags&fTimeout != 0 {
		o.timeout.d = c.timeout
		fs.Var(&o.timeout, "timeout", "per request/connection timeout (seconds or duration)")
	}
	if c.flags&fInsecure != 0 {
		fs.BoolVar(&o.insecure, "insecure", false, "skip TLS certificate verification")
	}
	if c.flags&fPorts != 0 {
		usage := "ports/ranges, e.g. 80,443,8000-8010"
		if c.portsHelp != "" {
			usage += " (default " + c.portsHelp + ")"
		}
		fs.StringVar(&o.ports, "ports", c.ports, usage)
	}
	if c.flags&fWordlist != 0 {
		fs.StringVar(&o.wordlist, "w", "", "path wordlist `file` (default: embedded small, or common with -profile full)")
	}
	if c.flags&fOut != 0 {
		usage := "output `dir`"
		if c.outHelp != "" {
			usage += " (default " + c.outHelp + ")"
		}
		fs.StringVar(&o.out, "o", c.out, usage)
	}
	if c.flags&fFormat != 0 {
		fs.Var(&o.format, "format", formatHelp+"; without -format: "+c.noFormat)
	}
	if c.flags&fStatuses != 0 {
		fs.StringVar(&o.statuses, "statuses", "200,204,301,302,307,308,401,403", "interesting HTTP statuses")
	}
	if c.flags&fNet != 0 {
		fs.IntVar(&o.conc, "c", 30, "concurrent requests")
		fs.Float64Var(&o.rate, "rate", 50, "global requests per second (0 = unlimited)")
		fs.StringVar(&o.scope, "scope", "", "scope `file`: domain, *.domain, IP, CIDR per line (rules below); others are skipped")
	}
	if c.flags&fProfile != 0 {
		fs.StringVar(&o.profile, "profile", "quick", "scan profile: quick or full")
	}
	if c.flags&fOutput != 0 {
		fs.BoolVar(&o.json, "json", false, "print JSON lines on stdout instead of TSV")
		fs.BoolVar(&o.silent, "silent", false, "no progress, warnings or summary on stderr")
	}
	return fs
}

func (c command) printHelp(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, "%s\n\nUsage:\n  %s\n\nFlags:\n", c.summary, c.usage)
	fs.SetOutput(w)
	fs.VisitAll(func(f *flag.Flag) {
		if f.Name == "f" {
			return
		}
		name, usage := flag.UnquoteUsage(f)
		line := "  -" + f.Name
		if name != "" {
			line += " " + name
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" && f.DefValue != "0s" {
			def = " (default " + f.DefValue + ")"
		}
		fmt.Fprintf(w, "%-24s %s%s\n", line, usage, def)
	})
	fs.SetOutput(io.Discard)
	if c.flags&fNet != 0 {
		fmt.Fprint(w, scopeHelp)
	}
	if len(c.examples) > 0 {
		fmt.Fprintf(w, "\nExamples:\n")
		for _, e := range c.examples {
			fmt.Fprintf(w, "  %s\n", e)
		}
	}
}

// parseInterspersed parses flags that may appear before or after positional
// arguments (qwe paths example.com -w words.txt).
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		// flag stops at "--": everything after it is positional.
		if n := len(args) - len(rest); n > 0 && args[n-1] == "--" {
			return append(pos, rest...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func (o *options) validateNet() error {
	if o.conc < 1 || o.conc > 10000 {
		return usagef("-c must be between 1 and 10000")
	}
	if o.rate < 0 {
		return usagef("-rate must be >= 0")
	}
	return nil
}

func parseStatuses(s string) (map[int]bool, error) {
	m := map[int]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 100 || n > 999 {
			return nil, usagef("invalid status %q in -statuses", part)
		}
		m[n] = true
	}
	if len(m) == 0 {
		return nil, usagef("-statuses is empty")
	}
	return m, nil
}
