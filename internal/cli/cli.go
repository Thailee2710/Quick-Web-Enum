// Package cli implements the qwe command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/rate"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
	"github.com/Thailee2710/Quick-Web-Enum/internal/target"
)

// Version is the qwe version. Release builds set it at link time from the
// git tag without its "v":
//
//	-ldflags "-X github.com/Thailee2710/Quick-Web-Enum/internal/cli.Version=1.0.0"
//
// Manual builds keep "dev".
var Version = "dev"

// VersionString returns the version printed by -version and doctor, used in
// reports and in the User-Agent: Version when it was set at link time,
// otherwise the module version of a "go install …@vX.Y.Z" build, otherwise
// "dev".
func VersionString() string {
	main := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		main = bi.Main.Version
	}
	return versionFrom(Version, main)
}

// versionFrom picks the version from the link-time value and the main
// module version recorded by the go command. Only a plain release tag
// (vX.Y.Z) is used; pseudo-versions, "+dirty" and "(devel)" stay "dev".
func versionFrom(linked, module string) string {
	if linked != "dev" && linked != "" {
		return linked
	}
	if v, ok := strings.CutPrefix(module, "v"); ok && isPlainSemver(v) {
		return v
	}
	return "dev"
}

// isPlainSemver reports whether v is MAJOR.MINOR.PATCH with decimal parts
// and nothing else.
func isPlainSemver(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

func init() {
	probe.UserAgent = "qwe/" + VersionString()
}

// Env carries the process environment so tests can inject streams, a fake
// resolver and a clock.
type Env struct {
	Stdout    io.Writer
	Stderr    io.Writer
	StderrTTY bool         // enable progress output
	Resolver  dns.Resolver // nil: system resolver
	Now       func() time.Time
}

// DefaultEnv uses the process streams and the system resolver.
func DefaultEnv() Env {
	return Env{Stdout: os.Stdout, Stderr: os.Stderr, StderrTTY: isTerminal(os.Stderr)}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

// Exit codes.
const (
	ExitOK          = 0
	ExitFail        = 1
	ExitUsage       = 2
	ExitInterrupted = 130
)

var commands = map[string]command{}

func init() {
	for _, c := range []command{cmdScan, cmdCheck, cmdResolve, cmdPorts, cmdPaths, cmdDoctor} {
		commands[c.name] = c
	}
}

type runFunc func(ctx context.Context, env Env, o *options, args []string) (int, error)

var runners map[string]runFunc

func init() {
	runners = map[string]runFunc{
		"scan": runScan, "check": runCheck, "resolve": runResolve,
		"ports": runPorts, "paths": runPaths, "doctor": runDoctor,
	}
}

const shortHelp = `qwe - quick web enumeration for authorized targets

Usage:
  qwe <target...> [flags]       scan: web ports -> HTTP(S) probe -> paths -> report
  qwe <command> [flags] <target...>

Commands:
  scan      full pipeline (default when no command is given)
  check     probe HTTP(S) availability
  resolve   resolve names and reverse DNS
  ports     TCP connect scan of explicit ports
  paths     probe wordlist paths, write CSV per target
  doctor    check the installation

Run 'qwe -h' for examples or 'qwe <command> -h' for command flags.
Only scan systems you own or are explicitly authorised to test.
`

func fullHelp() string {
	return shortHelp + `
Examples:
  qwe example.com
  qwe -profile full -scope scope.txt -l targets.txt
  qwe check example.com 10.0.0.1:8080 https://example.com/admin
  qwe check -l hosts.txt -format html,pdf -o out/
  qwe resolve example.com
  qwe ports -ports 80,443,8000-8010 example.com
  qwe paths -w words.txt -o out/ https://example.com
  qwe doctor -o /tmp/qwe-out
  qwe -version
`
}

// Run executes qwe with args (without the program name) and returns the
// process exit code. It never panics.
func Run(ctx context.Context, args []string, env Env) (code int) {
	if env.Stdout == nil {
		env.Stdout = io.Discard
	}
	if env.Stderr == nil {
		env.Stderr = io.Discard
	}
	if env.Resolver == nil {
		env.Resolver = dns.NewSystem()
	}
	if env.Now == nil {
		env.Now = time.Now
	}
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(env.Stderr, "qwe: error: internal error: %v\n", r)
			code = ExitFail
		}
	}()

	if len(args) == 0 {
		fmt.Fprint(env.Stdout, shortHelp)
		return ExitOK
	}
	switch args[0] {
	case "-h", "-help", "--help", "help":
		if len(args) > 1 && args[0] == "help" {
			if c, ok := commands[args[1]]; ok {
				var o options
				c.printHelp(env.Stdout, c.newFlagSet(&o))
				return ExitOK
			}
		}
		fmt.Fprint(env.Stdout, fullHelp())
		return ExitOK
	case "-version", "--version", "version":
		fmt.Fprintf(env.Stdout, "qwe %s %s/%s %s\n", VersionString(), runtime.GOOS, runtime.GOARCH, runtime.Version())
		return ExitOK
	}

	name := "scan"
	if _, ok := commands[args[0]]; ok {
		name = args[0]
		args = args[1:]
	} else if guess := typoOf(args[0]); guess != "" {
		// Checked before any flag parsing, DNS query or packet.
		fmt.Fprintf(env.Stderr, "qwe: error: unknown command %q (did you mean %q?)\n", args[0], guess)
		return ExitUsage
	}
	c := commands[name]
	var o options
	fs := c.newFlagSet(&o)
	pos, err := parseInterspersed(fs, args)
	if errors.Is(err, flag.ErrHelp) {
		c.printHelp(env.Stdout, fs)
		return ExitOK
	}
	if err != nil {
		fmt.Fprintf(env.Stderr, "qwe: error: %v (see 'qwe %s -h')\n", err, name)
		return ExitUsage
	}
	code, err = runners[name](ctx, env, &o, pos)
	if err != nil {
		fmt.Fprintf(env.Stderr, "qwe: error: %v\n", oneLine(err.Error()))
		if isUsage(err) {
			return ExitUsage
		}
		if code == ExitOK {
			code = ExitFail
		}
	}
	return code
}

// commandOrder lists command names in the order typo suggestions prefer.
var commandOrder = []string{"check", "resolve", "ports", "paths", "scan", "doctor"}

// typoOf returns the command word looks like a misspelling of, or "". A
// word is only a candidate when it cannot be a target: no '.', ':' or '/',
// not an IP literal, not a flag and not an existing file. It must then be
// within edit distance 2 of a command name; other bare labels (intranet
// host names such as "frobnicate") stay scan targets.
func typoOf(word string) string {
	if word == "" || strings.HasPrefix(word, "-") || strings.ContainsAny(word, ".:/") || net.ParseIP(word) != nil {
		return ""
	}
	if _, err := os.Stat(word); err == nil {
		return ""
	}
	w := strings.ToLower(word)
	best, bestD := "", 3
	for _, c := range commandOrder {
		if d := editDistance(w, c); d < bestD {
			best, bestD = c, d
		}
	}
	return best
}

// editDistance is the Levenshtein distance between a and b (bytes).
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// rt is the per-run network runtime shared by all phases.
type rt struct {
	scope    *scope.Scope
	resolver dns.Resolver
	limiter  *rate.Limiter
	dialer   *scope.Dialer
	client   *probe.Client
	con      *console
}

func newRuntime(env Env, o *options) (*rt, error) {
	if err := o.validateNet(); err != nil {
		return nil, err
	}
	var sc *scope.Scope
	if o.scope != "" {
		s, err := scope.Load(o.scope)
		if err != nil {
			return nil, usagef("scope: %v", err)
		}
		sc = s
	}
	res := dns.NewCache(env.Resolver)
	timeout := o.timeout.d
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	r := &rt{
		scope:    sc,
		resolver: res,
		limiter:  rate.New(o.rate),
		dialer:   &scope.Dialer{Scope: sc, Resolver: res, Timeout: timeout},
		con:      &console{stdout: env.Stdout, stderr: env.Stderr, tty: env.StderrTTY, silent: o.silent},
	}
	r.client = probe.New(probe.Options{
		Timeout: timeout, Insecure: o.insecure, Dialer: r.dialer, Limiter: r.limiter, Concurrency: o.conc,
	})
	return r, nil
}

// targets collects and parses positional targets plus -l, failing with a
// usage error when none are given or one is invalid.
func targets(o *options, args []string) ([]target.Target, error) {
	raw, err := target.Collect(args, o.list)
	if err != nil {
		return nil, usagef("%v", err)
	}
	if len(raw) == 0 {
		return nil, usagef("at least one target or -l <file> is required")
	}
	ts, err := target.ParseAll(raw)
	if err != nil {
		return nil, usagef("%v", err)
	}
	return ts, nil
}

// inScope drops targets outside -scope (with a warning) before any packet is
// sent. Names that do not match a domain entry are resolved and must have an
// address inside an IP/CIDR entry.
func (r *rt) inScope(ctx context.Context, ts []target.Target) (kept []target.Target, skipped int) {
	if r.scope == nil {
		return ts, 0
	}
	for _, t := range ts {
		if err := r.checkScope(ctx, t); err != nil {
			r.con.Warn("%s: %v, skipped", t.Raw, scopeErr(err))
			skipped++
			continue
		}
		kept = append(kept, t)
	}
	return kept, skipped
}

// checkScope resolves t under -scope. Internal addresses dropped from an
// in-scope name are reported; the target is kept for its other addresses.
func (r *rt) checkScope(ctx context.Context, t target.Target) error {
	_, dropped, err := r.scope.ResolveDetail(ctx, r.resolver, t.Host)
	if err != nil {
		return err
	}
	for _, ip := range dropped {
		r.con.Warn("%s: ignoring %s address %s (domain entries do not cover internal addresses; list the IP/CIDR in -scope to allow it)",
			t.Raw, scope.InternalKind(ip), ip)
	}
	return nil
}

func scopeErr(err error) string {
	var ie *scope.InternalError
	if errors.As(err, &ie) {
		return fmt.Sprintf("out of scope (name is in scope but resolves to %s address %s; domain entries do not cover internal addresses, list the IP/CIDR in -scope to allow it)",
			ie.Kind, ie.IP)
	}
	if errors.Is(err, scope.ErrOutOfScope) {
		return "out of scope"
	}
	return oneLine(err.Error())
}
