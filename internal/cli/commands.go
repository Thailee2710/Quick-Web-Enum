package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/paths"
	"github.com/Thailee2710/Quick-Web-Enum/internal/ports"
	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/report"
	"github.com/Thailee2710/Quick-Web-Enum/internal/target"
	"github.com/Thailee2710/Quick-Web-Enum/internal/wordlist"
)

const netFlags = fTargets | fNet | fOutput

var cmdCheck = command{
	name:    "check",
	summary: "Probe HTTP(S) availability of targets (redirects are reported, not followed).\nOutput: status<TAB>size<TAB>content-type<TAB>url<TAB>title-or-error",
	usage:   "qwe check [flags] <target...>",
	examples: []string{
		"qwe check example.com 10.0.0.1:8080 https://example.com/admin",
		"qwe check -l targets.txt -insecure -json",
		"qwe check -scope scope.txt -rate 10 '[::1]:8080'",
	},
	flags:   netFlags | fTimeout | fInsecure,
	timeout: 5 * time.Second,
}

var cmdResolve = command{
	name:    "resolve",
	summary: "Resolve host names and reverse DNS. Output: host<TAB>address<TAB>ptr\nFailures go to stderr as ERR<TAB>host<TAB>error and exit with code 1.",
	usage:   "qwe resolve [flags] <target...>",
	examples: []string{
		"qwe resolve example.com 8.8.8.8",
		"qwe resolve -l hosts.txt -json",
	},
	flags:   fTargets | fOutput | fTimeout,
	timeout: 5 * time.Second,
}

var cmdPorts = command{
	name:    "ports",
	summary: "TCP connect scan of an explicit port list. Output: host:port per open port,\nor host<TAB>no open ports in requested set.",
	usage:   "qwe ports [flags] <target...>",
	examples: []string{
		"qwe ports -ports 80,443,8000-8010 -timeout 1 example.com",
		"qwe ports -l hosts.txt -c 50 -rate 100",
	},
	flags:   netFlags | fTimeout | fPorts,
	timeout: 2 * time.Second,
	ports:   joinPorts(ports.Full),
}

var cmdPaths = command{
	name: "paths",
	summary: "Probe wordlist paths on the live scheme of each target, with soft-404 filtering.\n" +
		"Writes <out>/<target>.csv and <out>/summary.csv; prints target<TAB>N findings<TAB>csv path.",
	usage: "qwe paths [flags] <target...>",
	examples: []string{
		"qwe paths example.com",
		"qwe paths -w words.txt -o out/endpoints https://example.com:8443",
		"qwe paths -profile full -statuses 200,401,403 -rate 20 example.com",
	},
	flags:   netFlags | fTimeout | fInsecure | fWordlist | fOut | fStatuses | fProfile,
	timeout: 5 * time.Second,
	out:     filepath.Join("output", "endpoints"),
}

// orderedPrinter prints results in input order as soon as they are ready.
type orderedPrinter struct {
	mu    sync.Mutex
	next  int
	ready map[int][]string
	out   func(string)
}

func (p *orderedPrinter) put(i int, lines []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ready[i] = lines
	for {
		ls, ok := p.ready[p.next]
		if !ok {
			return
		}
		for _, l := range ls {
			p.out(l)
		}
		delete(p.ready, p.next)
		p.next++
	}
}

func jsonLine(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func runCheck(ctx context.Context, env Env, o *options, args []string) (int, error) {
	ts, err := targets(o, args)
	if err != nil {
		return ExitUsage, err
	}
	r, err := newRuntime(env, o)
	if err != nil {
		return ExitUsage, err
	}
	ts, _ = r.inScope(ctx, ts)
	type job struct {
		i   int
		url string
	}
	var jobs []job
	var groups [][]int // per target: job indexes
	for _, t := range ts {
		var g []int
		for _, u := range target.ProbeURLs(t) {
			g = append(g, len(jobs))
			jobs = append(jobs, job{i: len(jobs), url: u})
		}
		groups = append(groups, g)
	}
	results := make([]probe.Finding, len(jobs))
	remaining := make([]int, len(groups))
	owner := make([]int, len(jobs))
	for gi, g := range groups {
		remaining[gi] = len(g)
		for _, j := range g {
			owner[j] = gi
		}
	}
	pr := &orderedPrinter{ready: map[int][]string{}, out: r.con.Out}
	var mu sync.Mutex
	prog := r.con.Phase("check", len(jobs))
	work := make(chan job)
	var wg sync.WaitGroup
	for range min(o.conc, max(len(jobs), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range work {
				f := r.client.Probe(ctx, j.url)
				prog.Inc()
				mu.Lock()
				results[j.i] = f
				gi := owner[j.i]
				remaining[gi]--
				done := remaining[gi] == 0
				mu.Unlock()
				if done {
					var lines []string
					for _, k := range groups[gi] {
						if o.json {
							lines = append(lines, jsonLine(results[k]))
						} else {
							lines = append(lines, results[k].TSV())
						}
					}
					pr.put(gi, lines)
				}
			}
		}()
	}
loop:
	for _, j := range jobs {
		select {
		case work <- j:
		case <-ctx.Done():
			break loop
		}
	}
	close(work)
	wg.Wait()
	prog.End()
	if ctx.Err() != nil {
		return ExitInterrupted, nil
	}
	return ExitOK, nil
}

func runResolve(ctx context.Context, env Env, o *options, args []string) (int, error) {
	ts, err := targets(o, args)
	if err != nil {
		return ExitUsage, err
	}
	con := &console{stdout: env.Stdout, stderr: env.Stderr, silent: o.silent}
	timeout := o.timeout.d
	failed := false
	seen := map[string]bool{}
	for _, t := range ts {
		host := t.Host
		if seen[host] {
			continue
		}
		seen[host] = true
		lctx, cancel := context.WithTimeout(ctx, timeout)
		ips, err := env.Resolver.LookupIP(lctx, host)
		if err != nil {
			cancel()
			con.Err("ERR\t" + host + "\t" + oneLine(err.Error()))
			failed = true
			if ctx.Err() != nil {
				return ExitInterrupted, nil
			}
			continue
		}
		for _, ip := range ips {
			ptr := ""
			if names, err := env.Resolver.LookupAddr(lctx, ip.String()); err == nil && len(names) > 0 {
				ptr = strings.TrimSuffix(names[0], ".")
			}
			if o.json {
				con.Out(jsonLine(map[string]string{"host": host, "address": ip.String(), "ptr": ptr}))
			} else {
				con.Out(strings.TrimRight(host+"\t"+ip.String()+"\t"+ptr, " \t"))
			}
		}
		cancel()
	}
	if failed {
		return ExitFail, nil
	}
	return ExitOK, nil
}

func runPorts(ctx context.Context, env Env, o *options, args []string) (int, error) {
	ps, err := target.ParsePorts(o.ports)
	if err != nil {
		return ExitUsage, usagef("%v", err)
	}
	ts, err := targets(o, args)
	if err != nil {
		return ExitUsage, err
	}
	r, err := newRuntime(env, o)
	if err != nil {
		return ExitUsage, err
	}
	ts, _ = r.inScope(ctx, ts)
	prog := r.con.Phase("ports", len(ts)*len(ps))
	defer prog.End()
	seen := map[string]bool{}
	for _, t := range ts {
		if seen[t.Host] {
			continue
		}
		seen[t.Host] = true
		open := ports.Scan(ctx, t.Host, ps, ports.Options{
			Dialer: r.dialer, Limiter: r.limiter, Concurrency: o.conc, OnDone: prog.Inc,
		})
		if ctx.Err() != nil {
			return ExitInterrupted, nil
		}
		if len(open) == 0 {
			if o.json {
				r.con.Out(jsonLine(map[string]any{"host": t.Host, "open": []int{}}))
			} else {
				r.con.Out(t.Host + "\tno open ports in requested set")
			}
			continue
		}
		for _, p := range open {
			if o.json {
				r.con.Out(jsonLine(map[string]any{"host": t.Host, "port": p}))
			} else {
				r.con.Out(net.JoinHostPort(t.Host, strconv.Itoa(p)))
			}
		}
	}
	return ExitOK, nil
}

// loadWords returns the cleaned wordlist selected by -w / -profile.
func loadWords(o *options) ([]string, string, error) {
	if o.wordlist != "" {
		lines, err := wordlist.Load(o.wordlist)
		if err != nil {
			return nil, "", usagef("wordlist: %v", err)
		}
		w := wordlist.Clean(lines)
		if len(w) == 0 {
			return nil, "", usagef("wordlist %s has no usable entries", o.wordlist)
		}
		return w, o.wordlist, nil
	}
	name := wordlist.Small
	switch o.profile {
	case "", "quick":
	case "full":
		name = wordlist.Common
	default:
		return nil, "", usagef("unknown -profile %q (want quick or full)", o.profile)
	}
	lines, err := wordlist.Embedded(name)
	if err != nil {
		return nil, "", err
	}
	return wordlist.Clean(lines), "embedded:" + name, nil
}

// nameSet hands out output file names that never collide with each other or
// with reserved names, comparing case-insensitively (macOS, Windows).
type nameSet map[string]bool

func newNameSet(reserved ...string) nameSet {
	s := nameSet{}
	for _, r := range reserved {
		s[strings.ToLower(r)] = true
	}
	return s
}

// unique returns base+ext, or base-2+ext, base-3+ext... when taken.
func (s nameSet) unique(base, ext string) string {
	name := base + ext
	for n := 2; s[strings.ToLower(name)]; n++ {
		name = base + "-" + strconv.Itoa(n) + ext
	}
	s[strings.ToLower(name)] = true
	return name
}

func runPaths(ctx context.Context, env Env, o *options, args []string) (int, error) {
	statuses, err := parseStatuses(o.statuses)
	if err != nil {
		return ExitUsage, err
	}
	words, _, err := loadWords(o)
	if err != nil {
		return ExitUsage, err
	}
	ts, err := targets(o, args)
	if err != nil {
		return ExitUsage, err
	}
	r, err := newRuntime(env, o)
	if err != nil {
		return ExitUsage, err
	}
	if err := report.MkdirAll(o.out); err != nil {
		return ExitFail, fmt.Errorf("output dir: %v", err)
	}
	ts, _ = r.inScope(ctx, ts)

	var all []probe.Finding
	names := newNameSet("summary.csv")
	prog := r.con.Phase("paths", len(ts)*len(words))
	defer prog.End()
	for _, t := range ts {
		var res paths.Result
		if base, ok := paths.LiveBase(ctx, r.client, t); ok {
			res = paths.Enumerate(ctx, base.URL, words, paths.Options{
				Client: r.client, Concurrency: o.conc, Statuses: statuses, OnDone: prog.Inc,
			})
		}
		all = append(all, res.Findings...)
		name := names.unique(target.SafeOutputName(t.Raw), ".csv")
		outPath, err := report.SafeJoin(o.out, name)
		if err != nil {
			return ExitFail, err
		}
		if err := report.WriteCSV(outPath, res.Findings); err != nil {
			return ExitFail, err
		}
		if o.json {
			r.con.Out(jsonLine(map[string]any{
				"target": t.Raw, "base": res.Base, "findings": len(res.Findings),
				"soft404_filtered": res.Filtered, "csv": outPath,
			}))
		} else {
			r.con.Out(fmt.Sprintf("%s\t%d findings\t%s", t.Raw, len(res.Findings), outPath))
		}
		if res.Filtered > 0 {
			r.con.Info("%s: %d soft-404 responses filtered", t.Raw, res.Filtered)
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err := report.WriteCSV(filepath.Join(o.out, "summary.csv"), all); err != nil {
		return ExitFail, err
	}
	if ctx.Err() != nil {
		return ExitInterrupted, nil
	}
	return ExitOK, nil
}
