package cli

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/paths"
	"github.com/Thailee2710/Quick-Web-Enum/internal/ports"
	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/report"
	"github.com/Thailee2710/Quick-Web-Enum/internal/target"
)

var cmdScan = command{
	name: "scan",
	summary: "Full pipeline: check web ports (profile) -> probe HTTP(S) on open ports ->\n" +
		"enumerate paths on live base URLs -> write report.html, findings.json,\n" +
		"findings.csv and summary.txt. 'qwe <target...>' is the same as 'qwe scan <target...>'.",
	usage: "qwe [scan] [flags] <target...>",
	examples: []string{
		"qwe example.com",
		"qwe -profile full -o results/ example.com 10.0.0.5",
		"qwe -scope scope.txt -l targets.txt -rate 20 -c 10",
		"qwe -json -silent https://example.com:8443 > findings.jsonl",
	},
	flags:     netFlags | fTimeout | fInsecure | fPorts | fWordlist | fOut | fStatuses | fProfile | fFormat,
	timeout:   5 * time.Second,
	outHelp:   defaultOutHelp,
	noFormat:  "report.html, findings.json, findings.csv and summary.txt",
	portsHelp: "from -profile: quick " + joinPorts(ports.Quick) + "; full " + joinPorts(ports.Full),
}

// joinPorts renders a port list as "80,443,...".
func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

type hostPort struct {
	t    target.Target
	port int
}

func (hp hostPort) key() string { return net.JoinHostPort(hp.t.Host, strconv.Itoa(hp.port)) }

// service is one web service candidate: a host:port plus base path, with
// the de-duplicated candidate URLs of every target that maps to it.
type service struct {
	pair int // index into the host:port list
	host string
	urls []string
}

// plan merges equivalent targets into unique host:port pairs (one TCP
// check each) and services (one probe each).
func plan(live []target.Target, profilePorts []int) ([]hostPort, []*service) {
	var pairs []hostPort
	pairIdx := map[string]int{}
	var services []*service
	svcIdx := map[string]*service{}
	add := func(t target.Target, p int) {
		hp := hostPort{t, p}
		i, ok := pairIdx[hp.key()]
		if !ok {
			i = len(pairs)
			pairIdx[hp.key()] = i
			pairs = append(pairs, hp)
		}
		sk := hp.key() + t.Path
		s := svcIdx[sk]
		if s == nil {
			s = &service{pair: i, host: t.Host}
			svcIdx[sk] = s
			services = append(services, s)
		}
		for _, u := range target.ProbeURLs(t.WithPort(p)) {
			if !slices.Contains(s.urls, u) {
				s.urls = append(s.urls, u)
			}
		}
	}
	for _, t := range live {
		switch {
		case t.Port != 0:
			add(t, t.Port)
		case t.Scheme != "":
			add(t, target.DefaultPort(t.Scheme))
		default:
			for _, p := range profilePorts {
				add(t, p)
			}
		}
	}
	return pairs, services
}

// plainHTTPOnTLS is the net/http error text for a TLS handshake answered
// with a plain HTTP response.
const plainHTTPOnTLS = "server gave HTTP response to HTTPS client"

// noHTTPFinding reports an open port on which no candidate URL gave a usable
// HTTP response, e.g. "open port, no HTTP response: https timeout; http
// connection refused". When the https probe was answered with plain HTTP
// the label says so (QA-G1-R1-01): "open port, plain HTTP on TLS probe
// (https: server answered with HTTP; http: timeout)".
func noHTTPFinding(failed []probe.Finding) probe.Finding {
	var reasons, plainReasons []string
	plain := false
	for _, f := range failed {
		scheme, _, _ := strings.Cut(f.URL, "://")
		reasons = append(reasons, scheme+" "+f.Error)
		reason := f.Error
		if scheme == "https" && strings.Contains(f.Error, plainHTTPOnTLS) {
			plain = true
			reason = "server answered with HTTP"
		}
		plainReasons = append(plainReasons, scheme+": "+reason)
	}
	label := "open port, no HTTP response: " + strings.Join(reasons, "; ")
	if plain {
		label = report.PlainHTTPOnTLSLabel + " (" + strings.Join(plainReasons, "; ") + ")"
	}
	return probe.Finding{
		URL:   failed[0].URL,
		Host:  failed[0].Host,
		Kind:  "port",
		Error: label,
	}
}

func runScan(ctx context.Context, env Env, o *options, args []string) (int, error) {
	started := env.Now()
	statuses, err := parseStatuses(o.statuses)
	if err != nil {
		return ExitUsage, err
	}
	words, _, err := loadWords(o)
	if err != nil {
		return ExitUsage, err
	}
	profilePorts := ports.Quick
	if o.profile == "full" {
		profilePorts = ports.Full
	}
	if o.ports != "" {
		ps, err := target.ParsePorts(o.ports)
		if err != nil {
			return ExitUsage, usagef("%v", err)
		}
		profilePorts = ps
	}
	ts, err := targets(o, args)
	if err != nil {
		return ExitUsage, err
	}
	r, err := newRuntime(env, o)
	if err != nil {
		return ExitUsage, err
	}
	outDir := outDir(o, started)

	sum := report.Summary{Version: VersionString(), Started: started, Targets: len(ts)}
	var findings []probe.Finding
	var fmu sync.Mutex
	emit := func(f probe.Finding) {
		fmu.Lock()
		findings = append(findings, f)
		fmu.Unlock()
		if o.json {
			r.con.Out(jsonLine(f))
		} else {
			r.con.Out(f.TSV())
		}
	}

	// Phase 0: scope and resolution. Nothing is sent to a target that fails.
	var live []target.Target
	for _, t := range ts {
		if err := r.checkScope(ctx, t); err != nil {
			if ctx.Err() != nil {
				break
			}
			r.con.Warn("%s: %s, skipped", t.Raw, scopeErr(err))
			sum.Skipped++
			continue
		}
		live = append(live, t)
	}

	// Phase 1: web ports. Equivalent targets are merged: one TCP check per
	// host:port, and one service per host:port+path whose candidate URLs
	// are the union of the targets' probe URLs, so "127.0.0.1:8080" and
	// "http://127.0.0.1:8080/" are probed, listed and enumerated once.
	pairs, services := plan(live, profilePorts)
	open := make([]bool, len(pairs))
	prog := r.con.Phase("ports", len(pairs))
	parallelEach(ctx, len(pairs), o.conc, func(i int) {
		open[i] = ports.Check(ctx, pairs[i].t.Host, pairs[i].port, ports.Options{Dialer: r.dialer, Limiter: r.limiter})
		prog.Inc()
	})
	prog.End()
	sum.Requests += len(pairs)
	for i, ok := range open {
		if ok {
			sum.OpenPorts = append(sum.OpenPorts, pairs[i].key())
		}
	}
	var openSvcs []*service
	for _, s := range services {
		if open[s.pair] {
			openSvcs = append(openSvcs, s)
		}
	}

	// Phase 2: HTTP(S) probe, live scheme first. An open port that answers
	// no candidate URL is reported with the reasons (QA-G1-05).
	bases := make([]*probe.Finding, len(openSvcs))
	attempts := make([]int, len(openSvcs))
	// Open ports without a usable HTTP response are counted apart from
	// ports whose TLS probe got plain HTTP (QA-G1-R2-01).
	noHTTP := make([]bool, len(openSvcs))
	plainTLS := make([]bool, len(openSvcs))
	prog = r.con.Phase("probe", len(openSvcs))
	parallelEach(ctx, len(openSvcs), o.conc, func(i int) {
		f, failed, ok := paths.FirstLive(ctx, r.client, openSvcs[i].urls)
		attempts[i] = len(failed)
		switch {
		case ok:
			attempts[i]++
			f.Kind = "base"
			bases[i] = &f
			emit(f)
		case ctx.Err() == nil && len(failed) > 0:
			nf := noHTTPFinding(failed)
			if report.IsPlainHTTPOnTLS(nf) {
				plainTLS[i] = true
			} else {
				noHTTP[i] = true
			}
			emit(nf)
		}
		prog.Inc()
	})
	prog.End()
	hosts := map[string]bool{}
	var baseURLs []string
	seenBase := map[string]bool{}
	for i, b := range bases {
		sum.Requests += attempts[i]
		if noHTTP[i] {
			sum.NoHTTP++
		}
		if plainTLS[i] {
			sum.PlainTLS++
		}
		if b == nil || seenBase[b.URL] {
			continue
		}
		seenBase[b.URL] = true
		baseURLs = append(baseURLs, b.URL)
		hosts[openSvcs[i].host] = true
	}
	sum.LiveHosts = len(hosts)
	sum.LiveURLs = baseURLs

	// Phase 3: paths on every live base URL.
	prog = r.con.Phase("paths", len(baseURLs)*len(words))
	for _, b := range baseURLs {
		if ctx.Err() != nil {
			break
		}
		res := paths.Enumerate(ctx, b, words, paths.Options{
			Client: r.client, Concurrency: o.conc, Statuses: statuses,
			OnDone: prog.Inc, OnFinding: emit,
		})
		sum.Filtered += res.Filtered
		sum.Requests += res.Requests + len(res.Calibration)
	}
	prog.End()
	r.client.CloseIdle()

	// Reports are written even when interrupted.
	sum.Interrupted = ctx.Err() != nil
	sum.Duration = env.Now().Sub(started)
	fmu.Lock()
	all := append([]probe.Finding(nil), findings...)
	fmu.Unlock()
	sum.Paths = report.CountPaths(all)
	d := report.Data{Summary: sum, Findings: all}
	var reportPath string
	var werr error
	if o.format.set {
		var pdfErr error
		reportPath, pdfErr, werr = report.WriteScan(outDir, d, o.format.f, warner(r.con))
		warnPDF(r.con, pdfErr)
	} else {
		reportPath, werr = report.WriteAll(outDir, d) // 1.0.1 output
	}
	sum.Report = reportPath
	r.con.Block("\n" + report.SummaryText(sum))
	if werr != nil {
		return ExitFail, werr
	}
	if sum.Interrupted {
		return ExitInterrupted, nil
	}
	return ExitOK, nil
}

// parallelEach runs fn(0..n-1) on up to conc goroutines, stopping early when
// ctx is cancelled.
func parallelEach(ctx context.Context, n, conc int, fn func(int)) {
	if n == 0 {
		return
	}
	conc = max(1, min(conc, n))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				fn(i)
			}
		}()
	}
loop:
	for i := range n {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break loop
		}
	}
	close(jobs)
	wg.Wait()
}
