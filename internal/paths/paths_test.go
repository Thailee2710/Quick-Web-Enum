package paths

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
	"github.com/Thailee2710/Quick-Web-Enum/internal/probe"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
	"github.com/Thailee2710/Quick-Web-Enum/internal/target"
)

func client() *probe.Client {
	return probe.New(probe.Options{
		Timeout:     2 * time.Second,
		Dialer:      &scope.Dialer{Resolver: dns.Map{}, Timeout: 2 * time.Second},
		Concurrency: 20,
	})
}

func words(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "w" + strconv.Itoa(i)
	}
	return out
}

func TestWildcardProducesNoFindings(t *testing.T) {
	// Every path returns 200 with a page whose size varies slightly with the
	// path (it echoes it), like many SPA/catch-all servers.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><title>Home</title><body>%s %s</body></html>", strings.Repeat("x", 1000), r.URL.Path)
	}))
	defer srv.Close()
	ws := append(words(50), "admin", "login", ".git/HEAD")
	res := Enumerate(context.Background(), srv.URL+"/", ws, Options{Client: client(), Concurrency: 8})
	if len(res.Findings) != 0 {
		t.Fatalf("wildcard server produced %d findings: %+v", len(res.Findings), res.Findings[0])
	}
	if res.Filtered != len(ws) {
		t.Fatalf("filtered %d, want %d", res.Filtered, len(ws))
	}
	if len(res.Calibration) != 3 {
		t.Fatalf("calibration requests %d", len(res.Calibration))
	}
}

func TestWildcardKeepsRealPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/admin":
			fmt.Fprint(w, "<title>Admin panel</title>")
		case "/private":
			w.WriteHeader(http.StatusForbidden)
		case "/old":
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		default:
			fmt.Fprint(w, "<title>Home</title>"+strings.Repeat("y", 500))
		}
	}))
	defer srv.Close()
	ws := append(words(20), "admin", "private", "old")
	res := Enumerate(context.Background(), srv.URL, ws, Options{Client: client(), Concurrency: 4})
	if len(res.Findings) != 3 {
		t.Fatalf("findings %d: %+v", len(res.Findings), res.Findings)
	}
	got := map[string]probe.Finding{}
	for _, f := range res.Findings {
		got[strings.TrimPrefix(f.URL, srv.URL)] = f
	}
	if got["/admin"].Status != 200 || got["/private"].Status != 403 || got["/old"].Location != "/new" {
		t.Fatalf("unexpected findings %+v", got)
	}
	if res.Filtered != 20 {
		t.Fatalf("filtered %d", res.Filtered)
	}
}

func TestNotFoundServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	res := Enumerate(context.Background(), srv.URL, append(words(10), "robots.txt"), Options{Client: client()})
	if len(res.Findings) != 1 || res.Filtered != 0 || res.Requests != 11 {
		t.Fatalf("got %+v", res)
	}
	if res.Findings[0].Kind != "path" {
		t.Errorf("kind %q", res.Findings[0].Kind)
	}
}

func TestConcurrencyIsBounded(t *testing.T) {
	var inflight, peak atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inflight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inflight.Add(-1)
		http.NotFound(w, r)
	}))
	defer srv.Close()
	start := time.Now()
	Enumerate(context.Background(), srv.URL, words(100), Options{Client: client(), Concurrency: 10})
	el := time.Since(start)
	if p := peak.Load(); p < 2 || p > 10 {
		t.Fatalf("peak in-flight %d, want 2..10", p)
	}
	// 100 requests * 20ms sequential would be 2s.
	if el > 1500*time.Millisecond {
		t.Fatalf("not parallel: %v", el)
	}
}

func TestCancelReturnsPartial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Millisecond)
		fmt.Fprintf(w, "<title>%s</title>", r.URL.Path)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	res := Enumerate(ctx, srv.URL, words(5000), Options{Client: client(), Concurrency: 2})
	if len(res.Findings) == 0 || len(res.Findings) >= 5000 {
		t.Fatalf("partial findings %d", len(res.Findings))
	}
}

func TestEncodeLikePythonQuote(t *testing.T) {
	cases := map[string]string{
		"admin":             "admin",
		"a b":               "a%20b",
		"?wp-cs-dump":       "%3Fwp-cs-dump",
		"*.jsp":             "%2A.jsp",
		"~root":             "~root",
		"api/v1:x@y%2F":     "api/v1:x@y%2F",
		"é":                 "%C3%A9",
		"a#b&c=d":           "a%23b%26c%3Dd",
		"WEB-INF./web.xml":  "WEB-INF./web.xml",
		"<script>":          "%3Cscript%3E",
		"x\"y'":             "x%22y%27",
		"semi;colon,comma+": "semi%3Bcolon%2Ccomma%2B",
	}
	for in, want := range cases {
		if got := Encode(in); got != want {
			t.Errorf("Encode(%q) = %q, want %q", in, got, want)
		}
	}
	if got := JoinURL("http://h:8080/", "admin"); got != "http://h:8080/admin" {
		t.Errorf("JoinURL %q", got)
	}
	if got := JoinURL("http://h/app/", "x"); got != "http://h/app/x" {
		t.Errorf("JoinURL %q", got)
	}
}

func TestFingerprintTolerance(t *testing.T) {
	fp := Fingerprint{Status: 200, Size: 1000, Title: "t"}
	for size, want := range map[int]bool{1000: true, 1050: true, 951: true, 1052: true, 1060: false, 900: false} {
		if got := fp.Matches(probe.Finding{Status: 200, Size: size, Title: "t"}); got != want {
			t.Errorf("size %d: %v", size, got)
		}
	}
	if fp.Matches(probe.Finding{Status: 200, Size: 1000, Title: "other"}) {
		t.Error("different title matched")
	}
	if fp.Matches(probe.Finding{Status: 403, Size: 1000, Title: "t"}) {
		t.Error("different status matched")
	}
}

func TestLiveBasePrefersWorkingScheme(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	host, port := srv.Listener.Addr().String(), 0
	tg, err := target.Parse(host)
	if err != nil {
		t.Fatal(err)
	}
	port = tg.Port
	// Unknown port: https is tried first and fails, http answers.
	f, ok := LiveBase(context.Background(), client(), tg)
	if !ok || !strings.HasPrefix(f.URL, "http://") {
		t.Fatalf("port %d: %+v", port, f)
	}
}
