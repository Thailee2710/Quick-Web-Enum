package cli

import (
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/wordlist"
)

// Run with: go test ./internal/cli -run TestPerfPaths1000 -v -args -qwe.perf
var perf = flag.Bool("qwe.perf", false, "run the paths 1000-word timing test (about 20s)")

// perfServer behaves like a typical site: a handful of real pages, 404 for
// everything else.
func perfServer(tb testing.TB) *httptest.Server {
	tb.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/admin", "/login", "/robots.txt":
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<html><title>perf</title><body>"+strings.Repeat("x", 2048)+"</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	tb.Cleanup(srv.Close)
	return srv
}

// words1000 writes the first 1000 words of the embedded common list.
func words1000(tb testing.TB) string {
	tb.Helper()
	lines, err := wordlist.Embedded(wordlist.Common)
	if err != nil {
		tb.Fatal(err)
	}
	ws := wordlist.Clean(lines)[:1000]
	p := filepath.Join(tb.TempDir(), "words1000.txt")
	if err := os.WriteFile(p, []byte(strings.Join(ws, "\n")+"\n"), 0o644); err != nil {
		tb.Fatal(err)
	}
	return p
}

func timePaths(tb testing.TB, srv *httptest.Server, words string, extra ...string) time.Duration {
	tb.Helper()
	args := append([]string{"paths", "-w", words, "-o", tb.TempDir(), "-silent"}, extra...)
	args = append(args, srv.URL)
	start := time.Now()
	r := Run(context.Background(), args, Env{Stdout: io.Discard, Stderr: io.Discard})
	el := time.Since(start)
	if r != 0 {
		tb.Fatalf("paths exit %d", r)
	}
	return el
}

func TestPerfPaths1000(t *testing.T) {
	if !*perf {
		t.Skip("timing test; enable with -args -qwe.perf")
	}
	srv := perfServer(t)
	words := words1000(t)
	for range 2 { // warm-up run is reported too
		t.Logf("paths 1000 words, -rate 0 -c 30: %v", timePaths(t, srv, words, "-rate", "0"))
	}
	t.Logf("paths 1000 words, default -rate 50 -c 30: %v", timePaths(t, srv, words))
}

func BenchmarkPaths1000Unlimited(b *testing.B) {
	srv := perfServer(b)
	words := words1000(b)
	b.ResetTimer()
	for range b.N {
		timePaths(b, srv, words, "-rate", "0")
	}
}
