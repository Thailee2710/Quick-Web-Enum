package main

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec" // test only: builds and runs the real binary
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestCtrlCWritesPartialResults builds qwe, starts a long scan against a
// local server, sends a real os.Interrupt and checks exit code 130, the
// "interrupted" summary and the four partial result files.
func TestCtrlCWritesPartialResults(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Interrupt cannot be delivered with Process.Signal on Windows")
	}
	if testing.Short() {
		t.Skip("builds the binary; skipped with -short")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("go tool not found in PATH: %v", err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "qwe")
	build := exec.Command(goBin, "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	var paths atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			paths.Add(1)
		}
		if r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/a") {
			fmt.Fprintf(w, "<title>%s</title>", r.URL.Path)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	out := filepath.Join(dir, "out")
	// -profile full is ~31,800 words: at -rate 200 this would run for minutes.
	cmd := exec.Command(bin, srv.Listener.Addr().String(), "-profile", "full", "-rate", "200", "-o", out)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()

	// Interrupt once path enumeration is clearly under way.
	deadline := time.Now().Add(30 * time.Second)
	for paths.Load() < 50 {
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("scan did not start enumerating paths; stderr:\n%s", stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	sent := time.Now()
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case <-waited:
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatalf("qwe did not exit within 15s of SIGINT; stderr:\n%s", stderr.String())
	}
	t.Logf("exited %v after SIGINT, %d path requests served", time.Since(sent).Round(time.Millisecond), paths.Load())

	if code := cmd.ProcessState.ExitCode(); code != 130 {
		t.Fatalf("exit code %d, want 130; stderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "scan summary (interrupted, partial results)") {
		t.Errorf("stderr lacks interrupted summary:\n%s", stderr.String())
	}
	for _, f := range []string{"report.html", "findings.json", "findings.csv", "summary.txt"} {
		st, err := os.Stat(filepath.Join(out, f))
		if err != nil || st.Size() == 0 {
			t.Fatalf("%s: %v", f, err)
		}
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.txt"))
	if !strings.Contains(string(sum), "interrupted") {
		t.Errorf("summary.txt:\n%s", sum)
	}
	js, _ := os.ReadFile(filepath.Join(out, "findings.json"))
	if !bytes.Contains(js, []byte(`"interrupted": true`)) {
		t.Error(`findings.json lacks "interrupted": true`)
	}
	f, err := os.Open(filepath.Join(out, "findings.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	// Header + base URL (+ any /a* paths found so far), far fewer than the
	// full wordlist would give.
	if len(rows) < 2 || len(rows) > 5000 || rows[1][4] != "/" {
		t.Errorf("findings.csv has %d rows, want a partial result", len(rows))
	}
	if lines := strings.Count(stdout.String(), "\n"); lines != len(rows)-1 {
		t.Errorf("stdout has %d lines, findings.csv %d rows", lines, len(rows)-1)
	}
}
