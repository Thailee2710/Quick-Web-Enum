package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Thailee2710/Quick-Web-Enum/internal/dns"
	"github.com/Thailee2710/Quick-Web-Enum/internal/scope"
)

func newClient(timeout time.Duration, insecure bool) *Client {
	return New(Options{
		Timeout:  timeout,
		Insecure: insecure,
		Dialer:   &scope.Dialer{Resolver: dns.Map{}, Timeout: timeout},
	})
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hitTarget bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/301":
			http.Redirect(w, r, "/target", http.StatusMovedPermanently)
		case "/302":
			w.Header().Set("Location", "https://elsewhere.invalid/x")
			w.WriteHeader(http.StatusFound)
		case "/target":
			hitTarget = true
			fmt.Fprint(w, "<title>target</title>")
		}
	}))
	defer srv.Close()
	c := newClient(2*time.Second, false)

	f := c.Probe(context.Background(), srv.URL+"/301")
	if f.Status != 301 || f.Location != "/target" {
		t.Fatalf("301: %+v", f)
	}
	if !strings.HasSuffix(f.Detail(), "-> /target") {
		t.Errorf("detail %q", f.Detail())
	}
	f = c.Probe(context.Background(), srv.URL+"/302")
	if f.Status != 302 || f.Location != "https://elsewhere.invalid/x" {
		t.Fatalf("302: %+v", f)
	}
	if f.Detail() != "-> https://elsewhere.invalid/x" {
		t.Errorf("detail %q", f.Detail())
	}
	if hitTarget {
		t.Fatal("redirect was followed")
	}
	if want := "302\t0\t\t" + srv.URL + "/302\t-> https://elsewhere.invalid/x"; f.TSV() != want {
		t.Errorf("TSV %q want %q", f.TSV(), want)
	}
}

func TestTitleAndBodyLimit(t *testing.T) {
	big := strings.Repeat("a", 3*MaxBody)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/big" {
			fmt.Fprint(w, "<title>Big</title>"+big)
			return
		}
		fmt.Fprint(w, "<html><TITLE lang=en>\n  Multi\n\t line   title \n</TITLE></html>")
	}))
	defer srv.Close()
	c := newClient(5*time.Second, false)

	f := c.Probe(context.Background(), srv.URL+"/")
	if f.Status != 200 || f.Title != "Multi line title" || f.ContentType != "text/html; charset=utf-8" {
		t.Fatalf("got %+v", f)
	}
	f = c.Probe(context.Background(), srv.URL+"/big")
	if f.Size != MaxBody || f.Title != "Big" {
		t.Fatalf("big: size=%d title=%q", f.Size, f.Title)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()
	c := newClient(200*time.Millisecond, false)
	start := time.Now()
	f := c.Probe(context.Background(), srv.URL+"/slow")
	if f.OK() || f.Error != "timeout" {
		t.Fatalf("got %+v", f)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("timeout took %v", el)
	}
	if !strings.HasPrefix(f.TSV(), "ERR\t0\t\t") {
		t.Errorf("TSV %q", f.TSV())
	}
}

func TestTLSVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<title>tls</title>")
	}))
	defer srv.Close()
	f := newClient(2*time.Second, false).Probe(context.Background(), srv.URL+"/")
	if f.OK() {
		t.Fatalf("self-signed certificate accepted without -insecure: %+v", f)
	}
	f = newClient(2*time.Second, true).Probe(context.Background(), srv.URL+"/")
	if f.Status != 200 || f.Title != "tls" {
		t.Fatalf("insecure: %+v", f)
	}
}

func TestNoProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	c := newClient(time.Second, false)
	tr := c.hc.Transport.(*http.Transport)
	if tr.Proxy != nil {
		t.Fatal("transport must not use a proxy")
	}
	if c.hc.CheckRedirect == nil {
		t.Fatal("CheckRedirect must stop redirects")
	}
}

func TestConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	f := newClient(time.Second, false).Probe(context.Background(), url+"/")
	if f.OK() || f.Error == "" || f.StatusText() != "ERR" {
		t.Fatalf("got %+v", f)
	}
	row := f.CSVRow()
	if row[1] != "" || row[4] != f.Error {
		t.Errorf("csv row %v", row)
	}
}

// SEC-G1-01: control and bidi characters from the target never survive.
func TestSanitizeControlAndBidi(t *testing.T) {
	in := "a\x1b]0;PWNED\x07b\x1b[2Jc\x00d\x7fe\u0085f\u009bg‮h⁦i⁩j\tk\r\nl"
	got := Sanitize(in)
	for _, r := range got {
		if r == 0x1b || r == 0x07 || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 {
			t.Fatalf("Sanitize left %U in %q", r, got)
		}
	}
	if !strings.Contains(got, "PWNED") || !strings.HasPrefix(got, "a ]0;PWNED b [2Jc d") {
		t.Errorf("got %q", got)
	}
	if Sanitize("ok é 中") != "ok é 中" {
		t.Error("printable text must be kept")
	}
}

func TestProbeSanitizesTargetFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ctl-header" {
			// Go's client rejects raw C0 bytes in headers; the error text
			// must not carry them either.
			w.Header().Set("Content-Type", "text/html\x1b[31m")
			return
		}
		// Bidi overrides are valid UTF-8 and do reach the client.
		w.Header().Set("Location", "/x‮gnp.exe⁦")
		w.Header().Set("Content-Type", "text/html‮")
		w.WriteHeader(http.StatusFound)
		fmt.Fprint(w, "<title>\x1b]0;PWNED\x07\x1b[2J</title>")
	}))
	defer srv.Close()
	c := newClient(2*time.Second, false)
	f := c.Probe(context.Background(), srv.URL+"/")
	if f.Status != 302 || f.Title != "]0;PWNED [2J" || f.Location != "/x gnp.exe " || f.ContentType != "text/html " {
		t.Errorf("finding %+v", f)
	}
	e := c.Probe(context.Background(), srv.URL+"/ctl-header")
	for name, v := range map[string]string{"title": f.Title, "location": f.Location, "content-type": f.ContentType, "tsv": f.TSV(), "error": e.TSV()} {
		if strings.ContainsAny(v, "\x1b\x07‮⁦") {
			t.Errorf("%s still has control/bidi characters: %q", name, v)
		}
	}
}

func TestExtractTitle(t *testing.T) {
	if got := ExtractTitle([]byte("<title><script>alert(1)</script></title>")); got != "<script>alert(1)</script>" {
		t.Errorf("got %q", got)
	}
	long := "<title>" + strings.Repeat("é", 300) + "</title>"
	if got := ExtractTitle([]byte(long)); len([]rune(got)) != 200 {
		t.Errorf("len %d", len([]rune(got)))
	}
	if got := ExtractTitle([]byte("no title")); got != "" {
		t.Errorf("got %q", got)
	}
}
