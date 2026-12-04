package target

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in     string
		host   string
		scheme string
		port   int
		path   string
	}{
		{"example.com", "example.com", "", 0, "/"},
		{"https://example.com/admin", "example.com", "https", 0, "/admin"},
		{"10.0.0.1:8080", "10.0.0.1", "", 8080, "/"},
		{"[::1]:8080", "::1", "", 8080, "/"},
		{"::1", "::1", "", 0, "/"},
		{"http://[::1]:8080/x", "::1", "http", 8080, "/x"},
		{"  Example.COM.  ", "example.com", "", 0, "/"},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.in, err)
		}
		if got.Host != c.host || got.Scheme != c.scheme || got.Port != c.port || got.Path != c.path {
			t.Errorf("Parse(%q) = %+v", c.in, got)
		}
	}
}

func TestParseErrors(t *testing.T) {
	for _, in := range []string{"", "   ", "http://", "example.com:0", "example.com:70000", "example.com:abc",
		"ftp://example.com", "exa mple.com", "example.com:"} {
		if _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) succeeded, want error", in)
		}
	}
}

func TestProbeURLsMatchesV2(t *testing.T) {
	check := func(in string, want ...string) {
		t.Helper()
		tg, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := ProbeURLs(tg); !reflect.DeepEqual(got, want) {
			t.Errorf("ProbeURLs(%q) = %v, want %v", in, got, want)
		}
	}
	// Same expectations as tests/test_core.py of v2.
	check("https://example.com", "https://example.com/")
	check("example.com:8443", "https://example.com:8443/", "http://example.com:8443/")
	check("example.com", "http://example.com/", "https://example.com/")
	// Port preference table.
	check("example.com:443", "https://example.com/", "http://example.com:443/")
	check("example.com:80", "http://example.com/", "https://example.com:80/")
	for _, p := range []string{"8080", "8000", "3000", "5000", "9000"} {
		check("h:"+p, "http://h:"+p+"/", "https://h:"+p+"/")
	}
	check("h:1234", "https://h:1234/", "http://h:1234/")
	check("[::1]:8080", "http://[::1]:8080/", "https://[::1]:8080/")
	check("http://example.com:8443/a", "http://example.com:8443/a")
}

func TestSafeOutputName(t *testing.T) {
	if got := SafeOutputName("https://example.com:8443/api/v1"); got != "https_example.com_8443_api_v1" {
		t.Errorf("got %q", got)
	}
	for _, in := range []string{"../../etc/passwd", "/etc/passwd", `..\..\windows\system32`, "..", "a/../../b", "C:\\x", "....//...."} {
		got := SafeOutputName(in)
		if strings.Contains(got, "..") || strings.ContainsAny(got, `/\:`) || got == "" || filepath.IsAbs(got) {
			t.Errorf("SafeOutputName(%q) = %q is unsafe", in, got)
		}
		if !filepath.IsLocal(got) {
			t.Errorf("SafeOutputName(%q) = %q is not local", in, got)
		}
	}
	if got := SafeOutputName("[::1]:8080"); got != "1__8080" {
		t.Errorf("ipv6 got %q", got)
	}
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 80,8000-8002,80")
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{80, 443, 8000, 8001, 8002}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	for _, bad := range []string{"0", "65536", "10-5", "a", "1-x", ",", "1-70000"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("ParsePorts(%q) succeeded", bad)
		}
	}
}

func TestCollect(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(list, []byte("# comment\n\nexample.com\n  10.0.0.1:8080  \nexample.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "more.txt")
	if err := os.WriteFile(other, []byte("b.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := Collect([]string{"a.example", other, "example.com"}, list)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a.example", "b.example", "example.com", "10.0.0.1:8080"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v want %v", got, want)
	}
	if _, err := Collect(nil, filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("missing list file should fail")
	}
}
