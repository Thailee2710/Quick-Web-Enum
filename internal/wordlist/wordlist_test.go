package wordlist

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestEmbedded(t *testing.T) {
	small, err := Embedded(Small)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(Clean(small)); n != 2000 {
		t.Fatalf("small has %d words, want 2000", n)
	}
	common, err := Embedded(Common)
	if err != nil {
		t.Fatal(err)
	}
	if len(common) != 31882 && len(common) != 31883 {
		t.Fatalf("common has %d lines, want 31882", len(common))
	}
	// small is a subset of common (case-insensitive, trailing "/" ignored).
	set := map[string]bool{}
	for _, w := range Clean(common) {
		set[strings.ToLower(strings.TrimRight(w, "/"))] = true
	}
	for _, w := range Clean(small) {
		if !set[strings.ToLower(w)] {
			t.Errorf("small word %q not in common", w)
		}
	}
	if _, err := Embedded("nope"); err == nil {
		t.Error("unknown list accepted")
	}
}

func TestCleanLikeV2(t *testing.T) {
	in := []string{"", "  ", "# comment", "/admin", "//api/v1", "examplesWebApp/Shutdown -> 401", "admin", " login ", "\tx y"}
	want := []string{"admin", "api/v1", "examplesWebApp/Shutdown", "login", "x"}
	if got := Clean(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q want %q", got, want)
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "w.txt")
	if err := os.WriteFile(p, []byte("a\r\n\r\n/b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := Clean(lines); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("got %q", got)
	}
}
