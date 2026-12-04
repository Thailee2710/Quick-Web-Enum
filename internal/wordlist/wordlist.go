// Package wordlist provides the embedded path wordlists and helpers to load
// and clean user supplied wordlists.
package wordlist

//go:generate go run ./gen -in common.txt -out small.txt -n 2000

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"strings"
)

//go:embed small.txt
var smallRaw string

//go:embed common.txt
var commonRaw string

// Names of the embedded wordlists.
const (
	Small  = "small"
	Common = "common"
)

// Embedded returns the raw (uncleaned) lines of an embedded wordlist.
func Embedded(name string) ([]string, error) {
	switch name {
	case Small:
		return splitLines(smallRaw), nil
	case Common:
		return splitLines(commonRaw), nil
	default:
		return nil, fmt.Errorf("unknown embedded wordlist %q (want %q or %q)", name, Small, Common)
	}
}

// Load reads a wordlist from a file on disk.
func Load(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return read(f)
}

func read(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out, sc.Err()
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// CleanWord normalises one wordlist line the same way Quick-Web-Enum v2 did:
// surrounding whitespace is trimmed, only the first whitespace separated token
// is kept and leading slashes are removed. Empty lines and lines starting with
// '#' yield "".
func CleanWord(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		line = fields[0]
	}
	return strings.TrimLeft(line, "/")
}

// Clean applies CleanWord to every line, dropping empty results and
// duplicates while keeping the original order.
func Clean(lines []string) []string {
	seen := make(map[string]struct{}, len(lines))
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		w := CleanWord(l)
		if w == "" {
			continue
		}
		if _, dup := seen[w]; dup {
			continue
		}
		seen[w] = struct{}{}
		out = append(out, w)
	}
	return out
}
