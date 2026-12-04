// Command gen derives the embedded "small" wordlist from common.txt.
//
// Run from the repository root:
//
//	go run ./internal/wordlist/gen -in internal/wordlist/common.txt -out internal/wordlist/small.txt
//
// The selection rules are documented in select.go.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

func main() {
	in := flag.String("in", "common.txt", "source wordlist")
	out := flag.String("out", "small.txt", "output file")
	n := flag.Int("n", 2000, "number of words to keep")
	stats := flag.Bool("stats", false, "print statistics only")
	flag.Parse()

	data, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	cands := rank(lines)
	if *stats {
		printStats(lines, cands)
		return
	}
	if len(cands) > *n {
		cands = cands[:*n]
	}
	var b strings.Builder
	for _, c := range cands {
		b.WriteString(c.word)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "gen: wrote %d words to %s\n", len(cands), *out)
}

func printStats(lines []string, cands []candidate) {
	seedsFound := 0
	for _, c := range cands {
		if c.seed >= 0 {
			seedsFound++
		}
	}
	fmt.Printf("lines=%d candidates=%d seeds_found=%d/%d\n", len(lines), len(cands), seedsFound, len(seeds))
	for _, i := range []int{150, 200, 300, 500, 800, 1000, 1500, 1990, 1999, 2000, 2500} {
		if i < len(cands) {
			c := cands[i]
			fmt.Printf("%4d %-30s score=%d seed=%v pos=%d\n", i, c.word, c.score, c.seed >= 0, c.pos)
		}
	}
}
