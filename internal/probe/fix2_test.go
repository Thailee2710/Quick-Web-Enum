package probe

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"
)

// SEC-G1-R1-03: invisible format characters (unicode.Cf) and the line /
// paragraph separators become spaces; ZWNJ and ZWJ are kept.
func TestSanitizeFormatAndSeparators(t *testing.T) {
	for _, r := range []rune{
		0x200B, // ZERO WIDTH SPACE
		0x200E, // LEFT-TO-RIGHT MARK
		0x200F, // RIGHT-TO-LEFT MARK
		0x061C, // ARABIC LETTER MARK
		0xFEFF, // BOM / ZERO WIDTH NO-BREAK SPACE
		0x2028, // LINE SEPARATOR (Zl)
		0x2029, // PARAGRAPH SEPARATOR (Zp)
		0x202E, // RIGHT-TO-LEFT OVERRIDE (bidi, still covered)
		0x2066, // LEFT-TO-RIGHT ISOLATE (bidi, still covered)
		0x00AD, // SOFT HYPHEN (Cf)
		0x2060, // WORD JOINER (Cf)
	} {
		in := "a" + string(r) + "b"
		if got := Sanitize(in); got != "a b" {
			t.Errorf("Sanitize(%U) = %q, want %q", r, got, "a b")
		}
	}
	// Every Cf/Zl/Zp rune except ZWNJ/ZWJ is replaced.
	for _, tab := range []*unicode.RangeTable{unicode.Cf, unicode.Zl, unicode.Zp} {
		var all []rune
		for _, rg := range tab.R16 {
			for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
				all = append(all, r)
			}
		}
		for _, rg := range tab.R32 {
			for r := rune(rg.Lo); r <= rune(rg.Hi); r += rune(rg.Stride) {
				all = append(all, r)
			}
		}
		for _, r := range all {
			if r == 0x200C || r == 0x200D {
				continue
			}
			if got := Sanitize(string(r)); got != " " {
				t.Errorf("Sanitize(%U) = %q", r, got)
			}
		}
	}
	// ZWNJ and ZWJ survive (ZWNJ in Persian-style text, ZWJ in a Devanagari
	// conjunct).
	zwnj, zwj := string(rune(0x200C)), string(rune(0x200D))
	ka, virama, ssa := string(rune(0x0915)), string(rune(0x094D)), string(rune(0x0937))
	for _, s := range []string{"a" + zwnj + "b", "a" + zwj + "b", ka + virama + zwj + ssa} {
		if !strings.Contains(s, zwnj) && !strings.Contains(s, zwj) {
			t.Fatalf("test input %q lacks ZWNJ/ZWJ", s)
		}
		if got := Sanitize(s); got != s {
			t.Errorf("Sanitize(%q) = %q, ZWNJ/ZWJ must be kept", s, got)
		}
	}
}

// SEC-G1-R1-03: an emoji ZWJ sequence in a title is kept intact while
// invisible characters around it are blanked.
func TestTitleKeepsEmojiZWJ(t *testing.T) {
	zwj := string(rune(0x200D))
	// man ZWJ woman ZWJ girl; white flag + VS16 ZWJ rainbow (rainbow flag)
	family := string(rune(0x1F468)) + zwj + string(rune(0x1F469)) + zwj + string(rune(0x1F467))
	pride := string(rune(0x1F3F3)) + string(rune(0xFE0F)) + zwj + string(rune(0x1F308))
	bom, zwsp, lsep, rlm := string(rune(0xFEFF)), string(rune(0x200B)), string(rune(0x2028)), string(rune(0x200F))
	raw := bom + family + " Home" + zwsp + pride + lsep + "x" + rlm + "y"
	if strings.Count(raw, zwj) != 3 {
		t.Fatal("test input lacks ZWJ")
	}
	want := family + " Home " + pride + " x y"
	if got := ExtractTitle([]byte("<title>" + raw + "</title>")); got != want {
		t.Errorf("ExtractTitle = %q, want %q", got, want)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, "<title>%s</title>", raw)
	}))
	defer srv.Close()
	f := newClient(2*time.Second, false).Probe(t.Context(), srv.URL+"/")
	if f.Title != want {
		t.Errorf("probe title %q, want %q", f.Title, want)
	}
	for _, r := range []rune{0xFEFF, 0x200B, 0x2028, 0x200F} {
		if strings.ContainsRune(f.Title, r) || strings.ContainsRune(f.TSV(), r) {
			t.Errorf("probe output keeps %U: %q", r, f.Title)
		}
	}
	if !strings.Contains(f.TSV(), family) {
		t.Errorf("TSV lost the ZWJ sequence: %q", f.TSV())
	}
}
