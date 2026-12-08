package report

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The values are copied by hand from fonts/SOURCE.md.
func TestEmbeddedFontHashes(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		size int
		sum  string
	}{
		{"NotoSans-Regular.ttf", fontRegular, 431364, "f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8"},
		{"NotoSans-Bold.ttf", fontBold, 432376, "87cb2d84472a7d66da659ee47b6cdb9552326e8c128245231f191b6ac72529d9"},
	}
	for _, c := range cases {
		if len(c.data) != c.size {
			t.Errorf("%s: %d bytes, want %d", c.name, len(c.data), c.size)
		}
		sum := sha256.Sum256(c.data)
		if got := hex.EncodeToString(sum[:]); got != c.sum {
			t.Errorf("%s: sha256 %s, want %s", c.name, got, c.sum)
		}
	}
}

func TestEmbeddedFontsLoad(t *testing.T) {
	gp, err := newPDF(new(bool))
	if err != nil {
		t.Fatal(err)
	}
	for _, style := range []string{"", "B"} {
		if err := gp.SetFont(fontFamily, style, 10); err != nil {
			t.Fatalf("SetFont %q: %v", style, err)
		}
		for _, r := range "AaĐđệ€" {
			if ok, err := gp.IsCurrFontContainGlyph(r); err != nil || !ok {
				t.Errorf("style %q: glyph %q missing (%v)", style, r, err)
			}
		}
		if ok, _ := gp.IsCurrFontContainGlyph('中'); ok {
			t.Errorf("style %q: Noto Sans should not have CJK glyphs", style)
		}
	}
}
