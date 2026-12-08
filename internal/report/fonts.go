package report

import (
	_ "embed"

	"github.com/signintech/gopdf"
)

// Noto Sans (SIL OFL 1.1), unmodified; provenance and hashes are in
// fonts/SOURCE.md. The PDF writer embeds only the glyphs a report uses.
var (
	//go:embed fonts/NotoSans-Regular.ttf
	fontRegular []byte
	//go:embed fonts/NotoSans-Bold.ttf
	fontBold []byte
)

// fontFamily is the PDF font family name of the embedded fonts.
const fontFamily = "NotoSans"

// missingGlyph replaces a character the embedded font has no glyph for.
const missingGlyph = '?'

// newPDF starts an A4 document (units: points) with the embedded regular
// and bold fonts. A character without a glyph is drawn as '?' and sets
// *missing.
func newPDF(missing *bool) (*gopdf.GoPdf, error) {
	gp := &gopdf.GoPdf{}
	gp.Start(gopdf.Config{PageSize: *gopdf.PageSizeA4, Unit: gopdf.UnitPT})
	sub := func(rune) rune {
		*missing = true
		return missingGlyph
	}
	for _, f := range []struct {
		data  []byte
		style int
	}{{fontRegular, gopdf.Regular}, {fontBold, gopdf.Bold}} {
		err := gp.AddTTFFontDataWithOption(fontFamily, f.data, gopdf.TtfOption{
			Style: f.style, OnGlyphNotFoundSubstitute: sub,
		})
		if err != nil {
			return nil, err
		}
	}
	return gp, nil
}
