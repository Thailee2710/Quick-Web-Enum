# Embedded fonts

The PDF report (`report.pdf`) embeds a subset of these fonts. They are
compiled into the qwe binary with `go:embed` (see `../fonts.go`), and
`TestEmbeddedFontHashes` checks the embedded bytes against the SHA-256
values below.

| File | Bytes | git blob SHA-1 | SHA-256 |
|------|------:|----------------|---------|
| NotoSans-Regular.ttf | 431364 | cb427d582a6eec36a8fc64783f1ce6a022aa4f39 | f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8 |
| NotoSans-Bold.ttf | 432376 | b7f829099b38fc4004821559b1f5811ddbddada1 | 87cb2d84472a7d66da659ee47b6cdb9552326e8c128245231f191b6ac72529d9 |
| OFL.txt | 4396 | | cee9892f9f0cc8fe882c9e9537ee6a89621d86ee7ceaf70b02e2b2b1c25c061a |

## Source

- Project: Noto Sans, release tag `NotoSans-v2.015`, unhinted TTF.
- Repository: https://github.com/notofonts/notofonts.github.io at commit
  `28b15b4b43b7bed62b5cf6e6b0b5ff5846270535`:
  - https://raw.githubusercontent.com/notofonts/notofonts.github.io/28b15b4b43b7bed62b5cf6e6b0b5ff5846270535/fonts/NotoSans/unhinted/ttf/NotoSans-Regular.ttf
  - https://raw.githubusercontent.com/notofonts/notofonts.github.io/28b15b4b43b7bed62b5cf6e6b0b5ff5846270535/fonts/NotoSans/unhinted/ttf/NotoSans-Bold.ttf
- License text: https://raw.githubusercontent.com/notofonts/latin-greek-cyrillic/main/OFL.txt

## License

Copyright 2022 The Noto Project Authors. Licensed under the SIL Open Font
License, Version 1.1; the full text is in [OFL.txt](OFL.txt). The fonts are
used unmodified; the PDF writer embeds only the glyphs a report uses.

## Updating

Download the new files from a fixed commit, check them with
`git hash-object <file>` and `shasum -a 256 <file>`, and update this table
and the hashes in `../fonts_test.go` in the same change.
