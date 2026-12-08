# Changelog

All notable changes to `qwe` are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.1.0] — unreleased

### Added

- `-format <list>` for `scan`, `check`, `resolve`, `ports` and `paths`: a
  comma separated, case-insensitive list of `csv`, `json`, `html`, `pdf` and
  `txt` (`summary.txt`). With it a command writes only those files into
  `-o`; an unknown name is a usage error (exit 2). Without it every command
  writes exactly what 1.0.1 wrote, and stdout is the same in both cases.
- `-o` for `check`, `resolve` and `ports` (default
  `qwe-out/<YYYYmmdd-HHMMSS>`, used with `-format`; alone it only warns).
- `report.pdf`: A4 report with run metadata, a summary table and the results
  per host (CSV columns), wrapped cells, the table header on every page and
  page numbers. It embeds a subset of Noto Sans (SIL OFL 1.1); characters
  the font lacks are shown as `?` with a note pointing to `report.html`. A
  failed PDF export is a warning (`PDF export failed: … (use -format html)`):
  no `report.pdf`, the other formats are still written, the exit code is
  unchanged.
- `report.html`, `findings.json`, `findings.csv` and `summary.txt` for
  `check`, `resolve`, `ports` and `paths`. The HTML report has the same
  hash-based CSP, no external resources and the same favicon as the scan
  report. `resolve` CSV: `host,address,ptr,error`; `ports` CSV:
  `host,port,state`; `paths` keeps `<target>.csv` and `summary.csv` for
  `csv` and prints `-` as the CSV path when `csv` is not selected.

### Dependencies

- `github.com/signintech/gopdf` v0.38.7 (MIT), with
  `github.com/phpdave11/gofpdi` (MIT) and `github.com/pkg/errors` v0.8.1
  (BSD-2-Clause). No cgo.
- Noto Sans Regular and Bold v2.015 in `internal/report/fonts/` (source,
  git blob SHA-1 and SHA-256 in `SOURCE.md`, checked by a test).

## [1.0.1] — 2026-12-08

### Fixed

- CSV (`findings.csv`, `paths` per-target CSV and `summary.csv`): the
  `title_or_error` cell of a redirect without a title now reads
  `redirect -> <Location>` instead of `'-> <Location>`. With a title it stays
  `<title> -> <Location>`. The CSV header, the formula guard and the stdout,
  `findings.json` and `report.html` formats (`-> <Location>`) are unchanged.

### CI

- New `goreleaser` job runs `goreleaser check` and a snapshot build of every
  release target (nothing is published).
- Bump GoReleaser to v2.20.5 (security fix).

## [1.0.0] — 2026-12-04

First release of `qwe`, the Go rewrite of Quick-Web-Enum. The Python v2
toolkit stays available at the `v2-python` tag.

### Added

- Single static binary for macOS (arm64, amd64), Linux (amd64, arm64) and
  Windows (amd64); standard library only, wordlists embedded.
- `qwe <target...>` runs the whole pipeline (web ports → HTTP(S) probe →
  paths with soft-404 filtering) and writes `report.html`, `findings.json`,
  `findings.csv` and `summary.txt`.
- Commands `check`, `resolve`, `ports`, `paths` (v2 output formats) and
  `doctor`; `-scope`, `-rate`, `-c`, `-profile`, `-json`, `-silent`.
- Release packages `qwe_<os>_<arch>.tar.gz` (Windows `.zip`) with
  `checksums.txt` (SHA-256), built by GoReleaser from a `v*` tag.
- `install.sh` (macOS/Linux) and `install.ps1` (Windows) install the latest or
  a chosen release (`QWE_VERSION`) after verifying the SHA-256.
- `qwe -version` prints `qwe <version> <os>/<arch> <go version>`; manual
  builds print `qwe dev …`.
- Summary line `Plain HTTP on TLS port: N`, JSON field
  `open_ports_plain_http_on_tls` and report chip `plain HTTP on TLS` for open
  ports that answer the TLS probe with plain HTTP.

### Changed

- `open_ports_without_http` (JSON) and the `No HTTP:` summary line no longer
  count ports that answered the TLS probe with plain HTTP; those are counted
  in `open_ports_plain_http_on_tls` instead. Before this release both cases
  were counted in `open_ports_without_http`.
- The User-Agent is `qwe/<version>` (manual builds `qwe/dev`).
- Differences from v2: redirects are reported, not followed; `paths` probes
  the first live scheme only; flags use one dash (`-timeout`; `--timeout`
  still works); `-l` replaces `--input-file` (`-f` is kept as an alias).

### Removed

- The Python package (`qwc`, `quick-web-enum`, `rpchecker`) and its
  configuration files.
