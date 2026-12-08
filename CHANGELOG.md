# Changelog

All notable changes to `qwe` are listed here. Versions follow
[Semantic Versioning](https://semver.org/).

## [1.0.1] — unreleased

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

## [1.0.0] — unreleased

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
