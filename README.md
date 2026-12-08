<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" alt="qwe — Quick Web Enum">
</picture>

# qwe — Quick Web Enum

Find what a web host exposes in one pass: open web ports, live HTTP(S)
services, hidden paths, and an HTML / CSV / JSON report. Built for authorized
testing.

[![CI](https://github.com/Thailee2710/Quick-Web-Enum/actions/workflows/ci.yml/badge.svg)](https://github.com/Thailee2710/Quick-Web-Enum/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/Thailee2710/Quick-Web-Enum?sort=semver)](https://github.com/Thailee2710/Quick-Web-Enum/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go 1.27+](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg)](go.mod)

`qwe` is a fast, single-binary web reconnaissance tool: one command checks
web ports, probes HTTP(S), discovers paths with soft-404 filtering and writes
an HTML/JSON/CSV report.

> **Only scan systems you own or have explicit written permission to test.**
> Use `-scope` so that nothing outside the authorised scope is contacted.

## Install

### macOS and Linux

```sh
curl -fsSL https://raw.githubusercontent.com/Thailee2710/Quick-Web-Enum/main/install.sh | sh
```

The script picks `qwe_<os>_<arch>.tar.gz` (amd64 or arm64) from the latest
release, verifies its SHA-256 against `checksums.txt`, and installs `qwe`
into `~/.local/bin` without `sudo`. If that directory is not in your `PATH`
it prints the one command to add it. Options (environment variables):

| Variable | Meaning |
|----------|---------|
| `QWE_VERSION=1.0.0` | install that release instead of the latest |
| `QWE_INSTALL_DIR=/path` | install directory (default `$HOME/.local/bin`) |

```sh
curl -fsSL https://raw.githubusercontent.com/Thailee2710/Quick-Web-Enum/main/install.sh | QWE_VERSION=1.0.0 sh
```

Each release also carries `install.sh` and `install.ps1`. To pin the
installer itself as well as the binary, take the script from that release:

```sh
curl -fsSL https://github.com/Thailee2710/Quick-Web-Enum/releases/download/v1.0.0/install.sh | QWE_VERSION=1.0.0 sh
```

### Windows (PowerShell 5.1 or 7)

```powershell
irm https://raw.githubusercontent.com/Thailee2710/Quick-Web-Enum/main/install.ps1 | iex
```

Installs `qwe.exe` (amd64) into `%LOCALAPPDATA%\Programs\qwe` after checking
its SHA-256, and adds that directory to your *user* `PATH`. Open a new
terminal afterwards. `QWE_VERSION` and `QWE_INSTALL_DIR` work as above
(`$env:QWE_VERSION = "1.0.0"`). To pin both the installer and the binary:

```powershell
$env:QWE_VERSION = "1.0.0"; irm https://github.com/Thailee2710/Quick-Web-Enum/releases/download/v1.0.0/install.ps1 | iex
```

### With Go (1.27 or newer)

```sh
go install github.com/Thailee2710/Quick-Web-Enum/cmd/qwe@latest
```

### Manual download

Download the archive for your platform and `checksums.txt` from
[Releases](https://github.com/Thailee2710/Quick-Web-Enum/releases):

| Platform | Archive |
|----------|---------|
| macOS Apple silicon | `qwe_darwin_arm64.tar.gz` |
| macOS Intel | `qwe_darwin_amd64.tar.gz` |
| Linux x86-64 | `qwe_linux_amd64.tar.gz` |
| Linux arm64 | `qwe_linux_arm64.tar.gz` |
| Windows x86-64 | `qwe_windows_amd64.zip` |

Verify the checksum before extracting:

```sh
grep ' qwe_linux_amd64.tar.gz$' checksums.txt | sha256sum -c -        # Linux
grep ' qwe_darwin_arm64.tar.gz$' checksums.txt | shasum -a 256 -c -   # macOS
tar -xzf qwe_linux_amd64.tar.gz qwe && install -m 755 qwe ~/.local/bin/
```

```powershell
(Get-FileHash .\qwe_windows_amd64.zip -Algorithm SHA256).Hash.ToLower()
Select-String 'qwe_windows_amd64.zip' .\checksums.txt   # the two hashes must match
```

Each archive contains `qwe` (`qwe.exe` on Windows), `LICENSE` and `README.md`.

## Quick start

```sh
qwe example.com            # full scan of one target (quick profile)
qwe -l targets.txt         # targets from a file, one per line
qwe doctor                 # check the installation
qwe -version               # e.g. "qwe 1.0.0 linux/amd64 go1.27.4"
```

<img src=".github/assets/terminal.svg" alt="Terminal: qwe example.com lists findings and prints a scan summary" width="720">

## Commands

```text
qwe <target...> [flags]          scan (default command)
qwe <command> [flags] <target...>
```

| Command | Purpose | Output |
|---------|---------|--------|
| `qwe <target...>` / `qwe scan` | web ports → HTTP(S) probe → paths → report | report files + one line per finding |
| `qwe check` | HTTP(S) availability | `status<TAB>size<TAB>content-type<TAB>url<TAB>title-or-error` |
| `qwe resolve` | DNS and reverse DNS | `host<TAB>address<TAB>ptr`; failures `ERR<TAB>host<TAB>error` on stderr, exit 1 |
| `qwe ports` | TCP connect scan of explicit ports | `host:port` per open port |
| `qwe paths` | wordlist paths with soft-404 filtering | `<out>/<target>.csv` + `summary.csv` |
| `qwe doctor` | installation check | version, OS/arch, wordlists, output dir, optional tools |

With `-format`, every command except doctor writes HTML, PDF, CSV, JSON or
summary files as well (see [Output](#output)). `qwe -h` shows examples;
`qwe <command> -h` lists the flags of a command.

Targets are host names, IPs, `host:port`, `[::1]:8080` or URLs
(`https://example.com/admin`). `-l file` reads one target per line (`#`
comments and blank lines are ignored). Duplicates are removed.

### Main flags

| Flag | Default | Meaning | Commands |
|------|---------|---------|----------|
| `-l file` | – | read targets from a file | all but doctor |
| `-scope file` | – | allowed `domain`, `*.domain`, IP, CIDR, one per line; everything else is skipped | scan, check, ports, paths |
| `-rate n` | 50 | global requests per second, `0` = unlimited | scan, check, ports, paths |
| `-c n` | 30 | concurrent requests | scan, check, ports, paths |
| `-timeout t` | 5s (ports: 2s) | seconds (`0.5`) or a duration (`500ms`) | all but doctor |
| `-profile p` | quick | `quick`: ports 80,443,8080,8443,8000,8888 + small wordlist; `full`: ports 80,443,8080,8443,8000,3000,5000,9000 + common wordlist | scan, paths |
| `-ports list` | scan: the `-profile` ports; ports: 80,443,8080,8443,8000,3000,5000,9000 | ports/ranges, e.g. `80,443,8000-8010` | scan, ports |
| `-w file` | embedded | custom path wordlist | scan, paths |
| `-statuses list` | 200,204,301,302,307,308,401,403 | HTTP statuses kept as findings | scan, paths |
| `-format list` | – (the files listed under [Output](#output)) | write these files into `-o`: comma separated `csv`, `json`, `html`, `pdf`, `txt` (summary.txt), case-insensitive | scan, check, resolve, ports, paths |
| `-o dir` | scan, check, resolve, ports: `qwe-out/<YYYYmmdd-HHMMSS>`; paths: `output/endpoints`; doctor: `qwe-out` | output directory (doctor: the directory it checks); check, resolve and ports write files only with `-format` | all |
| `-insecure` | off | skip TLS certificate verification | scan, check, paths |
| `-json` | off | JSON lines on stdout instead of TSV | all but doctor |
| `-silent` | off | no progress, warnings or summary on stderr | all but doctor |

```sh
qwe -profile full -scope scope.txt -l targets.txt -rate 20 -c 10
qwe check example.com 10.0.0.1:8080 https://example.com/admin
qwe resolve example.com
qwe ports -ports 80,443,8000-8010 example.com
qwe paths -w words.txt -o out/ https://example.com
qwe check -l hosts.txt -format html,pdf -o out/
qwe -format pdf -o out/ example.com
```

## Output

A scan writes four files to `qwe-out/<YYYYmmdd-HHMMSS>/` (or `-o dir`):

| File | Content |
|------|---------|
| `report.html` | self-contained report: findings per host, filter by status group, search |
| `findings.json` | summary and every finding |
| `findings.csv` | `url,status,size,content_type,title_or_error` |
| `summary.txt` | live hosts, open ports, paths per status group, soft-404 count, duration |

Findings are also printed on stdout as they arrive (TSV, or JSON lines with
`-json`); progress and the summary go to stderr. An open port that gives no
HTTP(S) response is listed with the reason, and a port that answers the TLS
probe with plain HTTP is counted separately (`Plain HTTP:` in the summary,
`Plain HTTP on TLS port` in `report.html`, `open_ports_plain_http_on_tls` in
JSON). `Ctrl+C` stops the scan and
still writes the results gathered so far.

### Choosing formats with `-format`

Without `-format` every command writes what it always did: scan the four
files above, `paths` its CSV files, and `check`, `resolve` and `ports` only
stdout. With `-format` a command writes exactly the listed formats into `-o`
(default `qwe-out/<YYYYmmdd-HHMMSS>/`; `paths`: `output/endpoints`), also after
`Ctrl+C`. Stdout never changes. An unknown name is an error (exit 2).

| Format | File | Content |
|--------|------|---------|
| `csv` | `findings.csv` | scan, check: `url,status,size,content_type,title_or_error`; resolve: `host,address,ptr,error`; ports: `host,port,state`; paths: `<target>.csv` and `summary.csv` as without `-format` |
| `json` | `findings.json` | scan: as above; other commands: `command`, `version`, `started`, `duration_seconds`, `targets`, `interrupted` and `results` |
| `html` | `report.html` | self-contained page (no external resources, hash-based CSP): summary and the results per host, with search |
| `pdf` | `report.pdf` | A4: summary table and the results per host with the CSV columns, header repeated on every page, page numbers |
| `txt` | `summary.txt` | the run summary |

```sh
qwe check -l hosts.txt -format html,pdf -o out/
qwe resolve -l hosts.txt -format csv,json -o out/
qwe paths -format csv,html -o out/ example.com    # paths prints "-" as the CSV path without csv
```

Without `html`, the `Report:` line of the scan summary (and `summary.report`
in `findings.json`) names the first file written in the order `report.pdf`,
`findings.json`, `findings.csv`, `summary.txt`.

Limits of `report.pdf` (the other formats always keep every row and the full
values):

- It embeds a subset of Noto Sans: Latin (including Vietnamese), Greek and
  Cyrillic. Characters it does not cover, such as CJK or emoji, are shown as
  `?` and the PDF ends with a note pointing to `report.html`, which shows
  every character.
- A cell is cut at 4000 characters and at 40 lines, ending with
  `… [truncated, see report.html]`. `content_type` shows only the media type
  (`text/html`, without `; charset=…`).
- The PDF stops at 2000 pages. The rows that do not fit are left out, the
  last page reads `PDF truncated at N pages; see report.html for all
  results`, and qwe prints a warning.

If the PDF cannot be built, qwe prints `PDF export failed: … (use -format html)`,
writes no `report.pdf`, deletes a `report.pdf` left in `-o` by an earlier run
(a regular file only, never through a symlink; the warning says so), still
writes the other formats and keeps its exit code.

## Safety

- **Scope**: with `-scope`, targets outside the scope are skipped with a
  warning before any packet is sent, and every connection is checked again
  on the IP address actually dialled. A name that matches a domain entry may
  not reach loopback, link-local (including cloud metadata addresses),
  private, CGNAT and similar internal ranges unless that IP or CIDR is also
  listed. Without `-scope` nothing is filtered.
- **Rate limit**: `-rate` is shared by every request and connection of a run.
- **No redirects followed**: 3xx responses are reported with `-> <Location>`.
- **No proxy**: proxy environment variables are ignored.
- TLS certificates are verified unless `-insecure` is given; bodies are read
  up to 1 MB.
- Output files are created with mode `0600` in directories with mode `0700`;
  an existing symlink in place of an output file is refused. Text from
  targets is cleaned of control characters, and CSV cells that could be read
  as spreadsheet formulas are prefixed with `'`.
- Requests carry the User-Agent `qwe/<version>`.

## Build from source

```sh
git clone https://github.com/Thailee2710/Quick-Web-Enum.git
cd Quick-Web-Enum
go build -trimpath -o qwe ./cmd/qwe           # prints "qwe dev ..." for -version
go build -trimpath -ldflags "-s -w -X github.com/Thailee2710/Quick-Web-Enum/internal/cli.Version=1.0.0" -o qwe ./cmd/qwe
GOOS=linux GOARCH=arm64 go build -trimpath -o dist/qwe_linux_arm64 ./cmd/qwe
```

The only dependency outside the standard library is
[gopdf](https://github.com/signintech/gopdf) for `report.pdf` (with the two
modules it uses); both wordlists and the PDF fonts are embedded.

### Development

```sh
go vet ./...
go test ./...
go test ./internal/cli -run TestPerfPaths1000 -v -args -qwe.perf   # timing test
```

Tests only use local servers on 127.0.0.1 and a fake resolver. Releases are
built by GoReleaser (`.goreleaser.yaml`) from a `v*` tag
(`.github/workflows/release.yml`).

To test the install scripts without GitHub, serve a fake release tree
(`latest/download/…` and `download/v<version>/…`) locally and point the
scripts at it with `QWE_DOWNLOAD_BASE` (testing only; it replaces
`https://github.com/Thailee2710/Quick-Web-Enum/releases`):

```sh
QWE_DOWNLOAD_BASE=http://127.0.0.1:8000 QWE_INSTALL_DIR=/tmp/qwe-test sh install.sh
```

## Migrating from v2 (Python)

The Python toolkit (`qwc`, `quick-web-enum`) is replaced by the `qwe` binary;
the last Python version stays available at the `v2-python` tag.

- `qwc check|resolve|ports|paths …` → `qwe check|resolve|ports|paths …`, with
  the same stdout formats and the same CSV header.
- Flags use one dash: `-timeout`, `-ports`, `-statuses`, `-insecure`
  (`--timeout` still works). `--input-file`/`-f` → `-l` (`-f` is kept as an
  alias), `--wordlist` → `-w`, `--output-dir` → `-o`.
- New: `qwe <target>` runs the whole pipeline and writes a report; `-scope`,
  `-rate`, `-c`, `-json`, `doctor`.
- Changed: redirects are reported, not followed; `paths` uses the first live
  scheme only and filters soft-404 responses; the default `paths` wordlist is
  the embedded `small` list (`-profile full` for `common`).

## License

MIT. See [LICENSE](LICENSE).

### Third-party

The full license texts are in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES),
which release archives include next to `LICENSE`.

| Component | License | Use |
|-----------|---------|-----|
| [signintech/gopdf](https://github.com/signintech/gopdf) v0.38.7 | MIT | writes `report.pdf` |
| [phpdave11/gofpdi](https://github.com/phpdave11/gofpdi) | MIT | gopdf dependency |
| [pkg/errors](https://github.com/pkg/errors) v0.8.1 | BSD-2-Clause | gofpdi dependency |
| [Noto Sans](https://github.com/notofonts/latin-greek-cyrillic) Regular and Bold (v2.015) | SIL Open Font License 1.1, see [internal/report/fonts/OFL.txt](internal/report/fonts/OFL.txt) | font embedded in `report.pdf`; source and hashes in [internal/report/fonts/SOURCE.md](internal/report/fonts/SOURCE.md) |
