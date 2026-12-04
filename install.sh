#!/bin/sh
# install.sh - install qwe (Quick-Web-Enum) from GitHub Releases.
#
#   curl -fsSL https://raw.githubusercontent.com/Thailee2710/Quick-Web-Enum/main/install.sh | sh
#
# Supported: macOS and Linux on amd64 (x86_64) or arm64 (aarch64).
# Windows: use install.ps1.
#
# Environment variables:
#   QWE_VERSION        install this release (e.g. 1.0.0 or v1.0.0) instead of
#                      the latest one
#   QWE_INSTALL_DIR    install directory (default: $HOME/.local/bin); sudo is
#                      never used
#   QWE_DOWNLOAD_BASE  FOR TESTING ONLY: replaces
#                      https://github.com/Thailee2710/Quick-Web-Enum/releases
#                      (e.g. http://127.0.0.1:8000 serving a fake release
#                      tree); leave unset for normal installs
#
# What it does:
#   1. downloads qwe_<os>_<arch>.tar.gz and checksums.txt (curl, else wget);
#   2. verifies the archive's SHA-256 against the exact checksums.txt line for
#      that file name (sha256sum, else shasum -a 256; with neither it stops);
#   3. extracts only the qwe binary into a temporary directory (removed on
#      exit) and copies it to the install directory with mode 755.
# Nothing downloaded is sourced or evaluated. The only downloaded file that
# is executed is the checksum-verified qwe binary, once, with -version, to
# print the installed version.
#
# The whole script runs from main, called on the last line, so a truncated
# download does nothing.

set -eu

DEFAULT_BASE="https://github.com/Thailee2710/Quick-Web-Enum/releases"

say() {
	printf '%s\n' "$*"
}

die() {
	printf 'qwe install: error: %s\n' "$*" >&2
	exit 1
}

have() {
	command -v "$1" >/dev/null 2>&1
}

# download URL FILE: fetch URL into FILE, failing on HTTP errors. Errors are
# not printed by curl/wget; the caller prints one message of its own.
# curl: -q (first argument) ignores ~/.curlrc; for an https base only https
# (also on redirects) and TLS 1.2 or newer are accepted.
# wget: --https-only is added for an https base when this wget supports it.
download() {
	if [ "$QWE_DL" = curl ]; then
		if [ "$QWE_HTTPS_ONLY" = 1 ]; then
			curl -q -fsL --proto '=https' --proto-redir '=https' --tlsv1.2 -o "$2" "$1"
		else
			curl -q -fsL -o "$2" "$1"
		fi
	elif [ "$QWE_HTTPS_ONLY" = 1 ] && [ "$QWE_WGET_HTTPS_ONLY" = 1 ]; then
		wget -q --https-only -O "$2" "$1"
	else
		wget -q -O "$2" "$1"
	fi
}

# wget_has_https_only: true when this wget lists --https-only in its help
# (GNU wget). Only the fixed help text is read; nothing is evaluated.
wget_has_https_only() {
	have grep || return 1
	wget --help 2>&1 | grep -q -e '--https-only'
}

# sha256 FILE: print the lowercase hex SHA-256 of FILE.
sha256() {
	if [ "$QWE_SHA" = sha256sum ]; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

cleanup() {
	if [ -n "${QWE_STAGED:-}" ]; then
		rm -f "$QWE_STAGED"
	fi
	if [ -n "${QWE_TMP:-}" ] && [ -d "$QWE_TMP" ]; then
		rm -rf "$QWE_TMP"
	fi
}

main() {
	QWE_TMP=""
	QWE_STAGED=""
	QWE_WGET_HTTPS_ONLY=0

	# --- platform -----------------------------------------------------------
	os_raw=$(uname -s)
	case $os_raw in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	MINGW* | MSYS* | CYGWIN* | Windows*)
		die "unsupported OS: $os_raw; on Windows use install.ps1 (see README)" ;;
	*) die "unsupported OS: $os_raw (supported: Darwin, Linux)" ;;
	esac
	arch_raw=$(uname -m)
	case $arch_raw in
	x86_64 | amd64) arch=amd64 ;;
	arm64 | aarch64) arch=arm64 ;;
	*) die "unsupported architecture: $arch_raw (supported: x86_64/amd64, arm64/aarch64)" ;;
	esac
	asset="qwe_${os}_${arch}.tar.gz"

	# --- tools --------------------------------------------------------------
	if have curl; then
		QWE_DL=curl
	elif have wget; then
		QWE_DL=wget
		printf '%s\n' "qwe install: warning: curl not found, using wget; installing curl is recommended (stricter TLS settings)" >&2
		if wget_has_https_only; then
			QWE_WGET_HTTPS_ONLY=1
		fi
	else
		die "neither curl nor wget found; install one of them and retry"
	fi
	if have sha256sum; then
		QWE_SHA=sha256sum
	elif have shasum; then
		QWE_SHA=shasum
	else
		die "no SHA-256 tool found (sha256sum or shasum); refusing to install without verifying the checksum"
	fi
	have tar || die "tar not found"
	have awk || die "awk not found"

	# --- source -------------------------------------------------------------
	base=${QWE_DOWNLOAD_BASE:-}
	QWE_HTTPS_ONLY=0
	if [ -z "$base" ]; then
		base=$DEFAULT_BASE
		QWE_HTTPS_ONLY=1
	else
		case $base in
		http://* | https://*) ;;
		*) die "QWE_DOWNLOAD_BASE must start with http:// or https:// (testing only)" ;;
		esac
		base=${base%/}
		say "Using QWE_DOWNLOAD_BASE=$base (testing only)"
		case $base in
		https://*) QWE_HTTPS_ONLY=1 ;;
		esac
	fi

	want=${QWE_VERSION:-}
	want=${want#v}
	if [ -n "$want" ]; then
		case $want in
		*[!0-9A-Za-z.+-]*) die "invalid QWE_VERSION: $want" ;;
		esac
		url_dir="$base/download/v$want"
	else
		url_dir="$base/latest/download"
	fi

	if [ -n "${QWE_INSTALL_DIR:-}" ]; then
		install_dir=$QWE_INSTALL_DIR
	else
		[ -n "${HOME:-}" ] || die "HOME is not set; set QWE_INSTALL_DIR"
		install_dir="$HOME/.local/bin"
	fi

	# --- download and verify ------------------------------------------------
	QWE_TMP=$(mktemp -d "${TMPDIR:-/tmp}/qwe-install.XXXXXX") || die "cannot create a temporary directory"
	trap cleanup EXIT
	trap 'exit 130' INT
	trap 'exit 143' TERM

	say "Downloading $url_dir/$asset"
	if ! download "$url_dir/$asset" "$QWE_TMP/$asset"; then
		if [ -n "$want" ]; then
			die "download failed: $url_dir/$asset (does release v$want exist for $os/$arch?)"
		fi
		die "download failed: $url_dir/$asset"
	fi
	if ! download "$url_dir/checksums.txt" "$QWE_TMP/checksums.txt"; then
		die "download failed: $url_dir/checksums.txt"
	fi

	# Exactly one line "<64 hex>  <asset>" must name the archive.
	matches=$(awk -v f="$asset" 'NF == 2 && $2 == f' "$QWE_TMP/checksums.txt" | awk 'END {print NR}')
	[ "$matches" = 1 ] || die "checksums.txt has $matches entries for $asset (want exactly 1); not installing"
	expected=$(awk -v f="$asset" 'NF == 2 && $2 == f {print $1}' "$QWE_TMP/checksums.txt")
	case $expected in
	*[!0-9a-f]* | "") die "malformed checksum for $asset in checksums.txt; not installing" ;;
	esac
	[ ${#expected} -eq 64 ] || die "malformed checksum for $asset in checksums.txt; not installing"
	actual=$(sha256 "$QWE_TMP/$asset")
	if [ "$actual" != "$expected" ]; then
		die "checksum mismatch for $asset (expected $expected, got $actual); not installing"
	fi
	say "Checksum OK (SHA-256 $actual)"

	# --- extract and install ------------------------------------------------
	mkdir "$QWE_TMP/x"
	tar -xzf "$QWE_TMP/$asset" -C "$QWE_TMP/x" qwe || die "cannot extract qwe from $asset"
	if [ ! -f "$QWE_TMP/x/qwe" ] || [ -L "$QWE_TMP/x/qwe" ]; then
		die "$asset does not contain a regular file named qwe"
	fi

	mkdir -p "$install_dir" || die "cannot create $install_dir"
	dest="$install_dir/qwe"
	[ ! -d "$dest" ] || die "$dest is a directory; not installing"
	# Stage under an unpredictable name (mktemp creates it exclusively) in
	# the install directory, then rename it over $dest in one step. The trap
	# removes the staged file on any failure or interrupt.
	QWE_STAGED=$(mktemp "$install_dir/.qwe.install.XXXXXX" 2>/dev/null) || {
		QWE_STAGED=""
		die "cannot write to $install_dir"
	}
	cp "$QWE_TMP/x/qwe" "$QWE_STAGED" || die "cannot write to $install_dir"
	chmod 755 "$QWE_STAGED" || die "cannot set mode 755 on the staged binary in $install_dir"
	mv -f "$QWE_STAGED" "$dest" || die "cannot install $dest"
	QWE_STAGED=""

	# Version: from the installed (verified) binary; falls back to QWE_VERSION.
	# The binary has passed the SHA-256 check above, so running it here is
	# trusted exactly as much as the user running qwe right after install.
	version=$("$dest" -version 2>/dev/null | awk 'NR == 1 {print $2}') || version=""
	if [ -z "$version" ]; then
		version=${want:-"(unknown version)"}
	fi

	case ":${PATH:-}:" in
	*":$install_dir:"*) ;;
	*)
		case ${SHELL:-} in
		*/fish) say "$install_dir is not in PATH; for this shell run: fish_add_path $install_dir" ;;
		*) say "$install_dir is not in PATH; for this shell run: export PATH=\"$install_dir:\$PATH\"" ;;
		esac
		;;
	esac
	say "qwe $version installed to $dest"
	say "Run 'qwe doctor' to check the installation."
}

main "$@"
