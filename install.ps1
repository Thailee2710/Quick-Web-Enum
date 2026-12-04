# install.ps1 - install qwe (Quick-Web-Enum) on Windows from GitHub Releases.
#
#   irm https://raw.githubusercontent.com/Thailee2710/Quick-Web-Enum/main/install.ps1 | iex
#
# Works with Windows PowerShell 5.1 and PowerShell 7. Supported: Windows amd64
# (arm64 is not supported yet). macOS/Linux: use install.sh.
#
# Environment variables:
#   QWE_VERSION        install this release (e.g. 1.0.0 or v1.0.0) instead of
#                      the latest one
#   QWE_INSTALL_DIR    install directory (default: %LOCALAPPDATA%\Programs\qwe)
#   QWE_DOWNLOAD_BASE  FOR TESTING ONLY: replaces
#                      https://github.com/Thailee2710/Quick-Web-Enum/releases
#                      (e.g. http://127.0.0.1:8000 serving a fake release
#                      tree); leave unset for normal installs
#
# What it does:
#   1. downloads qwe_windows_amd64.zip and checksums.txt;
#   2. verifies the zip's SHA-256 (Get-FileHash) against the exact
#      checksums.txt line for that file name; stops on any mismatch;
#   3. extracts only qwe.exe into a temporary directory (removed afterwards),
#      copies it to the install directory and adds that directory to the
#      USER Path if it is missing (the Machine Path is never touched).
# Nothing downloaded is evaluated. The only downloaded file that is executed
# is the checksum-verified qwe.exe, once, with -version, to print the
# installed version.
#
# Everything runs inside Install-Qwe, called on the last line, so preference
# variables do not leak into the calling session and a truncated script does
# nothing.

function Install-Qwe {
    [CmdletBinding()]
    param()

    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    Set-StrictMode -Version 2.0

    $defaultBase = 'https://github.com/Thailee2710/Quick-Web-Enum/releases'

    # --- platform -----------------------------------------------------------
    if ($PSVersionTable.PSEdition -eq 'Core' -and -not $IsWindows) {
        throw 'qwe install: this script is for Windows; on macOS/Linux use install.sh'
    }
    $arch = $null
    try {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    } catch {
        $arch = $env:PROCESSOR_ARCHITEW6432
        if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    }
    switch -Regex ($arch) {
        '^(X64|AMD64)$' { break }
        '^(Arm64|ARM64)$' { throw 'qwe install: Windows arm64 is not supported yet (only amd64 builds are published)' }
        default { throw "qwe install: unsupported architecture: $arch (supported: amd64)" }
    }
    $asset = 'qwe_windows_amd64.zip'

    # PowerShell 5.1 may default to TLS 1.0/1.1.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    # --- source -------------------------------------------------------------
    $base = $env:QWE_DOWNLOAD_BASE
    if ($base) {
        if ($base -notmatch '^https?://') {
            throw 'qwe install: QWE_DOWNLOAD_BASE must start with http:// or https:// (testing only)'
        }
        $base = $base.TrimEnd('/')
        Write-Host "Using QWE_DOWNLOAD_BASE=$base (testing only)"
    } else {
        $base = $defaultBase
    }

    $want = ''
    if ($env:QWE_VERSION) { $want = $env:QWE_VERSION -replace '^v', '' }
    if ($want) {
        if ($want -notmatch '^[0-9A-Za-z.+-]+$') { throw "qwe install: invalid QWE_VERSION: $want" }
        $urlDir = "$base/download/v$want"
    } else {
        $urlDir = "$base/latest/download"
    }

    if ($env:QWE_INSTALL_DIR) {
        $installDir = $env:QWE_INSTALL_DIR
    } else {
        if (-not $env:LOCALAPPDATA) { throw 'qwe install: LOCALAPPDATA is not set; set QWE_INSTALL_DIR' }
        $installDir = Join-Path $env:LOCALAPPDATA 'Programs\qwe'
    }

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('qwe-install-' + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        # --- download and verify --------------------------------------------
        $zip = Join-Path $tmp $asset
        $sums = Join-Path $tmp 'checksums.txt'
        foreach ($pair in @(@("$urlDir/$asset", $zip), @("$urlDir/checksums.txt", $sums))) {
            Write-Host "Downloading $($pair[0])"
            try {
                Invoke-WebRequest -Uri $pair[0] -OutFile $pair[1] -UseBasicParsing
            } catch {
                $hint = ''
                if ($want) { $hint = " (does release v$want exist?)" }
                throw "qwe install: download failed: $($pair[0])$hint - $($_.Exception.Message)"
            }
        }

        # Exactly one line "<64 hex>  <asset>" must name the zip.
        $expected = @()
        foreach ($line in Get-Content -LiteralPath $sums) {
            if ($line -cmatch '^([0-9a-f]{64})  (\S+)$' -and $Matches[2] -ceq $asset) {
                $expected += $Matches[1]
            }
        }
        if ($expected.Count -ne 1) {
            throw "qwe install: checksums.txt has $($expected.Count) entries for $asset (want exactly 1); not installing"
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
        if ($actual -cne $expected[0]) {
            throw "qwe install: checksum mismatch for $asset (expected $($expected[0]), got $actual); not installing"
        }
        Write-Host "Checksum OK (SHA-256 $actual)"

        # --- extract only qwe.exe -------------------------------------------
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $exeTmp = Join-Path $tmp 'qwe.exe'
        $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $entries = @($archive.Entries | Where-Object { $_.FullName -ceq 'qwe.exe' })
            if ($entries.Count -ne 1) { throw "qwe install: $asset does not contain exactly one qwe.exe" }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entries[0], $exeTmp, $true)
        } finally {
            $archive.Dispose()
        }

        # --- install ----------------------------------------------------------
        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        $dest = Join-Path $installDir 'qwe.exe'
        # Stage under a random name, created exclusively (CreateNew fails if
        # the name exists), then move it over $dest. The staged file is
        # removed on any failure.
        $staged = Join-Path $installDir ('.qwe.install.' + [System.IO.Path]::GetRandomFileName() + '.exe')
        $created = $false
        $installed = $false
        try {
            $src = [System.IO.File]::OpenRead($exeTmp)
            try {
                $dst = New-Object System.IO.FileStream($staged, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                $created = $true
                try {
                    $src.CopyTo($dst)
                } finally {
                    $dst.Dispose()
                }
            } finally {
                $src.Dispose()
            }
            try {
                Move-Item -LiteralPath $staged -Destination $dest -Force
            } catch {
                throw "qwe install: cannot replace $dest (is qwe running?) - $($_.Exception.Message)"
            }
            $installed = $true
        } finally {
            if ($created -and -not $installed) {
                Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            }
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }

    # --- user PATH ------------------------------------------------------------
    # Read and write HKCU\Environment directly so %VAR% entries and the value
    # type (REG_EXPAND_SZ) are preserved; the Machine Path is not touched.
    $full = (Get-Item -LiteralPath $installDir).FullName.TrimEnd('\')
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    try {
        $raw = $key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $parts = @()
        if ($raw) { $parts = @($raw -split ';' | Where-Object { $_ -ne '' }) }
        $present = $false
        foreach ($p in $parts) {
            $expanded = [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\')
            if ($expanded -ieq $full) { $present = $true }
        }
        $pathAdded = $false
        if (-not $present) {
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($raw) { $kind = $key.GetValueKind('Path') }
            $key.SetValue('Path', (($parts + $full) -join ';'), $kind)
            $pathAdded = $true
        }
    } finally {
        $key.Close()
    }
    if ($pathAdded) {
        # Setting and removing a dummy user variable broadcasts
        # WM_SETTINGCHANGE so new terminals see the new Path.
        [Environment]::SetEnvironmentVariable('QWE_INSTALL_REFRESH', '1', 'User')
        [Environment]::SetEnvironmentVariable('QWE_INSTALL_REFRESH', $null, 'User')
    }

    # Version: from the installed (verified) binary; falls back to QWE_VERSION.
    # The binary has passed the SHA-256 check above, so running it here is
    # trusted exactly as much as the user running qwe right after install.
    $version = ''
    try {
        $out = & $dest -version 2>$null | Select-Object -First 1
        if ($out) { $version = (-split $out)[1] }
    } catch {
        $version = ''
    }
    if (-not $version) {
        if ($want) { $version = $want } else { $version = '(unknown version)' }
    }

    if ($pathAdded) {
        Write-Host "Added $full to your user Path. Open a new terminal to use qwe."
    }
    Write-Host "qwe $version installed to $dest"
    Write-Host "Run 'qwe doctor' to check the installation."
}

Install-Qwe
