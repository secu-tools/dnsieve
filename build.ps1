# Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
# DNSieve build script for Windows PowerShell.
# See "Build Scripts" in docs/compilation.md for usage and flags.
#
# Filename convention:
#   dnsieve_<VERSION>-<OS>-<ARCH>[.exe]
param(
    [switch]$windows,
    [switch]$linux,
    [switch]$darwin,
    [switch]$amd64,
    [switch]$arm64,
    [switch]$all,
    [switch]$native,
    [switch]$test,
    [switch]$testall,
    [switch]$integration,
    [switch]$coverage,
    [switch]$clean,
    [switch]$deb,
    [switch]$rpm,
    [switch]$teste2e,
    [switch]$testsmoke,
    [switch]$testscripts,
    [switch]$testproviders,
    [switch]$testrfc,
    # Anything not matched above. build.sh rejects unknown flags; without
    # this PowerShell would silently ignore a typo and run a default build.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

# Show-Usage prints the same flag list as build.sh.
function Show-Usage {
    @"
Usage: build.ps1 [targets] [actions]

Targets:
  -windows -linux -darwin    select platform(s)
  -amd64 -arm64              select architecture(s)
  -all                       every platform and architecture
  -native                    this host's platform and architecture only

Actions:
  -test          unit tests + fuzz seed corpus
  -integration   integration tests
  -teste2e       end-to-end tests
  -testsmoke     smoke tests
  -testscripts   the build scripts, against a copy of the tree
  -testproviders live upstream provider tests (needs network)
  -testrfc       RFC compliance tests
  -testall       every suite above, in order
  -coverage      unit tests with an HTML coverage report
  -clean         remove build artifacts
  -deb -rpm      package linux builds (combine with -linux or -all)
"@ | Write-Host
}

if ($Rest) {
    Write-Host "Unknown argument: $($Rest -join ' ')"
    Write-Host ""
    Show-Usage
    exit 1
}

$Binary = "dnsieve"

# Outside a git checkout (a source tarball, or the copy the script tests build
# in) git writes to stderr. Errors are tolerated explicitly here so the lookup
# stays harmless if this script ever adopts $ErrorActionPreference = "Stop",
# under which a bare stderr write would end the run before it started.
$Commit = ""
$prevErrorAction = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try { $Commit = (git rev-parse --short HEAD 2>$null) } catch { $Commit = "" }
$ErrorActionPreference = $prevErrorAction
if (-not $Commit) { $Commit = "dev" }

# Read base version from version/version_base.txt
$VersionBaseFile = Join-Path $PSScriptRoot "version\version_base.txt"
if (Test-Path $VersionBaseFile) {
    $Version = (Get-Content $VersionBaseFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
}
if (-not $Version) { $Version = "1.0.0" }
if ($env:VERSION) { $Version = $env:VERSION }

# Auto-increment build number (or use BUILD_NUMBER env var to pin an exact value).
# Only the digits count, and a value with none is 0, which is what build.sh
# does with the same input; "007" is 7 on both.
$BuildNumberFile = Join-Path $PSScriptRoot "version\build_number.txt"
$SkipBuildNumberBump = $false
if ($env:BUILD_NUMBER) {
    $rawEnv = $env:BUILD_NUMBER -replace '[^0-9]', ''
    $BuildNumber = if ($rawEnv) { [int]$rawEnv } else { 0 }
    $SkipBuildNumberBump = $true
} else {
    $BuildNumber = 0
    if (Test-Path $BuildNumberFile) {
        $raw = (Get-Content $BuildNumberFile -Raw -ErrorAction SilentlyContinue).Trim() -replace '[^0-9]', ''
        if ($raw) { $BuildNumber = [int]$raw }
    }
}
# Take-BuildNumber is called only once a build is actually going to happen:
# this build takes the number the file holds and leaves the next one behind.
# It is NOT called for -test, -clean and the other actions, because a run that
# produces no binary must not consume a version.
function Take-BuildNumber {
    if ($SkipBuildNumberBump) { return }
    Set-Content $BuildNumberFile ($BuildNumber + 1)
}

$FullVersion = "$Version.$BuildNumber"
$Module = "github.com/secu-tools/dnsieve/internal/app"
$LDFlags = "-X ${Module}.version=$Version -X ${Module}.commit=$Commit -X ${Module}.buildNumber=$BuildNumber"
$BuildDir = "build"

Write-Host "DNSieve Build Script" -ForegroundColor Cyan
Write-Host "========================"
Write-Host "Version: $FullVersion"
Write-Host "Commit:  $Commit"

# -- Detect toolchain ------------------------------------------------

# Find-Nfpm returns the nfpm executable: the one on PATH, or the one go install
# leaves in GOBIN (GOPATH\bin by default), which is not always on PATH.
function Find-Nfpm {
    $cmd = Get-Command nfpm -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $gobin = (go env GOBIN)
    if (-not $gobin) { $gobin = Join-Path (go env GOPATH) "bin" }
    foreach ($name in "nfpm.exe", "nfpm") {
        $cand = Join-Path $gobin $name
        if (Test-Path $cand) { return $cand }
    }
    return $null
}

# nfpm (needed for -deb / -rpm packaging)
$NfpmAvailable = $false
$NfpmPath = Find-Nfpm
if ($NfpmPath) {
    $NfpmAvailable = $true
    Write-Host "nfpm:    found ($NfpmPath)" -ForegroundColor Green
} elseif ($deb.IsPresent -or $rpm.IsPresent) {
    Write-Host "nfpm:    not found -- auto-installing..." -ForegroundColor Yellow
    # The install's own output is kept, so a failure says why.
    go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest
    if ($LASTEXITCODE -ne 0) {
        Write-Host "nfpm:    auto-install failed" -ForegroundColor Red
        Write-Host "         Install manually: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest" -ForegroundColor Yellow
        exit 1
    }
    $NfpmPath = Find-Nfpm
    if (-not $NfpmPath) {
        Write-Host "nfpm:    installed, but not found in GOBIN or on PATH" -ForegroundColor Red
        exit 1
    }
    $NfpmAvailable = $true
    Write-Host "nfpm:    installed ($NfpmPath)" -ForegroundColor Green
}

Write-Host ""

# Helper: create $TEMP/dnsieve as the test temp root, redirect TEMP/TMP into it,
# and return a saved state for cleanup.
function Enter-TestTmp {
    $origTemp = $env:TEMP
    $origTmp  = $env:TMP
    $dnsTmp   = Join-Path $origTemp "dnsieve"
    New-Item -ItemType Directory -Path $dnsTmp -Force | Out-Null
    $env:TEMP = $dnsTmp
    $env:TMP  = $dnsTmp
    return @{ OrigTemp = $origTemp; OrigTmp = $origTmp; DnsTmp = $dnsTmp }
}

# Helper: restore TEMP/TMP and remove the dnsieve test temp tree.
function Exit-TestTmp($saved) {
    $env:TEMP = $saved.OrigTemp
    $env:TMP  = $saved.OrigTmp
    Remove-Item $saved.DnsTmp -Recurse -Force -ErrorAction SilentlyContinue
}

# Handle test/coverage/clean first
# Invoke-Suite <label> <scriptblock> -- run one suite, and end the script if it
# fails. The temp root must already be entered.
function Invoke-Suite($label, $saved, [scriptblock]$body) {
    Write-Host ""
    Write-Host "$label..." -ForegroundColor Cyan
    & $body
    if ($LASTEXITCODE -ne 0) {
        Exit-TestTmp $saved
        Write-Host "$label failed" -ForegroundColor Red
        exit 1
    }
}

if ($test) {
    Write-Host "Running unit tests + fuzz seed corpus..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "[1/2] Unit tests" $saved { go test -count=1 ./... }
    Invoke-Suite "[2/2] Fuzz seed corpus" $saved { go test -count=1 -run '^Fuzz' ./internal/... }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "All tests passed." -ForegroundColor Green
    exit 0
}

if ($integration) {
    Write-Host "Running integration tests..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "Integration tests" $saved { go test -tags integration -count=1 -timeout 120s ./tests/integration/ }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "Integration tests passed." -ForegroundColor Green
    exit 0
}

if ($testsmoke) {
    Write-Host "Running smoke tests..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "Smoke tests" $saved { go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/ }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "Smoke tests passed." -ForegroundColor Green
    exit 0
}

if ($teste2e) {
    Write-Host "Running e2e tests..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "E2E tests" $saved { go test -tags e2e -count=1 -timeout 600s ./tests/e2e/ }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "E2E tests passed." -ForegroundColor Green
    exit 0
}

if ($testproviders) {
    Write-Host "Running upstream provider tests (needs network)..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "Provider tests" $saved { go test -tags providers -count=1 -timeout 600s ./tests/providers/ }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "Provider tests passed." -ForegroundColor Green
    exit 0
}

if ($testrfc) {
    Write-Host "Running RFC compliance tests..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "RFC tests" $saved { go test -tags rfc -count=1 -timeout 600s ./tests/rfc/ }
    Exit-TestTmp $saved
    Write-Host ""
    Write-Host "RFC tests passed." -ForegroundColor Green
    exit 0
}

if ($testscripts) {
    Write-Host "Running build script tests..." -ForegroundColor Green
    # No temp redirection here: the suite controls TEMP itself so it can check
    # that the generated nfpm config does not outlive a run.
    go test -tags scripts -count=1 -timeout 900s ./tests/scripts/
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Build script tests failed" -ForegroundColor Red
        exit 1
    }
    Write-Host "Build script tests passed." -ForegroundColor Green
    exit 0
}

if ($testall) {
    Write-Host "Running full suite: unit -> fuzz -> integration -> smoke -> e2e -> build scripts..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "[1/6] Unit tests" $saved { go test -count=1 ./... }
    Invoke-Suite "[2/6] Fuzz seed corpus" $saved { go test -count=1 -run '^Fuzz' ./internal/... }
    Invoke-Suite "[3/6] Integration tests" $saved { go test -tags integration -count=1 -timeout 120s ./tests/integration/ }
    Invoke-Suite "[4/6] Smoke tests" $saved { go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/ }
    Invoke-Suite "[5/6] E2E tests" $saved { go test -tags e2e -count=1 -timeout 600s ./tests/e2e/ }
    Exit-TestTmp $saved
    # Not under the temp root, and last because it is by far the slowest.
    #
    # -testproviders and -testrfc are left out on purpose: both query live
    # upstream resolvers over the network, so they fail wherever outbound DNS
    # is filtered. -testall gates the release, and must not depend on that.
    Write-Host ""
    Write-Host "[6/6] Build script tests..." -ForegroundColor Cyan
    go test -tags scripts -count=1 -timeout 900s ./tests/scripts/
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Build script tests failed" -ForegroundColor Red
        exit 1
    }
    Write-Host ""
    Write-Host "Full test suite passed." -ForegroundColor Green
    exit 0
}

if ($coverage) {
    Write-Host "Running tests with coverage..." -ForegroundColor Green
    $saved = Enter-TestTmp
    Invoke-Suite "Coverage" $saved { go test -count=1 ./... -coverprofile=coverage.out }
    Exit-TestTmp $saved
    go tool cover -html=coverage.out -o coverage.html
    Write-Host "Coverage report: coverage.html" -ForegroundColor Green
    exit 0
}

if ($clean) {
    Write-Host "Cleaning..." -ForegroundColor Yellow
    Get-ChildItem -Path . -Filter "$Binary*" -File -ErrorAction SilentlyContinue | Remove-Item -Force
    Remove-Item $BuildDir -Recurse -ErrorAction SilentlyContinue
    Remove-Item coverage.out -ErrorAction SilentlyContinue
    Remove-Item coverage.html -ErrorAction SilentlyContinue
    Write-Host "Clean complete."
    exit 0
}

# Wipe build directory
if (Test-Path $BuildDir) {
    Remove-Item $BuildDir -Recurse -Force
}

# Determine platforms to build
$platforms = @()
$osExplicit  = $windows.IsPresent -or $linux.IsPresent -or $darwin.IsPresent
$archExplicit = $amd64.IsPresent -or $arm64.IsPresent

if ($native) {
    # -native: this host only, whatever it is.
    $hostOS = (go env GOOS)
    $hostArch = (go env GOARCH)
    if ($hostOS -notin @("windows", "linux", "darwin")) {
        Write-Host "Unsupported host platform: $hostOS" -ForegroundColor Red
        exit 1
    }
    if ($hostArch -notin @("amd64", "arm64")) {
        Write-Host "Unsupported host architecture: $hostArch" -ForegroundColor Red
        exit 1
    }
    $selectedOS = @($hostOS)
    $selectedArch = @($hostArch)
} elseif ($all) {
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @("amd64", "arm64")
} elseif ($osExplicit -and $archExplicit) {
    $selectedOS = @()
    if ($windows.IsPresent) { $selectedOS += "windows" }
    if ($linux.IsPresent)   { $selectedOS += "linux" }
    if ($darwin.IsPresent)  { $selectedOS += "darwin" }
    $selectedArch = @()
    if ($amd64.IsPresent) { $selectedArch += "amd64" }
    if ($arm64.IsPresent) { $selectedArch += "arm64" }
} elseif ($osExplicit) {
    $selectedOS = @()
    if ($windows.IsPresent) { $selectedOS += "windows" }
    if ($linux.IsPresent)   { $selectedOS += "linux" }
    if ($darwin.IsPresent)  { $selectedOS += "darwin" }
    $selectedArch = @("amd64", "arm64")
} elseif ($amd64.IsPresent -and -not $arm64.IsPresent) {
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @("amd64")
} elseif ($arm64.IsPresent -and -not $amd64.IsPresent) {
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @("arm64")
} elseif ($amd64.IsPresent -and $arm64.IsPresent) {
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @("amd64", "arm64")
} else {
    # Default: windows+linux, amd64 only
    $selectedOS = @("windows", "linux")
    $selectedArch = @("amd64")
}

$extMap = @{ "windows" = ".exe"; "linux" = ""; "darwin" = "" }
$dirMap = @{ "windows" = "windows"; "linux" = "linux"; "darwin" = "darwin" }

foreach ($os in $selectedOS) {
    foreach ($arch in $selectedArch) {
        $platforms += @{ GOOS = $os; GOARCH = $arch; Ext = $extMap[$os]; Dir = $dirMap[$os] }
    }
}

# A build is definitely happening now, so take the build number and leave the
# next one in the file.
Take-BuildNumber

Write-Host "Building $($platforms.Count) target(s)..." -ForegroundColor Green

# Clear-GoEnv drops the per-target variables so they do not outlive the script
# in the calling session, whichever way the script ends.
function Clear-GoEnv {
    Remove-Item Env:\GOOS, Env:\GOARCH, Env:\CGO_ENABLED -ErrorAction SilentlyContinue
}

# -- Build function ---------------------------------------------------
function Build-Target($p) {
    $outDir = "$BuildDir/$($p.Dir)"
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $output = "$outDir/${Binary}_${FullVersion}-$($p.GOOS)-$($p.GOARCH)$($p.Ext)"
    $env:GOOS = $p.GOOS
    $env:GOARCH = $p.GOARCH
    $env:CGO_ENABLED = "0"

    Write-Host "  Building $output..."

    $buildArgs = @("build", "-buildvcs=false", "-trimpath", "-ldflags", "$LDFlags -s -w", "-o", $output, "./")

    & go @buildArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    FAILED: $output" -ForegroundColor Red
        Remove-Item $output -ErrorAction SilentlyContinue
        Clear-GoEnv
        # A compile error ends the run, as it does in build.sh. A partial build
        # that went on to report "Build complete" would be shipped as if whole.
        exit 1
    }

    $origSize = (Get-Item $output).Length
    Write-Host "    -> $([math]::Round($origSize/1MB, 2)) MB" -ForegroundColor White
}

# -- nfpm packaging function -------------------------------------------
function Package-Nfpm([string]$binaryPath, [string]$goarch, [string]$format) {
    $archMap = @{
        "amd64" = if ($format -eq "deb") { "amd64" } else { "x86_64" }
        "arm64" = if ($format -eq "deb") { "arm64" } else { "aarch64" }
    }
    $pkgArch = $archMap[$goarch]
    if (-not $pkgArch) { $pkgArch = $goarch }

    $outDir = Split-Path $binaryPath
    $binName = (Get-Item $binaryPath).Name
    $pkgFile = "$outDir/${binName}.${format}"

    $nfpmYaml = @"
name: dnsieve
arch: $pkgArch
version: $FullVersion
maintainer: Jack L. (Cpt-JackL) <https://jack-l.com>
description: DNSieve - DNS Filtering Proxy with DoH, DoT, and plain DNS support
homepage: https://github.com/secu-tools/dnsieve
license: MIT
contents:
  - src: $($binaryPath.Replace('\', '/'))
    dst: /usr/bin/dnsieve
    file_info:
      mode: 0755
"@

    $tmpYaml = Join-Path $env:TEMP "nfpm_$(Get-Random).yaml"
    Set-Content -Path $tmpYaml -Value $nfpmYaml -Encoding UTF8

    Write-Host "  Packaging $pkgFile..." -ForegroundColor Magenta
    & $NfpmPath pkg --config $tmpYaml --packager $format --target $pkgFile
    $exitCode = $LASTEXITCODE
    Remove-Item $tmpYaml -ErrorAction SilentlyContinue

    if ($exitCode -ne 0) {
        Write-Host "    FAILED: $pkgFile" -ForegroundColor Red
        Clear-GoEnv
        exit 1
    }
    $size = (Get-Item $pkgFile).Length
    Write-Host "    -> $([math]::Round($size/1KB, 1)) KB" -ForegroundColor Magenta
}

# -- Main build loop --------------------------------------------------
foreach ($p in $platforms) {
    Build-Target $p
}

# -- Package Linux binaries with nfpm if -deb or -rpm requested --------
if ($NfpmAvailable -and ($deb.IsPresent -or $rpm.IsPresent)) {
    Write-Host ""
    Write-Host "Packaging Linux binaries..." -ForegroundColor Magenta

    $linuxBinaries = Get-ChildItem "$BuildDir/linux" -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^dnsieve_.*-linux-(amd64|arm64)$' }

    foreach ($bin in $linuxBinaries) {
        if ($bin.Name -match '-linux-(amd64|arm64)$') {
            $arch = $Matches[1]
            if ($deb.IsPresent) {
                Package-Nfpm $bin.FullName $arch "deb"
            }
            if ($rpm.IsPresent) {
                Package-Nfpm $bin.FullName $arch "rpm"
            }
        }
    }
}

# Reset environment
Clear-GoEnv

Write-Host ""
Write-Host "Build complete. Output in $BuildDir/" -ForegroundColor Green
Get-ChildItem $BuildDir -Recurse -File | ForEach-Object {
    Write-Host "  $($_.FullName.Replace((Get-Location).Path + '\', ''))"
}
