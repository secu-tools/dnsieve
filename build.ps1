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
    [switch]$teste2e,
    [switch]$testsmoke,
    [switch]$testscripts,
    [switch]$testproviders,
    [switch]$testrfc,
    [switch]$coverage,
    [switch]$clean,
    [switch]$deb,
    [switch]$rpm,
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
  -testall       every suite above except -testproviders and -testrfc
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

# Put back by the finally block at the end, whichever way the script ends.
$savedEnv = @{}
foreach ($name in "TEMP", "TMP", "GOOS", "GOARCH", "CGO_ENABLED") {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
}
$TestTmp = ""

# Exit-TestTmp restores TEMP/TMP and removes the test temp folder, if any.
function Exit-TestTmp {
    if (-not $script:TestTmp) { return }
    $env:TEMP = $savedEnv["TEMP"]
    $env:TMP  = $savedEnv["TMP"]
    Remove-Item $script:TestTmp -Recurse -Force -ErrorAction SilentlyContinue
    $script:TestTmp = ""
}

# Work from the project's own folder, so git, go, build/ and -clean all act on
# this tree whatever folder the script is called from. The finally block at the
# end of the file puts the caller back, whichever way the script ends. The body
# is not indented, because a here-string has to close at the start of a line.
Push-Location -LiteralPath $PSScriptRoot
try {

# A cmdlet that fails ends the run, through the catch block at the end. What a
# native command writes to stderr does not; those are judged by exit code.
$ErrorActionPreference = "Continue"
$PSDefaultParameterValues = @{ "*:ErrorAction" = "Stop" }

# "dev" outside a git checkout, or without git.
$Commit = ""
try { $Commit = (git rev-parse --short HEAD 2>$null) } catch { $Commit = "" }
if (-not $Commit) { $Commit = "dev" }

# Read base version from version/version_base.txt (env VERSION overrides)
$VersionBaseFile = Join-Path $PSScriptRoot "version\version_base.txt"
if (Test-Path $VersionBaseFile) {
    $Version = (Get-Content $VersionBaseFile -ErrorAction SilentlyContinue | Select-Object -First 1) -replace '[^0-9.]', ''
}
if ($env:VERSION) { $Version = $env:VERSION }
if (-not $Version) { $Version = "1.0.0" }

# Auto-increment build number (or use BUILD_NUMBER env var to pin an exact value)
# When $env:BUILD_NUMBER is set, the file is NOT written -- callers manage versioning.
$BuildNumberFile = Join-Path $PSScriptRoot "version\build_number.txt"

# ConvertTo-BuildNumber keeps only the digits, and a value with none is 0, which
# is what build.sh does with the same input; "007" is 7 on both.
function ConvertTo-BuildNumber($text) {
    $digits = "$text" -replace '[^0-9]', ''
    if ($digits) { [int]$digits } else { 0 }
}

function Read-BuildNumber {
    ConvertTo-BuildNumber (Get-Content $BuildNumberFile -TotalCount 1 -ErrorAction SilentlyContinue)
}

$SkipBuildNumberBump = [bool]$env:BUILD_NUMBER
$BuildNumber = if ($SkipBuildNumberBump) { ConvertTo-BuildNumber $env:BUILD_NUMBER } else { Read-BuildNumber }

$Module = "github.com/secu-tools/dnsieve/internal/app"
$FullVersion = "$Version.$BuildNumber"
$BuildDir = "build"

# Take-BuildNumber is called only once a build is actually going to happen.
# This build takes the number the file holds and leaves the next one behind:
# the convention build.sh, the release workflow and the sibling projects
# share. Taking the number the file was bumped TO instead would stamp this
# build one ahead of the release built from the same starting file.
#
# It is NOT called for -test, -clean and the other actions: those build
# nothing, and a run that produces no binary must not consume a version.
#
# On Windows a named system Mutex keeps concurrent builds from taking the same
# number. Elsewhere PowerShell only emulates it, so the same steps run without it.
function Take-BuildNumber {
    if ($SkipBuildNumberBump) { return }
    $mtx = $null
    if ($env:OS -eq "Windows_NT") {
        $mtx = New-Object System.Threading.Mutex($false, "Global\DnsieveBuildNumber")
    }
    try {
        if ($mtx) { $null = $mtx.WaitOne() }
        # Read again under the lock: another build may have taken a number since.
        $script:BuildNumber = Read-BuildNumber
        Set-Content $BuildNumberFile ($script:BuildNumber + 1)
    } finally {
        if ($mtx) {
            $mtx.ReleaseMutex()
            $mtx.Dispose()
        }
    }
}

Write-Host "DNSieve Build Script" -ForegroundColor Cyan
Write-Host "========================"
Write-Host "Version: $FullVersion"
Write-Host "Commit:  $Commit"
Write-Host ""

# -- Test helpers -----------------------------------------------------
#
# Suites run under a temp folder of their own, so a crashed test cannot leave
# files in the system temp directory. Exit-TestTmp, at the top, removes it.
function Enter-TestTmp {
    $path = Join-Path ([System.IO.Path]::GetTempPath()) "${Binary}_$([System.IO.Path]::GetRandomFileName())"
    New-Item -ItemType Directory -Path $path | Out-Null
    $script:TestTmp = $path
    $env:TEMP = $path
    $env:TMP  = $path
}

# Invoke-Suite <label> <scriptblock> -- run one suite, and end the script if it
# fails.
function Invoke-Suite($label, [scriptblock]$body) {
    Write-Host ""
    Write-Host "$label..." -ForegroundColor Cyan
    & $body
    if ($LASTEXITCODE -ne 0) {
        Write-Host "$label failed" -ForegroundColor Red
        exit 1
    }
}

# Invoke-Single <label> <scriptblock> -- an action that is one suite and no more.
function Invoke-Single($label, [scriptblock]$body) {
    Enter-TestTmp
    Invoke-Suite $label $body
    Write-Host ""
    Write-Host "$label passed." -ForegroundColor Green
    exit 0
}

if ($test) {
    Enter-TestTmp
    Invoke-Suite "[1/2] Unit tests" { go test -count=1 ./... }
    Invoke-Suite "[2/2] Fuzz seed corpus" { go test -count=1 -run '^Fuzz' ./internal/... }
    Write-Host ""
    Write-Host "All tests passed." -ForegroundColor Green
    exit 0
}

if ($integration) { Invoke-Single "Integration tests" { go test -tags integration -count=1 -timeout 120s ./tests/integration/ } }
if ($testsmoke) { Invoke-Single "Smoke tests" { go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/ } }
if ($teste2e) { Invoke-Single "E2E tests" { go test -tags e2e -count=1 -timeout 600s ./tests/e2e/ } }
if ($testproviders) { Invoke-Single "Provider tests" { go test -tags providers -count=1 -timeout 600s ./tests/providers/ } }
if ($testrfc) { Invoke-Single "RFC tests" { go test -tags rfc -count=1 -timeout 600s ./tests/rfc/ } }

if ($testscripts) {
    # No temp folder here: the suite controls TEMP itself so it can check that
    # the generated nfpm config does not outlive a run.
    Invoke-Suite "Build script tests" { go test -tags scripts -count=1 -timeout 900s ./tests/scripts/ }
    Write-Host ""
    Write-Host "Build script tests passed." -ForegroundColor Green
    exit 0
}

if ($testall) {
    Write-Host "Running full suite: unit -> fuzz -> integration -> smoke -> e2e -> build scripts..." -ForegroundColor Green
    Enter-TestTmp
    Invoke-Suite "[1/6] Unit tests" { go test -count=1 ./... }
    Invoke-Suite "[2/6] Fuzz seed corpus" { go test -count=1 -run '^Fuzz' ./internal/... }
    Invoke-Suite "[3/6] Integration tests" { go test -tags integration -count=1 -timeout 120s ./tests/integration/ }
    Invoke-Suite "[4/6] Smoke tests" { go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/ }
    Invoke-Suite "[5/6] E2E tests" { go test -tags e2e -count=1 -timeout 600s ./tests/e2e/ }
    Exit-TestTmp
    # Outside the temp folder, as for -testscripts, and last because it is by far
    # the slowest.
    #
    # -testproviders and -testrfc are left out on purpose: both query live
    # upstream resolvers over the network, so they fail wherever outbound DNS is
    # filtered. -testall gates the release, and must not depend on that.
    Invoke-Suite "[6/6] Build script tests" { go test -tags scripts -count=1 -timeout 900s ./tests/scripts/ }
    Write-Host ""
    Write-Host "Full test suite passed." -ForegroundColor Green
    exit 0
}

if ($coverage) {
    # Quoted, because Windows PowerShell splits a bare -name=file.ext at the dot.
    Enter-TestTmp
    Invoke-Suite "Tests with coverage" { go test -count=1 ./... "-coverprofile=coverage.out" }
    Invoke-Suite "Coverage report" { go tool cover "-html=coverage.out" -o coverage.html }
    Write-Host "Coverage report: coverage.html" -ForegroundColor Green
    exit 0
}

if ($clean) {
    Write-Host "Cleaning..." -ForegroundColor Yellow
    # The same names build.sh removes. "$Binary*" would also take unrelated files
    # that only start with the project name.
    Get-ChildItem -Path . -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $Binary -or $_.Name -eq "$Binary.exe" -or $_.Name -like "${Binary}_*" } |
        Remove-Item -Force
    Remove-Item $BuildDir -Recurse -ErrorAction SilentlyContinue
    Remove-Item coverage.out -ErrorAction SilentlyContinue
    Remove-Item coverage.html -ErrorAction SilentlyContinue
    Write-Host "Clean complete."
    exit 0
}

# Determine platforms to build
$osExplicit   = $windows.IsPresent -or $linux.IsPresent -or $darwin.IsPresent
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
} elseif ($osExplicit) {
    $selectedOS = @()
    if ($windows.IsPresent) { $selectedOS += "windows" }
    if ($linux.IsPresent)   { $selectedOS += "linux" }
    if ($darwin.IsPresent)  { $selectedOS += "darwin" }
    $selectedArch = @()
    if ($amd64.IsPresent) { $selectedArch += "amd64" }
    if ($arm64.IsPresent) { $selectedArch += "arm64" }
    # A platform with no architecture means every architecture.
    if (-not $archExplicit) { $selectedArch = @("amd64", "arm64") }
} elseif ($archExplicit) {
    # An architecture with no platform means every platform.
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @()
    if ($amd64.IsPresent) { $selectedArch += "amd64" }
    if ($arm64.IsPresent) { $selectedArch += "arm64" }
} else {
    # Default: windows+linux, amd64 only
    $selectedOS = @("windows", "linux")
    $selectedArch = @("amd64")
}

$extMap = @{ "windows" = ".exe"; "linux" = ""; "darwin" = "" }

$platforms = @()
foreach ($os in $selectedOS) {
    foreach ($arch in $selectedArch) {
        $platforms += @{ GOOS = $os; GOARCH = $arch; Ext = $extMap[$os]; Dir = $os }
    }
}

# A build is definitely happening now, so take the build number and leave the
# next one in the file.
Take-BuildNumber
$FullVersion = "$Version.$BuildNumber"
$LDFlags = "-X ${Module}.version=$Version -X ${Module}.commit=$Commit -X ${Module}.buildNumber=$BuildNumber -s -w"

# Wipe build directory
if (Test-Path $BuildDir) {
    Remove-Item $BuildDir -Recurse -Force
}

Write-Host "Building $($platforms.Count) target(s)..." -ForegroundColor Green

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

# nfpm is needed only for -deb / -rpm packaging
if ($deb -or $rpm) {
    $NfpmPath = Find-Nfpm
    if ($NfpmPath) {
        Write-Host "nfpm: found ($NfpmPath)" -ForegroundColor Green
    } else {
        Write-Host "nfpm: not found -- auto-installing..." -ForegroundColor Yellow
        # The install's own output is kept, so a failure says why.
        go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: nfpm auto-install failed" -ForegroundColor Red
            Write-Host "  Install manually: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest" -ForegroundColor Yellow
            exit 1
        }
        $NfpmPath = Find-Nfpm
        if (-not $NfpmPath) {
            Write-Host "ERROR: nfpm was installed but cannot be found in GOBIN or on PATH" -ForegroundColor Red
            exit 1
        }
        Write-Host "nfpm: installed ($NfpmPath)" -ForegroundColor Green
    }
}
Write-Host ""

# Linux binaries built by this run, for packaging.
$LinuxBuilt = @()

# Build helper: Build-Target <platform>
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

    $buildArgs = @("build", "-buildvcs=false", "-trimpath", "-ldflags", $LDFlags, "-o", $output, "./")
    & go @buildArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    FAILED: $output" -ForegroundColor Red
        Remove-Item $output -ErrorAction SilentlyContinue
        # A compile error ends the run, as it does in build.sh. A partial build
        # that went on to report "Build complete" would be shipped as if whole.
        exit 1
    }

    $built = Get-Item $output
    Write-Host "    -> $($built.Length) bytes"
    if ($p.GOOS -eq "linux") {
        $script:LinuxBuilt += @{ Path = $built.FullName; Arch = $p.GOARCH }
    }
}

# -- Package Linux binaries with nfpm if -deb or -rpm requested --------
function Package-Nfpm([string]$binaryPath, [string]$goarch, [string]$format) {
    # Map Go arch to package arch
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
name: $Binary
arch: $pkgArch
version: $FullVersion
maintainer: "Jack L. (Cpt-JackL) <https://jack-l.com>"
description: "DNSieve - DNS Filtering Proxy with DoH, DoT, and plain DNS support"
homepage: "https://github.com/secu-tools/$Binary"
license: MIT
contents:
  - src: $($binaryPath.Replace('\', '/'))
    dst: /usr/bin/$Binary
    file_info:
      mode: 0755
"@

    # GetTempPath has a fallback for when TEMP is not set; $env:TEMP has none.
    $tmpYaml = Join-Path ([System.IO.Path]::GetTempPath()) "nfpm_$(Get-Random).yaml"
    Set-Content -Path $tmpYaml -Value $nfpmYaml -Encoding UTF8

    Write-Host "  Packaging $pkgFile..."
    & $NfpmPath pkg --config $tmpYaml --packager $format --target $pkgFile
    $exitCode = $LASTEXITCODE
    Remove-Item $tmpYaml -ErrorAction SilentlyContinue

    if ($exitCode -ne 0) {
        Write-Host "    FAILED: $pkgFile" -ForegroundColor Red
        # A package that failed to build ends the run, as a failed compile does.
        exit 1
    }
    $size = (Get-Item $pkgFile).Length
    Write-Host "    -> $size bytes"
}

# -- Main build loop --------------------------------------------------
foreach ($p in $platforms) {
    Build-Target $p
}

if ($deb -or $rpm) {
    Write-Host ""
    Write-Host "Packaging Linux binaries..."

    foreach ($bin in $LinuxBuilt) {
        if ($deb) { Package-Nfpm $bin.Path $bin.Arch "deb" }
        if ($rpm) { Package-Nfpm $bin.Path $bin.Arch "rpm" }
    }
}

Write-Host ""
Write-Host "Build complete. Output in $BuildDir/" -ForegroundColor Green
Get-ChildItem $BuildDir -Recurse -File | Sort-Object FullName | ForEach-Object {
    Write-Host "  $($_.FullName.Replace((Get-Location).Path + '\', ''))"
}
} catch {
    # Without this an unexpected error would end the script with exit code 0,
    # and a build that stopped half way would pass for a good one.
    Write-Host "ERROR: $_" -ForegroundColor Red
    Write-Host $_.InvocationInfo.PositionMessage
    exit 1
} finally {
    Exit-TestTmp
    foreach ($name in $savedEnv.Keys) {
        Remove-Item "Env:\$name" -ErrorAction SilentlyContinue
        if ($null -ne $savedEnv[$name]) { Set-Item "Env:\$name" $savedEnv[$name] }
    }
    Pop-Location
}
