#!/usr/bin/env bash
# Copyright (c) 2020-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
# DNSieve build script for Linux/macOS.
# See "Build Scripts" in docs/compilation.md for usage and flags.
#
# Filename convention:
#   dnsieve_<VERSION>-<OS>-<ARCH>[.exe]
set -e

BINARY="dnsieve"
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo "dev")

# Read base version from version/version_base.txt (env VERSION overrides)
VERSION_BASE_FILE="$(dirname "$0")/version/version_base.txt"
if [ -z "${VERSION}" ] && [ -f "${VERSION_BASE_FILE}" ]; then
  VERSION=$(head -1 "${VERSION_BASE_FILE}" 2>/dev/null | tr -cd '0-9.')
fi
VERSION="${VERSION:-1.0.0}"

# Auto-increment build number (or use BUILD_NUMBER env var to pin an exact value)
BUILD_NUMBER_FILE="$(dirname "$0")/version/build_number.txt"
SKIP_BUILD_NUMBER_BUMP=false
if [ -n "${BUILD_NUMBER}" ]; then
  SKIP_BUILD_NUMBER_BUMP=true
else
  BUILD_NUMBER=0
  if [ -f "${BUILD_NUMBER_FILE}" ]; then
    BUILD_NUMBER=$(head -1 "${BUILD_NUMBER_FILE}" 2>/dev/null | tr -cd '0-9')
  fi
fi
# Decimal whatever the spelling. "08" would be read as octal by the arithmetic
# below and fail, and "007" would name the binary differently from build.ps1,
# which reads the same value as 7. Anything that is not digits counts as 0.
BUILD_NUMBER=$(printf '%s' "${BUILD_NUMBER}" | tr -cd '0-9')
BUILD_NUMBER=$((10#${BUILD_NUMBER:-0}))
# take_build_number is called only once a build is actually going to happen:
# this build takes the number the file holds and leaves the next one behind.
# It is NOT called for -test, -clean and the other actions, because a run that
# produces no binary must not consume a version.
take_build_number() {
  $SKIP_BUILD_NUMBER_BUMP && return 0
  printf '%s\n' "$((BUILD_NUMBER + 1))" > "${BUILD_NUMBER_FILE}"
}

FULL_VERSION="${VERSION}.${BUILD_NUMBER}"
MODULE="github.com/secu-tools/dnsieve/internal/app"
LDFLAGS="-X ${MODULE}.version=${VERSION} -X ${MODULE}.commit=${COMMIT} -X ${MODULE}.buildNumber=${BUILD_NUMBER} -s -w"
BUILD_DIR="build"

echo "DNSieve Build Script"
echo "========================"
echo "Version: ${FULL_VERSION}"
echo "Commit:  ${COMMIT}"
echo ""

# Parse arguments
BUILD_WINDOWS=false
BUILD_LINUX=false
BUILD_DARWIN=false
INCLUDE_AMD64=false
INCLUDE_ARM64=false
BUILD_NATIVE=false
RUN_TEST=false
RUN_TESTALL=false
RUN_COVERAGE=false
RUN_CLEAN=false
BUILD_DEB=false
BUILD_RPM=false
RUN_INTEGRATION=false
RUN_E2E=false
RUN_SMOKE=false
RUN_SCRIPTS=false
RUN_PROVIDERS=false
RUN_RFC=false
HAS_PLATFORM=false
HAS_ARCH=false

usage() {
  cat <<'USAGE'
Usage: build.sh [targets] [actions]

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
USAGE
}

for arg in "$@"; do
  case "$arg" in
    -windows)       BUILD_WINDOWS=true; HAS_PLATFORM=true ;;
    -linux)         BUILD_LINUX=true; HAS_PLATFORM=true ;;
    -darwin)        BUILD_DARWIN=true; HAS_PLATFORM=true ;;
    -amd64)         INCLUDE_AMD64=true; HAS_ARCH=true ;;
    -arm64)         INCLUDE_ARM64=true; HAS_ARCH=true ;;
    -all)           BUILD_WINDOWS=true; BUILD_LINUX=true; BUILD_DARWIN=true; INCLUDE_AMD64=true; INCLUDE_ARM64=true; HAS_PLATFORM=true; HAS_ARCH=true ;;
    -native)        BUILD_NATIVE=true; HAS_PLATFORM=true; HAS_ARCH=true ;;
    -test)          RUN_TEST=true ;;
    -testall)       RUN_TESTALL=true ;;
    -integration)   RUN_INTEGRATION=true ;;
    -teste2e)       RUN_E2E=true ;;
    -testsmoke)     RUN_SMOKE=true ;;
    -testscripts)   RUN_SCRIPTS=true ;;
    -testproviders) RUN_PROVIDERS=true ;;
    -testrfc)       RUN_RFC=true ;;
    -coverage)      RUN_COVERAGE=true ;;
    -clean)         RUN_CLEAN=true ;;
    -deb)           BUILD_DEB=true ;;
    -rpm)           BUILD_RPM=true ;;
    *)              echo "Unknown argument: $arg"; echo ""; usage; exit 1 ;;
  esac
done

# -- Test helpers -----------------------------------------------------
#
# Suites are run under a temp root of our own so a crashed test cannot leave
# files in the system temp directory. Call the enter/exit helpers directly --
# NOT with $(...) -- so the exports reach this shell.
_DNS_SAVED_TMPDIR=""
dns_test_tmp_enter() {
  _DNS_SAVED_TMPDIR="${TMPDIR:-/tmp}"
  # Strip a trailing slash: macOS sets TMPDIR with one, and appending would
  # produce a double slash that Go returns verbatim from os.TempDir().
  _DNS_SAVED_TMPDIR="${_DNS_SAVED_TMPDIR%/}"
  local dns_tmp="${_DNS_SAVED_TMPDIR}/dnsieve"
  mkdir -p "${dns_tmp}"
  export TMPDIR="${dns_tmp}"
  export TMP="${dns_tmp}"
  export TEMP="${dns_tmp}"
}

dns_test_tmp_exit() {
  local dns_tmp="${_DNS_SAVED_TMPDIR}/dnsieve"
  export TMPDIR="${_DNS_SAVED_TMPDIR}"
  unset TMP TEMP
  rm -rf "${dns_tmp}" 2>/dev/null || true
}

# run_suite <label> <command...> -- run one suite, and end the script if it
# fails. The temp root must already be entered.
run_suite() {
  local label="$1"; shift
  echo ""
  echo "${label}..."
  if ! "$@"; then
    dns_test_tmp_exit
    echo "${label} failed"
    exit 1
  fi
}

if $RUN_TEST; then
  echo "Running unit tests + fuzz seed corpus..."
  dns_test_tmp_enter
  run_suite "[1/2] Unit tests" go test -count=1 ./...
  run_suite "[2/2] Fuzz seed corpus" go test -count=1 -run '^Fuzz' ./internal/...
  dns_test_tmp_exit
  echo ""
  echo "All tests passed."
  exit 0
fi

if $RUN_INTEGRATION; then
  echo "Running integration tests..."
  dns_test_tmp_enter
  run_suite "Integration tests" go test -tags integration -count=1 -timeout 120s ./tests/integration/
  dns_test_tmp_exit
  echo ""
  echo "Integration tests passed."
  exit 0
fi

if $RUN_SMOKE; then
  echo "Running smoke tests..."
  dns_test_tmp_enter
  run_suite "Smoke tests" go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/
  dns_test_tmp_exit
  echo ""
  echo "Smoke tests passed."
  exit 0
fi

if $RUN_E2E; then
  echo "Running e2e tests..."
  dns_test_tmp_enter
  run_suite "E2E tests" go test -tags e2e -count=1 -timeout 600s ./tests/e2e/
  dns_test_tmp_exit
  echo ""
  echo "E2E tests passed."
  exit 0
fi

if $RUN_PROVIDERS; then
  echo "Running upstream provider tests (needs network)..."
  dns_test_tmp_enter
  run_suite "Provider tests" go test -tags providers -count=1 -timeout 600s ./tests/providers/
  dns_test_tmp_exit
  echo ""
  echo "Provider tests passed."
  exit 0
fi

if $RUN_RFC; then
  echo "Running RFC compliance tests..."
  dns_test_tmp_enter
  run_suite "RFC tests" go test -tags rfc -count=1 -timeout 600s ./tests/rfc/
  dns_test_tmp_exit
  echo ""
  echo "RFC tests passed."
  exit 0
fi

if $RUN_SCRIPTS; then
  echo "Running build script tests..."
  # No temp redirection here: the suite controls TMPDIR itself so it can check
  # that the generated nfpm config does not outlive a run.
  go test -tags scripts -count=1 -timeout 900s ./tests/scripts/ || { echo "Build script tests failed"; exit 1; }
  echo "Build script tests passed."
  exit 0
fi

if $RUN_TESTALL; then
  echo "Running full suite: unit -> fuzz -> integration -> smoke -> e2e -> build scripts..."
  dns_test_tmp_enter
  run_suite "[1/6] Unit tests" go test -count=1 ./...
  run_suite "[2/6] Fuzz seed corpus" go test -count=1 -run '^Fuzz' ./internal/...
  run_suite "[3/6] Integration tests" go test -tags integration -count=1 -timeout 120s ./tests/integration/
  run_suite "[4/6] Smoke tests" go test -buildvcs=false -tags smoke -count=1 -timeout 300s ./tests/smoke/
  run_suite "[5/6] E2E tests" go test -tags e2e -count=1 -timeout 600s ./tests/e2e/
  dns_test_tmp_exit
  # Not under the temp root, and last because it is by far the slowest.
  #
  # -testproviders and -testrfc are left out on purpose: both query live
  # upstream resolvers over the network, so they fail wherever outbound DNS is
  # filtered. -testall gates the release, and must not depend on that.
  echo ""
  echo "[6/6] Build script tests..."
  go test -tags scripts -count=1 -timeout 900s ./tests/scripts/ || { echo "Build script tests failed"; exit 1; }
  echo ""
  echo "Full test suite passed."
  exit 0
fi

if $RUN_COVERAGE; then
  echo "Running tests with coverage..."
  dns_test_tmp_enter
  run_suite "Coverage" go test -count=1 ./... -coverprofile=coverage.out
  dns_test_tmp_exit
  go tool cover -html=coverage.out -o coverage.html
  echo "Coverage report: coverage.html"
  exit 0
fi

if $RUN_CLEAN; then
  echo "Cleaning..."
  rm -f ${BINARY} ${BINARY}.exe ${BINARY}_*
  rm -rf "${BUILD_DIR}"
  rm -f coverage.out coverage.html
  echo "Clean complete."
  exit 0
fi

# -native: this host only, whatever it is.
if $BUILD_NATIVE; then
  HOST_GOOS=$(go env GOOS)
  HOST_GOARCH=$(go env GOARCH)
  case "${HOST_GOOS}" in
    windows) BUILD_WINDOWS=true ;;
    linux)   BUILD_LINUX=true ;;
    darwin)  BUILD_DARWIN=true ;;
    *)       echo "Unsupported host platform: ${HOST_GOOS}"; exit 1 ;;
  esac
  case "${HOST_GOARCH}" in
    amd64) INCLUDE_AMD64=true ;;
    arm64) INCLUDE_ARM64=true ;;
    *)     echo "Unsupported host architecture: ${HOST_GOARCH}"; exit 1 ;;
  esac
fi

# Default: build linux + windows amd64
if ! $HAS_PLATFORM; then
  BUILD_LINUX=true
  BUILD_WINDOWS=true
fi

if $BUILD_NATIVE; then
  : # already resolved above; do not widen the selection
elif $HAS_PLATFORM && ! $HAS_ARCH; then
  INCLUDE_AMD64=true
  INCLUDE_ARM64=true
elif $HAS_ARCH && ! $HAS_PLATFORM; then
  BUILD_WINDOWS=true
  BUILD_LINUX=true
  BUILD_DARWIN=true
elif ! $HAS_PLATFORM && ! $HAS_ARCH; then
  INCLUDE_AMD64=true
fi

# A build is definitely happening now, so take the build number and leave the
# next one in the file.
take_build_number

# Wipe build directory
rm -rf "${BUILD_DIR}"

# Collect platform/arch targets
declare -a TARGETS

if $BUILD_WINDOWS; then
  $INCLUDE_AMD64 && TARGETS+=("windows/amd64/.exe/windows")
  $INCLUDE_ARM64 && TARGETS+=("windows/arm64/.exe/windows")
fi

if $BUILD_LINUX; then
  $INCLUDE_AMD64 && TARGETS+=("linux/amd64//linux")
  $INCLUDE_ARM64 && TARGETS+=("linux/arm64//linux")
fi

if $BUILD_DARWIN; then
  $INCLUDE_AMD64 && TARGETS+=("darwin/amd64//darwin")
  $INCLUDE_ARM64 && TARGETS+=("darwin/arm64//darwin")
fi

echo "Building ${#TARGETS[@]} target(s)..."

# find_nfpm prints the nfpm executable: the one on PATH, or the one go install
# leaves in GOBIN (GOPATH/bin by default), which is not always on PATH.
find_nfpm() {
  if command -v nfpm 2>/dev/null; then
    return 0
  fi
  local gobin cand
  gobin=$(go env GOBIN 2>/dev/null)
  [ -z "$gobin" ] && gobin="$(go env GOPATH 2>/dev/null)/bin"
  for cand in "$gobin/nfpm" "$gobin/nfpm.exe"; do
    if [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

# Check for nfpm (needed for -deb / -rpm packaging)
NFPM_AVAILABLE=false
NFPM_BIN=""
if NFPM_BIN=$(find_nfpm); then
  NFPM_AVAILABLE=true
  echo "nfpm: found (${NFPM_BIN})"
elif $BUILD_DEB || $BUILD_RPM; then
  echo "nfpm: not found -- auto-installing..."
  # The install's own output is kept: when it fails, the reason has to be on
  # the screen, and under set -e a silenced failure would end the script with
  # nothing to explain it.
  if ! go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest; then
    echo "ERROR: nfpm auto-install failed"
    echo "  Install manually: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest"
    exit 1
  fi
  if ! NFPM_BIN=$(find_nfpm); then
    echo "ERROR: nfpm was installed but cannot be found in GOBIN or on PATH"
    exit 1
  fi
  NFPM_AVAILABLE=true
  echo "nfpm: installed (${NFPM_BIN})"
fi
echo ""

# Build helper: build_one <goos> <goarch> <ext> <subdir>
build_one() {
  local goos="$1" goarch="$2" ext="$3" subdir="$4"

  local outdir="${BUILD_DIR}/${subdir}"
  mkdir -p "${outdir}"
  local output="${outdir}/${BINARY}_${FULL_VERSION}-${goos}-${goarch}${ext}"

  echo "  Building ${output}..."

  if (
    export GOOS="${goos}" GOARCH="${goarch}" CGO_ENABLED="0"
    go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o "${output}" ./
  ); then
    return 0
  else
    echo "    FAILED: ${output}"
    rm -f "${output}"
    return 1
  fi
}

for target in "${TARGETS[@]}"; do
  IFS='/' read -r goos goarch ext subdir <<< "$target"
  build_one "$goos" "$goarch" "$ext" "$subdir"
done

# -- Package Linux binaries with nfpm if -deb or -rpm requested --------
package_nfpm() {
  local binary_path="$1" goarch="$2" format="$3"

  # Map Go arch to package arch
  local pkg_arch
  if [ "$format" = "deb" ]; then
    case "$goarch" in
      amd64) pkg_arch="amd64" ;;
      arm64) pkg_arch="arm64" ;;
      *)     pkg_arch="$goarch" ;;
    esac
  else
    case "$goarch" in
      amd64) pkg_arch="x86_64" ;;
      arm64) pkg_arch="aarch64" ;;
      *)     pkg_arch="$goarch" ;;
    esac
  fi

  local out_dir
  out_dir=$(dirname "$binary_path")
  local base_name
  base_name=$(basename "$binary_path")
  local pkg_file="${out_dir}/${base_name}.${format}"

  # Generate nfpm config. The X's must end the template: BSD mktemp, as on
  # macOS, takes anything after them literally and would reuse one fixed name
  # for every run.
  local tmp_yaml
  tmp_yaml=$(mktemp "${TMPDIR:-/tmp}/nfpm_XXXXXX") || return 1
  cat > "$tmp_yaml" <<NFPMEOF
name: dnsieve
arch: ${pkg_arch}
version: ${FULL_VERSION}
maintainer: "Jack L. (Cpt-JackL) <https://jack-l.com>"
description: "DNSieve - DNS Filtering Proxy with DoH, DoT, and plain DNS support"
homepage: "https://github.com/secu-tools/dnsieve"
license: MIT
contents:
  - src: ${binary_path}
    dst: /usr/bin/dnsieve
    file_info:
      mode: 0755
NFPMEOF

  echo "  Packaging ${pkg_file}..."
  if ! "$NFPM_BIN" pkg --config "$tmp_yaml" --packager "$format" --target "$pkg_file"; then
    rm -f "$tmp_yaml"
    echo "    FAILED: ${pkg_file}"
    return 1
  fi
  rm -f "$tmp_yaml"
  local size
  size=$(stat -f%z "$pkg_file" 2>/dev/null || stat -c%s "$pkg_file" 2>/dev/null || echo 0)
  echo "    -> ${size} bytes"
}

if $NFPM_AVAILABLE && ($BUILD_DEB || $BUILD_RPM); then
  echo ""
  echo "Packaging Linux binaries..."

  for bin in "${BUILD_DIR}"/linux/dnsieve_*; do
    [ -f "$bin" ] || continue
    case "$bin" in *.deb|*.rpm) continue ;; esac

    arch=""
    case "$bin" in
      *-linux-amd64*) arch="amd64" ;;
      *-linux-arm64*) arch="arm64" ;;
    esac
    [ -z "$arch" ] && continue

    # A package that failed to build ends the run, as a failed compile does:
    # the release ships whatever is in build/linux, and "Build complete" must
    # not be printed over a missing file.
    if $BUILD_DEB; then
      package_nfpm "$bin" "$arch" "deb" || exit 1
    fi
    if $BUILD_RPM; then
      package_nfpm "$bin" "$arch" "rpm" || exit 1
    fi
  done
fi

echo ""
echo "Build complete. Output in ${BUILD_DIR}/"
find "${BUILD_DIR}" -type f | sort
