# Compilation

## Prerequisites

- [Go](https://go.dev/dl/) -- see `go.mod` for the minimum required version
- Git (for version embedding)

## Quick Build

```bash
# Build for the current platform
go build -o dnsieve ./
```

## Build Scripts

All three scripts accept the same flags. Run the one for your OS:

| Platform | Command |
|---|---|
| Linux / macOS | `./build.sh [flags]` |
| Windows (PowerShell) | `.\build.ps1 [flags]` |
| Windows (CMD) | `build.cmd [flags]` (forwards to `build.ps1`) |

| Flag | Effect |
|---|---|
| `-windows` / `-linux` / `-darwin` | Select platform(s); combine freely |
| `-amd64` / `-arm64` | Select architecture(s); combine freely |
| `-all` | Build every platform/arch combination |
| `-native` | Build this host's platform/arch only |
| `-deb` / `-rpm` | Package linux builds as .deb/.rpm (combine with `-linux`) |
| `-test` | Run unit tests + fuzz seed corpus |
| `-integration` | Run integration tests |
| `-testsmoke` | Run smoke tests (builds a binary; needs network) |
| `-teste2e` | Run end-to-end tests (needs network) |
| `-testscripts` | Run the build scripts against a copy of the tree (slow) |
| `-testproviders` | Run live upstream provider tests (needs network) |
| `-testrfc` | Run RFC compliance tests |
| `-testall` | Run every suite above in order, except `-testproviders` and `-testrfc` |
| `-coverage` | Run unit tests with an HTML coverage report |
| `-clean` | Remove build artifacts |

Example: `./build.sh -linux -arm64 -deb` builds linux/arm64 and packages it as `.deb`.

For a quick local build, `./build.sh -native` produces just this machine's
binary under `build/<os>/`.

> [!NOTE]
> With no flags, all three scripts build windows/amd64 + linux/amd64. A platform
> flag alone builds both architectures, and an architecture flag alone builds all
> three platforms, darwin included. All builds use
> `CGO_ENABLED=0` (pure Go).

`-testproviders` and `-testrfc` are excluded from `-testall` because both query
live upstream resolvers (1.1.1.1, 9.9.9.9 and friends) over UDP and TCP. They
fail wherever outbound DNS is filtered, and `-testall` gates the release, so it
must not depend on that. Run them by hand on an unrestricted network.

## Version Embedding

Build scripts inject version info via ldflags:

```
-X github.com/secu-tools/dnsieve/internal/app.version=1.0.0
-X github.com/secu-tools/dnsieve/internal/app.commit=abc1234
-X github.com/secu-tools/dnsieve/internal/app.buildNumber=42
```

- `version/version_base.txt` holds the base semantic version (e.g. `1.0.0`).
- `version/build_number.txt` holds the number the next build or release takes.
  With 1006 in the file, the build is `1.0.0.1006` and the file becomes 1007.
  Test and clean actions take no number.
- Set `VERSION=1.2.3` or `BUILD_NUMBER=42` to override either for one build. A set
  build number leaves the file unchanged.

## go install

```bash
go install github.com/secu-tools/dnsieve@latest
```

When installed via `go install`, the version is resolved from Go's
`debug.BuildInfo` at runtime.

## Output Naming

Build artifacts follow the convention:

```
dnsieve_<VERSION>-<OS>-<ARCH>[.exe]
```

For example: `dnsieve_1.0.0.1001-linux-amd64`

## CGO

All builds use `CGO_ENABLED=0` for fully static binaries with no external
dependencies.
