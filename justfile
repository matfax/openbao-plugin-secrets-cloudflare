set shell := ["bash", "-euo", "pipefail", "-c"]

# renovate: datasource=github-releases depName=golangci/golangci-lint
golangci_lint_version := "2.15.0"

# renovate: datasource=go depName=golang.org/x/tools
x_tools_version := "0.53.0"

# renovate: datasource=go depName=golang.org/x/vuln
govulncheck_version := "1.10.0"

tools := justfile_directory() / ".tools"
export PATH := tools + ":" + env('PATH')

# show the task surface
default:
    @just --list

# install the Go module dependencies and pinned local task tools into .tools/
setup:
    go mod download
    mkdir -p "{{ tools }}"
    GOBIN="{{ tools }}" go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v{{ golangci_lint_version }}
    GOBIN="{{ tools }}" go install golang.org/x/tools/cmd/deadcode@v{{ x_tools_version }}
    GOBIN="{{ tools }}" go install golang.org/x/vuln/cmd/govulncheck@v{{ govulncheck_version }}

# format Go source and this justfile in place
[group('check')]
fmt:
    golangci-lint fmt
    just --fmt

# verify Go source and this justfile are formatted without mutating files
[group('check')]
fmt-check:
    golangci-lint fmt --diff
    just --fmt --check

# run static analysis across default, integration and acceptance build tags
[group('check')]
[no-exit-message]
lint:
    golangci-lint config verify
    golangci-lint run ./...
    golangci-lint run --build-tags=integration,acceptance ./...
    @out="$(deadcode -test ./...)"; test -z "$out" || { printf '%s\n' "$out"; exit 1; }
    @out="$(deadcode -test -tags integration,acceptance ./...)"; test -z "$out" || { printf '%s\n' "$out"; exit 1; }

# verify this fork never re-imports the HashiCorp Vault SDK
[group('check')]
[no-exit-message]
verify-no-vault-sdk:
    ! grep -rn "hashicorp/vault" --include='*.go' .
    ! grep -n "hashicorp/vault" go.mod

# scan dependencies with the module's own Go toolchain, not govulncheck-action
[group('check')]
[no-exit-message]
audit:
    govulncheck ./...

# build a local development binary without release metadata
[group('build')]
build:
    CGO_ENABLED=0 go build -o openbao-plugin-secrets-cloudflare ./cmd/openbao-plugin-secrets-cloudflare

# run the test suite; pass an optional top-level test filter
[group('check')]
test filter="":
    go build ./...
    CGO_ENABLED=1 go test -race -coverprofile=coverage.out {{ if filter == "" { "./..." } else { "-run " + quote(filter) + " ./..." } }}

# renovate: datasource=github-releases depName=openbao/openbao
bao_version := "2.7.3"

# run the OpenBao integration suite against the pinned OpenBao release
[group('check')]
test-integration bao_version=bao_version:
    #!/usr/bin/env bash
    set -euo pipefail
    os=$(uname -s | tr '[:upper:]' '[:lower:]')
    case "$os" in
        linux|darwin) ;;
        *) echo "unsupported OS: $os" >&2; exit 1 ;;
    esac
    arch=$(uname -m)
    case "$arch" in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) echo "unsupported arch: $arch" >&2; exit 1 ;;
    esac
    version="{{ bao_version }}"
    tools_dir="$(pwd)/.tools/openbao-${version}"
    bao_bin="${tools_dir}/bao"
    tarball="openbao_${version}_${os}_${arch}.tar.gz"
    base_url="https://github.com/openbao/openbao/releases/download/v${version}"
    if [[ ! -x "$bao_bin" ]]; then
        mkdir -p "$tools_dir"
        curl -fsSL "${base_url}/${tarball}" -o "${tools_dir}/${tarball}"
        curl -fsSL "${base_url}/checksums.txt" -o "${tools_dir}/checksums.txt"
        expected=$(grep -E "^[0-9a-f]{64}[[:space:]]+${tarball}$" "${tools_dir}/checksums.txt")
        if [[ -z "$expected" ]]; then
            echo "checksum entry not found for ${tarball}" >&2
            exit 1
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "$tools_dir" && printf '%s\n' "$expected" | sha256sum -c -)
        else
            (cd "$tools_dir" && printf '%s\n' "$expected" | shasum -a 256 -c -)
        fi
        tar -xzf "${tools_dir}/${tarball}" -C "$tools_dir" bao
        chmod +x "$bao_bin"
    fi
    BAO_BIN="$bao_bin" go test -tags integration -count=1 -v ./integration

# run the full local pull-request gate
[group('check')]
check: fmt-check lint verify-no-vault-sdk audit test

# build the linux/amd64 binary and Containerfile image without pushing (needs Docker daemon and cross-compilation)
[group('build')]
image tag="openbao-plugin-secrets-cloudflare:dev":
    mkdir -p dist
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o dist/openbao-plugin-secrets-cloudflare_linux_amd64 ./cmd/openbao-plugin-secrets-cloudflare
    docker buildx build --load --platform linux/amd64 -t {{ tag }} -f Containerfile .

# run check plus image (Docker daemon, cross-compilation) and test-integration
[group('check')]
ci: check image test-integration
