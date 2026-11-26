#!/usr/bin/env bash
# Automated installer & environment verifier for the OSINT Domain Recon Pipeline.
# Supports Debian/Ubuntu/Kali Linux environments and supports --check-only dry verification.

set -euo pipefail

CHECK_ONLY=false
APT_PACKAGES=(whois dnsutils dnsrecon whatweb sublist3r amass golang-go python3)
GO_TOOLS=(
    "github.com/tomnomnom/assetfinder@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/tomnomnom/httprobe@latest"
)
REQUIRED_BINS=(whois dig dnsrecon whatweb sublist3r amass assetfinder waybackurls httprobe python3)

usage() {
    cat <<'EOF'
Usage: install.sh [--check-only]

Options:
  --check-only   Verify which OSINT dependencies are currently installed without modifying system packages
  -h, --help     Show this help message
EOF
}

check_tools() {
    local missing=0
    local bin
    echo "[*] Checking OSINT toolchain availability..."
    for bin in "${REQUIRED_BINS[@]}"; do
        if command -v "$bin" >/dev/null 2>&1; then
            printf '  [OK]      %-14s -> %s\n' "$bin" "$(command -v "$bin")"
        else
            printf '  [MISSING] %-14s\n' "$bin"
            missing=$((missing + 1))
        fi
    done
    echo "[*] Summary: $((${#REQUIRED_BINS[@]} - missing))/${#REQUIRED_BINS[@]} tools available."
    return "$missing"
}

link_go_binaries() {
    local go_bin
    go_bin="$(go env GOPATH 2>/dev/null || true)/bin"
    if [[ -z "$go_bin" || ! -d "$go_bin" ]]; then
        go_bin="${HOME}/go/bin"
    fi
    if [[ ! -d "$go_bin" ]]; then
        return 0
    fi

    local target_dir="/usr/local/bin"
    if [[ ! -w "$target_dir" ]]; then
        target_dir="${HOME}/.local/bin"
        mkdir -p "$target_dir"
    fi

    local tool
    for tool in assetfinder waybackurls httprobe; do
        if [[ -x "${go_bin}/${tool}" ]]; then
            ln -sf "${go_bin}/${tool}" "${target_dir}/${tool}"
            echo "[+] Linked ${tool} -> ${target_dir}/${tool}"
        fi
    done
}

main() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --check-only)
                CHECK_ONLY=true
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                echo "[!] Unknown option: $1" >&2
                usage >&2
                exit 2
                ;;
        esac
    done

    if [[ "$CHECK_ONLY" == true ]]; then
        check_tools || true
        exit 0
    fi

    if ! command -v apt-get >/dev/null 2>&1; then
        echo "[!] apt-get not found. Install tools manually on non-Debian platforms or use --check-only." >&2
        exit 1
    fi

    local sudo_cmd=""
    if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
        if command -v sudo >/dev/null 2>&1; then
            sudo_cmd="sudo"
        else
            echo "[!] Run as root or install sudo to perform system package installation." >&2
            exit 1
        fi
    fi

    echo "[*] Updating APT package index..."
    ${sudo_cmd} apt-get update -y
    echo "[*] Installing core APT dependencies..."
    ${sudo_cmd} apt-get install -y "${APT_PACKAGES[@]}"

    if command -v go >/dev/null 2>&1; then
        echo "[*] Installing Go-based passive & live-probe tools..."
        local pkg
        for pkg in "${GO_TOOLS[@]}"; do
            echo "    go install ${pkg}"
            go install "$pkg"
        done
        link_go_binaries
    fi

    check_tools
}

main "$@"
