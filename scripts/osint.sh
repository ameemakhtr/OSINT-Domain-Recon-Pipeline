#!/usr/bin/env bash
# Modular OSINT domain reconnaissance runner with strict input validation,
# passive-by-default safeguards, automatic deduplication, and Python report generation.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY_RUN=false
WITH_ACTIVE=false
OUT_BASE="${HOME}/osint_results"
WAYBACK_LIMIT=200

usage() {
    cat <<'EOF'
Usage: osint.sh [OPTIONS] <domain>

Options:
  --with-active         Enable authorized active probing steps (dnsrecon, whatweb, httprobe)
  --out-dir <path>      Base directory for outputs (default: ~/osint_results)
  --wayback-limit <n>   Maximum archived URLs to keep from waybackurls (default: 200)
  --dry-run             Validate domain and print execution plan without running network tools
  -h, --help            Show this help message
EOF
}

validate_domain() {
    local domain="$1"
    if [[ ! "$domain" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]]; then
        echo "[!] Invalid domain format: '$domain'" >&2
        echo "[!] Provide a bare hostname such as example.com without protocol or shell metacharacters." >&2
        exit 2
    fi
}

run_tool_step() {
    local label="$1"
    local bin_name="$2"
    local out_file="$3"
    shift 3

    if [[ "$DRY_RUN" == true ]]; then
        echo "[DRY-RUN] [${label}] $* > ${out_file}"
        return 0
    fi

    if ! command -v "$bin_name" >/dev/null 2>&1; then
        echo "[WARN] Skipping ${label}: '${bin_name}' is not installed on PATH." >&2
        : > "$out_file"
        return 0
    fi

    echo "[*] Running ${label}..."
    if ! "$@" > "$out_file" 2>"${out_file}.err"; then
        echo "[WARN] ${label} returned non-zero exit status; see ${out_file}.err" >&2
    elif [[ ! -s "${out_file}.err" ]]; then
        rm -f "${out_file}.err"
    fi
}

deduplicate_subdomains() {
    local domain="$1"
    local out_dir="$2"
    local raw_union="${out_dir}/subdomains_raw.txt"
    local unique_out="${out_dir}/subdomains_unique.txt"

    if [[ "$DRY_RUN" == true ]]; then
        echo "[DRY-RUN] Deduplicating subdomains into ${unique_out}"
        return 0
    fi

    : > "$raw_union"
    local src
    for src in "${out_dir}/assetfinder.txt" "${out_dir}/sublist3r.txt" "${out_dir}/amass.txt"; do
        if [[ -s "$src" ]]; then
            cat "$src" >> "$raw_union"
        fi
    done

    tr '[:upper:]' '[:lower:]' < "$raw_union" \
        | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e 's/^\*\.//' -e 's/\.$//' \
        | grep -E "(^|\.)${domain//./\\.}$" \
        | sort -u > "$unique_out" || true

    echo "[+] Unique in-scope subdomains: $(wc -l < "$unique_out")"
}

main() {
    local target=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --with-active)
                WITH_ACTIVE=true
                shift
                ;;
            --out-dir)
                [[ $# -lt 2 ]] && { echo "[!] --out-dir requires a value" >&2; exit 2; }
                OUT_BASE="$2"
                shift 2
                ;;
            --wayback-limit)
                [[ $# -lt 2 || ! "$2" =~ ^[0-9]+$ ]] && { echo "[!] --wayback-limit requires a positive integer" >&2; exit 2; }
                WAYBACK_LIMIT="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            -*)
                echo "[!] Unknown flag: $1" >&2
                usage >&2
                exit 2
                ;;
            *)
                if [[ -n "$target" ]]; then
                    echo "[!] Multiple domains supplied; pass exactly one target domain." >&2
                    exit 2
                fi
                target="${1,,}"
                shift
                ;;
        esac
    done

    if [[ -z "$target" ]]; then
        usage >&2
        exit 2
    fi

    validate_domain "$target"
    local out_dir="${OUT_BASE}/${target}"
    if [[ "$DRY_RUN" == false ]]; then
        mkdir -p "$out_dir"
    fi

    echo "[*] Target: ${target} | Mode: $([[ "$WITH_ACTIVE" == true ]] && echo "Passive + Authorized Active" || echo "Passive-Only")"
    echo "[*] Output directory: ${out_dir}"

    # Phase 1: Passive OSINT collection
    run_tool_step "WHOIS lookup" "whois" "${out_dir}/whois.txt" whois "$target"
    run_tool_step "DIG DNS records" "dig" "${out_dir}/dig.txt" dig "$target" ANY +noall +answer
    run_tool_step "Assetfinder passive subdomains" "assetfinder" "${out_dir}/assetfinder.txt" assetfinder --subs-only "$target"
    run_tool_step "Sublist3r OSINT subdomains" "sublist3r" "${out_dir}/sublist3r.console.log" sublist3r -d "$target" -o "${out_dir}/sublist3r.txt"
    run_tool_step "Amass passive enumeration" "amass" "${out_dir}/amass.txt" amass enum -passive -d "$target"

    deduplicate_subdomains "$target" "$out_dir"

    if [[ "$DRY_RUN" == true ]]; then
        echo "[DRY-RUN] [Waybackurls] echo ${target} | waybackurls | head -n ${WAYBACK_LIMIT} > ${out_dir}/waybackurls.txt"
    elif command -v waybackurls >/dev/null 2>&1; then
        echo "[*] Fetching archived URLs via waybackurls (limit: ${WAYBACK_LIMIT})..."
        printf '%s\n' "$target" | waybackurls | head -n "$WAYBACK_LIMIT" > "${out_dir}/waybackurls.txt" || true
    else
        echo "[WARN] Skipping waybackurls: binary not found." >&2
        : > "${out_dir}/waybackurls.txt"
    fi

    # Phase 2: Authorized active probes (opt-in only)
    if [[ "$WITH_ACTIVE" == true ]]; then
        run_tool_step "DNSRecon enumeration" "dnsrecon" "${out_dir}/dnsrecon.txt" dnsrecon -d "$target"
        run_tool_step "WhatWeb fingerprinting" "whatweb" "${out_dir}/whatweb.txt" whatweb -v "$target"
        if [[ "$DRY_RUN" == true ]]; then
            echo "[DRY-RUN] [Httprobe live hosts] httprobe < ${out_dir}/subdomains_unique.txt > ${out_dir}/httprobe.txt"
        elif command -v httprobe >/dev/null 2>&1 && [[ -s "${out_dir}/subdomains_unique.txt" ]]; then
            echo "[*] Probing live hosts via httprobe..."
            httprobe < "${out_dir}/subdomains_unique.txt" > "${out_dir}/httprobe.txt" || true
        else
            : > "${out_dir}/httprobe.txt"
        fi
    else
        echo "[*] Skipping active probing (dnsrecon/whatweb/httprobe). Pass --with-active if explicitly authorized."
    fi

    # Phase 3: Unified Python triage & Markdown/JSON reporting
    local py_bin=""
    if command -v python3 >/dev/null 2>&1; then
        py_bin="python3"
    elif command -v python >/dev/null 2>&1; then
        py_bin="python"
    fi

    if [[ "$DRY_RUN" == true ]]; then
        echo "[DRY-RUN] [Post-processing] python3 ${SCRIPT_DIR}/osint_analyzer.py --domain ${target} --input-dir ${out_dir}"
    elif [[ -n "$py_bin" && -f "${SCRIPT_DIR}/osint_analyzer.py" ]]; then
        "$py_bin" "${SCRIPT_DIR}/osint_analyzer.py" --domain "$target" --input-dir "$out_dir"
    fi
}

main "$@"
