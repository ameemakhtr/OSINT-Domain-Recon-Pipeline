# Automated OSINT Domain Reconnaissance & Exposure Pipeline

[![CI](https://github.com/ameemakhtr/OSINT-Domain-Recon-Pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/ameemakhtr/OSINT-Domain-Recon-Pipeline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Modular **passive-first** Open Source Intelligence (OSINT) toolchain and Python triage suite for automated **DNS/WHOIS discovery**, **multi-source subdomain deduplication**, **archived endpoint analysis**, **authorized active probing**, and structured JSON/Markdown reporting.

> **Author:** Ameem Akhtar  
> **Focus:** OSINT Recon Automation, Attack Surface Management & Secure Tooling

---

## Engineering Refactoring Highlights

This repository upgrades a baseline academic OSINT VM concept into a hardened, testable pipeline resolving common automation gaps:

| Component | Baseline Limitation | Hardened Implementation |
| :--- | :--- | :--- |
| **Input Validation & Safety** | Unvalidated target input and unconditional active scanning | Strict domain regex validation, `set -euo pipefail`, **passive-only default** (`--with-active` opt-in for `dnsrecon`/`whatweb`/`httprobe`) |
| **Tool Path Resilience** | Missing binaries or unlinked Go tools aborted execution | Safe `command -v` checks with structured warnings + Go binary linking in [`scripts/install.sh`](./scripts/install.sh) |
| **Subdomain Deduplication** | Manual filtering of overlapping `Assetfinder`, `Sublist3r`, and `Amass` outputs | Automated normalization, wildcard stripping, scope filtering, and source attribution in Bash & Python |
| **Actionable Reporting** | Unstructured raw `.txt` files only | Cross-platform [`scripts/osint_analyzer.py`](./scripts/osint_analyzer.py) generating `recon_summary.json` & `recon_report.md` with subdomain/URL risk triage |

---

## Architecture & Workflow

1. **Provisioning ([`scripts/install.sh`](./scripts/install.sh))**: Installs core Debian/Kali packages (`whois`, `dnsutils`, `dnsrecon`, `whatweb`, `sublist3r`, `amass`, `golang-go`, `python3`), compiles Go tools (`assetfinder`, `waybackurls`, `httprobe`), symlinks binaries, and supports `--check-only`.
2. **Collection ([`scripts/osint.sh`](./scripts/osint.sh))**:
   - **Passive Phase (Default):** `whois` -> `dig ANY` -> `assetfinder` -> `sublist3r` -> `amass -passive` -> `waybackurls` + subdomain deduplication (`subdomains_unique.txt`).
   - **Authorized Active Phase (`--with-active`):** `dnsrecon`, `whatweb`, and `httprobe` live-host verification.
3. **Triage & Reporting ([`scripts/osint_analyzer.py`](./scripts/osint_analyzer.py))**: Correlates discovered subdomains across sources, excludes out-of-scope domains, flags high-risk subdomain keywords (`admin`, `vpn`, `db`, `staging`, `dev`, `api`) and sensitive Wayback Machine paths (`.env`, `.bak`, `/swagger`, query tokens), and outputs JSON + Markdown exposure reports.

---

## Repository Structure

* [`scripts/install.sh`](./scripts/install.sh) — Debian/Kali toolchain installer & `--check-only` health check.
* [`scripts/osint.sh`](./scripts/osint.sh) — Safe, modular OSINT runner (`--dry-run`, `--with-active`, `--wayback-limit`).
* [`scripts/osint_analyzer.py`](./scripts/osint_analyzer.py) — Cross-platform output deduplicator, scope filter, risk classifier, and report generator.
* [`examples/sample_results/example-corp.test/`](./examples/sample_results/example-corp.test/) — Synthetic RFC 2606 `.test` sample dataset for reproducible offline testing.
* [`tests/test_osint_pipeline.py`](./tests/test_osint_pipeline.py) — Unit tests covering validation, deduplication, Wayback triage, report generation, and Bash syntax/dry-run verification.

---

## Verify Locally

```bash
# 1. Analyze synthetic RFC 2606 sample data into temporary output directory
python scripts/osint_analyzer.py --domain example-corp.test --input-dir examples/sample_results/example-corp.test --out-dir ./tmp_sample_report

# 2. Check Bash pipeline dry-run (Linux/macOS/Git Bash)
bash scripts/osint.sh --dry-run example-corp.test

# 3. Run unit tests
python -m unittest discover -s tests -v
```

---

## Legal & Ethical Scope

This toolkit is strictly for **educational lab exercises and explicitly authorized security assessments**. Passive lookups run by default; active probing flags (`--with-active`) must only be executed against domains you own or hold written authorization to test. All included sample fixtures use the RFC 2606 reserved `.test` TLD (`example-corp.test`) and non-routable `192.0.2.0/24` TEST-NET addresses.
