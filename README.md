# Automated OSINT Domain Reconnaissance & Exposure Pipeline

[![CI](https://github.com/ameemakhtr/OSINT-Domain-Recon-Pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/ameemakhtr/OSINT-Domain-Recon-Pipeline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

Modular **passive-first** Open Source Intelligence (OSINT) domain reconnaissance workflow, pairing established CLI recon tools (`WHOIS`, `DIG`, `Assetfinder`, `Sublist3r`, `Amass`, `Waybackurls`, `DNSRecon`, `WhatWeb`, `Httprobe`) with supporting Bash/Python verification and deduplication helpers.

> **Author:** Ameem Akhtar  
> **Focus:** OSINT Recon Workflows, Legal/Ethical Passive Scope & Exposure Triage

---

## Problem Statement & Motivation

Multi-tool OSINT workflows commonly require manually deduping overlapping subdomain files, risk unintended active probing against out-of-scope domains, fail silently on missing binaries, and leave analysts sifting through unstructured `.txt` logs. This project turns an ad-hoc reconnaissance workflow into a validated, passive-by-default Bash and Python pipeline that prioritizes exposed assets cleanly.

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

* **Core Recon Scripts:**
  * [`scripts/install.sh`](./scripts/install.sh) — Debian/Kali dependency installer & `--check-only` check.
  * [`scripts/osint.sh`](./scripts/osint.sh) — Passive-first OSINT recon runner (`--dry-run`, opt-in `--with-active`).
* **Supporting Triage Helper & Offline Fixtures:**
  * [`scripts/osint_analyzer.py`](./scripts/osint_analyzer.py) — Supporting output deduplicator, scope filter, and report generator.
  * [`examples/sample_results/example-corp.test/`](./examples/sample_results/example-corp.test/) — Synthetic RFC 2606 `.test` sample dataset for reproducible offline testing.
  * [`tests/test_osint_pipeline.py`](./tests/test_osint_pipeline.py) — Unit tests verifying domain validation, deduplication, Wayback triage, and Bash syntax/`--dry-run`.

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

## Verified Outcomes & Conclusion

* **Offline End-to-End Sample Triage (`example-corp.test`):** `osint_analyzer.py` consolidated `18` raw output lines into **`10` unique in-scope subdomains** (dropping out-of-scope external domains), identified `4` live hosts, prioritized **`2 High`** (`admin-db`, `vpn`) and **`3 Medium`** (`api`, `dev-portal`, `staging`) targets, and flagged **`3`** sensitive Wayback Machine URLs into structured JSON and Markdown reports.
* **Cross-Platform Validation:** Bash syntax (`bash -n`), passive `--dry-run` safeguards, domain injection rejection, and Python triage rules are verified automatically in GitHub Actions CI.

---

## Legal & Ethical Scope

This toolkit is strictly for **educational lab exercises and explicitly authorized security assessments**, designed around privacy-law compliance (**GDPR**, **CCPA**, **PDPL**) and **CFAA / Computer Misuse Act** boundaries:
* **Passive-First & Technical Scope Only:** Passive DNS/archive queries run by default (`whois`, `dig`, `assetfinder`, `sublist3r`, `amass -passive`, `waybackurls`), strictly scoping collection to technical infrastructure without scraping or storing personal data.
* **Authorized Active Probing:** Active flags (`--with-active`) must only be executed against domains you own or hold written authorization to assess. All included sample fixtures use the RFC 2606 reserved `.test` TLD (`example-corp.test`) and non-routable `192.0.2.0/24` TEST-NET addresses.
