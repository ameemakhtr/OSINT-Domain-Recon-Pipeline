"""OSINT output normalizer, multi-source deduplicator, and passive exposure classifier."""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Dict, Iterable, List, Set, Tuple
from urllib.parse import urlparse

DOMAIN_PATTERN = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]{2,63}$"
)
DNS_NAME_IN_LINE = re.compile(r"\b([a-zA-Z0-9._-]+\.[a-zA-Z]{2,63})\b")
URL_PATTERN = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

HIGH_RISK_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    ("admin", "High"),
    ("internal", "High"),
    ("vpn", "High"),
    ("bastion", "High"),
    ("jenkins", "High"),
    ("git", "High"),
    ("db", "High"),
    ("staging", "Medium"),
    ("stage", "Medium"),
    ("dev", "Medium"),
    ("uat", "Medium"),
    ("test", "Medium"),
    ("api", "Medium"),
    ("portal", "Medium"),
    ("auth", "Medium"),
    ("sso", "Medium"),
)

ARCHIVE_SENSITIVE_RULES: Tuple[Tuple[str, str, str], ...] = (
    (r"(?:\.env|\.git/|\.sql|\.bak|\.zip|\.tar\.gz)\b", "High", "Potential backup/config archive path"),
    (r"/(?:admin|wp-admin|phpmyadmin|actuator|swagger|graphql)\b", "Medium", "Sensitive admin or API metadata path"),
    (r"[?&](?:token|key|secret|password|debug|redirect)=", "Medium", "Sensitive query parameter in historical URL"),
)


@dataclass
class SubdomainRecord:
    """Consolidated OSINT metadata for one in-scope hostname."""

    hostname: str
    sources: Set[str] = field(default_factory=set)
    live_urls: List[str] = field(default_factory=list)
    risk_level: str = "Info"
    risk_reasons: List[str] = field(default_factory=list)


def validate_domain(domain: str) -> str:
    """Validate and canonicalize a root target domain, rejecting injection chars."""
    candidate = domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.match(candidate):
        raise ValueError(f"Invalid root target domain: {domain!r}")
    return candidate


def normalize_hostname(raw: str, root_domain: str) -> str | None:
    """Normalize a raw candidate string and return it only if strictly in scope."""
    cleaned = raw.strip().lower()
    if not cleaned or cleaned.startswith("#"):
        return None
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    cleaned = cleaned.split(":")[0].lstrip("*.").rstrip(".")
    if not DOMAIN_PATTERN.match(cleaned):
        return None
    if cleaned == root_domain or cleaned.endswith(f".{root_domain}"):
        return cleaned
    return None


def classify_subdomain(hostname: str, root_domain: str) -> Tuple[str, List[str]]:
    """Assign passive attack-surface risk tags based on subdomain label prefixes."""
    prefix = hostname[: -(len(root_domain) + 1)] if hostname != root_domain else ""
    if not prefix:
        return "Info", []

    raw_tokens = [tok for tok in re.split(r"[.-]", prefix) if tok]
    tokens = set(raw_tokens) | {re.sub(r"\d+$", "", tok) for tok in raw_tokens}
    reasons: List[str] = []
    highest = "Info"
    rank = {"Info": 0, "Medium": 1, "High": 2}
    for keyword, severity in HIGH_RISK_KEYWORDS:
        if keyword in tokens:
            reasons.append(f"keyword:{keyword}")
            if rank[severity] > rank[highest]:
                highest = severity
    return highest, sorted(set(reasons))


def classify_archived_urls(urls: Iterable[str], root_domain: str) -> List[Dict[str, str]]:
    """Filter unique in-scope historical URLs for potentially sensitive attack surfaces."""
    flagged: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for raw in urls:
        url = raw.strip()
        if not url or url in seen:
            continue
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not (host == root_domain or host.endswith(f".{root_domain}")):
            continue
        seen.add(url)
        for pattern, severity, reason in ARCHIVE_SENSITIVE_RULES:
            if re.search(pattern, url, re.IGNORECASE):
                flagged.append({"url": url, "severity": severity, "reason": reason})
                break
    return flagged


def _read_lines(path: Path) -> List[str]:
    if not path.is_file():
        return []
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def extract_subdomains_from_file(path: Path, source_name: str, root_domain: str) -> Set[str]:
    """Extract normalized in-scope subdomains from raw tool output text."""
    found: Set[str] = set()
    for line in _read_lines(path):
        stripped = line.strip()
        if not stripped or stripped.startswith("[*]") or stripped.startswith("[!]"):
            continue
        for match in DNS_NAME_IN_LINE.findall(stripped):
            host = normalize_hostname(match, root_domain)
            if host:
                found.add(host)
        direct = normalize_hostname(stripped, root_domain)
        if direct:
            found.add(direct)
    return found


def parse_whois_metadata(lines: List[str]) -> Dict[str, object]:
    """Extract concise WHOIS summary fields without storing sensitive contact noise."""
    registrar = "Unknown"
    creation_date = "Unknown"
    nameservers: List[str] = []
    for line in lines:
        low = line.lower()
        if ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        key_low = key.lower()
        if key_low == "registrar" and registrar == "Unknown" and val:
            registrar = val
        elif "creation date" in key_low and creation_date == "Unknown" and val:
            creation_date = val
        elif "name server" in key_low and val:
            nameservers.append(val.lower())
    return {
        "registrar": registrar,
        "creation_date": creation_date,
        "nameservers": sorted(set(nameservers)),
    }


def parse_httprobe(lines: List[str], root_domain: str) -> Dict[str, List[str]]:
    """Map live HTTP/HTTPS URLs from httprobe output to in-scope hostnames."""
    live_map: Dict[str, List[str]] = defaultdict(list)
    for line in lines:
        for url in URL_PATTERN.findall(line):
            host = normalize_hostname(url, root_domain)
            if host and url not in live_map[host]:
                live_map[host].append(url)
    return dict(live_map)


def analyze_recon_directory(domain: str, input_dir: Path) -> Dict[str, object]:
    """Aggregate raw tool files in input_dir into a structured exposure assessment."""
    root = validate_domain(domain)
    source_files = {
        "assetfinder": input_dir / "assetfinder.txt",
        "sublist3r": input_dir / "sublist3r.txt",
        "amass": input_dir / "amass.txt",
        "dnsrecon": input_dir / "dnsrecon.txt",
    }

    records: Dict[str, SubdomainRecord] = {}
    raw_count = 0
    for src_name, file_path in source_files.items():
        lines = _read_lines(file_path)
        raw_count += sum(1 for ln in lines if ln.strip())
        for host in extract_subdomains_from_file(file_path, src_name, root):
            if host not in records:
                severity, reasons = classify_subdomain(host, root)
                records[host] = SubdomainRecord(
                    hostname=host,
                    risk_level=severity,
                    risk_reasons=reasons,
                )
            records[host].sources.add(src_name)

    live_map = parse_httprobe(_read_lines(input_dir / "httprobe.txt"), root)
    for host, urls in live_map.items():
        if host not in records:
            severity, reasons = classify_subdomain(host, root)
            records[host] = SubdomainRecord(
                hostname=host,
                risk_level=severity,
                risk_reasons=reasons,
            )
            records[host].sources.add("httprobe")
        records[host].live_urls = urls

    archived_lines = _read_lines(input_dir / "waybackurls.txt")
    flagged_urls = classify_archived_urls(archived_lines, root)
    whois_meta = parse_whois_metadata(_read_lines(input_dir / "whois.txt"))
    whatweb_lines = [ln.strip() for ln in _read_lines(input_dir / "whatweb.txt") if ln.strip()]

    severity_order = {"High": 0, "Medium": 1, "Info": 2}
    ordered_records = sorted(
        records.values(),
        key=lambda rec: (severity_order.get(rec.risk_level, 9), rec.hostname),
    )

    subdomain_items = [
        {
            "hostname": rec.hostname,
            "sources": sorted(rec.sources),
            "live_urls": rec.live_urls,
            "is_live": bool(rec.live_urls),
            "risk_level": rec.risk_level,
            "risk_reasons": rec.risk_reasons,
        }
        for rec in ordered_records
    ]

    return {
        "target_domain": root,
        "whois": whois_meta,
        "metrics": {
            "raw_subdomain_lines": raw_count,
            "unique_in_scope_subdomains": len(subdomain_items),
            "live_hosts_count": sum(1 for item in subdomain_items if item["is_live"]),
            "high_risk_subdomains": sum(1 for item in subdomain_items if item["risk_level"] == "High"),
            "medium_risk_subdomains": sum(1 for item in subdomain_items if item["risk_level"] == "Medium"),
            "wayback_urls_total": sum(1 for ln in archived_lines if ln.strip()),
            "wayback_urls_flagged": len(flagged_urls),
        },
        "technologies_detected": whatweb_lines[:15],
        "subdomains": subdomain_items,
        "flagged_archived_urls": flagged_urls,
    }


def render_markdown_report(summary: Dict[str, object]) -> str:
    """Format an OSINT exposure summary dictionary into a Markdown report."""
    metrics = summary["metrics"]
    whois = summary["whois"]
    lines = [
        f"# OSINT Domain Exposure Report: `{summary['target_domain']}`",
        "",
        "## Executive Summary",
        f"- **Registrar / Created:** {whois['registrar']} ({whois['creation_date']})",
        f"- **Unique In-Scope Subdomains:** {metrics['unique_in_scope_subdomains']} "
        f"(deduplicated from {metrics['raw_subdomain_lines']} raw lines)",
        f"- **Verified Live Hosts:** {metrics['live_hosts_count']}",
        f"- **Prioritized Subdomains:** {metrics['high_risk_subdomains']} High, "
        f"{metrics['medium_risk_subdomains']} Medium",
        f"- **Archived Wayback URLs Flagged:** {metrics['wayback_urls_flagged']} / "
        f"{metrics['wayback_urls_total']}",
        "",
        "## Prioritized Subdomain Inventory",
        "| Subdomain | Risk | Live | Discovery Sources | Signals |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in summary["subdomains"]:
        live_str = "Yes" if item["is_live"] else "No"
        sources_str = ", ".join(item["sources"])
        signals_str = ", ".join(item["risk_reasons"]) or "-"
        lines.append(
            f"| `{item['hostname']}` | {item['risk_level']} | {live_str} | {sources_str} | {signals_str} |"
        )

    lines.extend(["", "## Flagged Historical Endpoints (Passive Wayback Triage)"])
    flagged = summary["flagged_archived_urls"]
    if not flagged:
        lines.append("- No sensitive archived endpoint patterns detected.")
    else:
        for entry in flagged:
            lines.append(f"- **[{entry['severity']}]** `{entry['url']}` — {entry['reason']}")

    return "\n".join(lines) + "\n"


def write_reports(summary: Dict[str, object], output_dir: Path) -> Tuple[Path, Path]:
    """Persist structured JSON and Markdown reports into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "recon_summary.json"
    md_path = output_dir / "recon_report.md"
    json_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(summary), encoding="utf-8")
    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize and triage multi-tool OSINT recon output.")
    parser.add_argument("--domain", required=True, help="Root target domain (e.g. example-corp.test)")
    parser.add_argument("--input-dir", required=True, type=Path, help="Directory containing tool .txt outputs")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Destination directory for recon_summary.json and recon_report.md (defaults to --input-dir)",
    )
    args = parser.parse_args()

    out_dir = args.out_dir or args.input_dir
    summary = analyze_recon_directory(args.domain, args.input_dir)
    json_path, md_path = write_reports(summary, out_dir)
    metrics = summary["metrics"]
    print(
        f"[+] Analyzed '{summary['target_domain']}': "
        f"{metrics['unique_in_scope_subdomains']} unique subdomains "
        f"({metrics['high_risk_subdomains']} High, {metrics['medium_risk_subdomains']} Medium), "
        f"{metrics['live_hosts_count']} live hosts, "
        f"{metrics['wayback_urls_flagged']} flagged Wayback URLs"
    )
    print(f"[+] Wrote JSON summary: {json_path}")
    print(f"[+] Wrote Markdown report: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
