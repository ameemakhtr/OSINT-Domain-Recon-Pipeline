"""Unit tests for OSINT domain validation, multi-source deduplication, and exposure triage."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
SAMPLE_DIR = REPO_ROOT / "examples" / "sample_results" / "example-corp.test"
sys.path.insert(0, str(SCRIPTS_DIR))

import osint_analyzer as oa  # noqa: E402


class TestOsintPipeline(unittest.TestCase):
    def test_domain_validation_rejects_injection_and_out_of_scope(self) -> None:
        self.assertEqual(oa.validate_domain("Example-Corp.TEST."), "example-corp.test")
        for bad in ("https://example-corp.test", "example.com;id", "../etc/passwd", "localhost"):
            with self.assertRaises(ValueError):
                oa.validate_domain(bad)

        self.assertIsNone(oa.normalize_hostname("unrelated-external-domain.org", "example-corp.test"))
        self.assertEqual(
            oa.normalize_hostname("*.CDN.EXAMPLE-CORP.TEST.", "example-corp.test"),
            "cdn.example-corp.test",
        )

    def test_risk_classification_and_wayback_triage(self) -> None:
        sev, reasons = oa.classify_subdomain("admin-db.example-corp.test", "example-corp.test")
        self.assertEqual(sev, "High")
        self.assertIn("keyword:admin", reasons)
        self.assertIn("keyword:db", reasons)

        sev_med, _ = oa.classify_subdomain("staging.example-corp.test", "example-corp.test")
        self.assertEqual(sev_med, "Medium")

        sev_safe, _ = oa.classify_subdomain("digital-capital.example-corp.test", "example-corp.test")
        self.assertEqual(sev_safe, "Info")

        flagged = oa.classify_archived_urls(
            [
                "https://staging.example-corp.test/.env.bak",
                "https://thirdparty-cdn.org/.env",
                "https://www.example-corp.test/about",
            ],
            "example-corp.test",
        )
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["severity"], "High")

    def test_end_to_end_sample_fixture_pipeline(self) -> None:
        summary = oa.analyze_recon_directory("example-corp.test", SAMPLE_DIR)
        metrics = summary["metrics"]

        # Unrelated domain dropped; duplicates across tools merged cleanly
        hostnames = {item["hostname"] for item in summary["subdomains"]}
        self.assertNotIn("unrelated-external-domain.org", hostnames)
        self.assertIn("admin-db.example-corp.test", hostnames)
        self.assertIn("vpn.example-corp.test", hostnames)
        self.assertEqual(metrics["high_risk_subdomains"], 2)  # admin-db, vpn
        self.assertEqual(metrics["medium_risk_subdomains"], 3)  # api, dev-portal, staging
        self.assertEqual(metrics["live_hosts_count"], 4)
        self.assertEqual(metrics["wayback_urls_flagged"], 3)

        with tempfile.TemporaryDirectory() as tmpdir:
            json_path, md_path = oa.write_reports(summary, Path(tmpdir))
            parsed = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["target_domain"], "example-corp.test")
            report_text = md_path.read_text(encoding="utf-8")
            self.assertIn("Prioritized Subdomain Inventory", report_text)
            self.assertIn("`admin-db.example-corp.test`", report_text)

    def test_bash_scripts_syntax_and_dry_run_if_bash_available(self) -> None:
        bash_bin = shutil.which("bash") or (
            r"C:\Program Files\Git\bin\bash.exe"
            if Path(r"C:\Program Files\Git\bin\bash.exe").is_file()
            else None
        )
        if not bash_bin:
            self.skipTest("bash executable not present on host")

        for script in ("install.sh", "osint.sh"):
            proc = subprocess.run(
                [bash_bin, "-n", str(SCRIPTS_DIR / script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{script} syntax failed: {proc.stderr}")

        dry = subprocess.run(
            [bash_bin, str(SCRIPTS_DIR / "osint.sh"), "--dry-run", "example-corp.test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, msg=dry.stderr)
        self.assertIn("[DRY-RUN] [WHOIS lookup] whois example-corp.test", dry.stdout)
        self.assertIn("Skipping active probing", dry.stdout)

        bad_domain = subprocess.run(
            [bash_bin, str(SCRIPTS_DIR / "osint.sh"), "--dry-run", "example.com;id"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_domain.returncode, 0)


if __name__ == "__main__":
    unittest.main()
