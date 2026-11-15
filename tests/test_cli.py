"""Tests for the CLI Scanner and EML File Parser (Milestone 5).

These tests verify:
    1. parse_eml_file correctly parses headers, body, and URLs from real .eml fixtures.
    2. scan_email flags spoofed_chase.eml into QUARANTINED_TRUE_POSITIVE.
    3. scan_email processes clean_receipt.eml as PASSED_CLEAN.
"""

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from phish_signal.analyzers.dns_posture import DNSPostureAnalyzer
from phish_signal.cli import extract_urls_from_text, parse_eml_file, scan_email
from phish_signal.schemas.finding import TriageVerdict

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestEMLParser:
    """Tests for raw .eml file parsing."""

    def test_parse_spoofed_chase_eml(self):
        eml_path = FIXTURES_DIR / "spoofed_chase.eml"
        obs = parse_eml_file(eml_path)

        assert obs.sender_address == "alerts@evil-mailer.net"
        assert obs.sender_display_name == "Chase Fraud Prevention"
        assert obs.return_path == "bounces@another-spoofer.xyz"
        assert obs.recipient_address == "victim@target.com"
        assert "Unauthorized Account Login" in obs.subject
        assert "http://198.51.100.44/chase/login.php" in obs.urls_extracted

    def test_parse_clean_receipt_eml(self):
        eml_path = FIXTURES_DIR / "clean_receipt.eml"
        obs = parse_eml_file(eml_path)

        assert obs.sender_address == "billing@github.com"
        assert obs.sender_display_name == "GitHub Billing"
        assert obs.return_path == "bounces@github.com"
        assert "https://github.com/settings/billing" in obs.urls_extracted

    def test_extract_urls_from_text(self):
        text = "Check this http://example.com/test and https://secure.org/path now."
        urls = extract_urls_from_text(text)
        assert urls == ["http://example.com/test", "https://secure.org/path"]

    def test_nonexistent_file_raises_not_found(self):
        with pytest.raises(FileNotFoundError):
            parse_eml_file(Path("does_not_exist.eml"))


class TestEndToEndScanner:
    """Tests end-to-end scanning pipeline with mocked DNS."""

    def test_scan_spoofed_chase_reaches_quarantine(self):
        eml_path = FIXTURES_DIR / "spoofed_chase.eml"
        obs = parse_eml_file(eml_path)

        # Mock DNS resolver for deterministic testing
        mock_dns = DNSPostureAnalyzer()
        mock_dns.resolve_mx = MagicMock(return_value=["mx.evil-mailer.net"])
        mock_dns.resolve_txt = MagicMock(return_value=["v=spf1 ~all"])

        result, alert_json = scan_email(obs, dns_analyzer=mock_dns)

        assert result.verdict == TriageVerdict.QUARANTINED_TRUE_POSITIVE
        assert result.composite_score >= 80.0
        assert "QUARANTINED_TRUE_POSITIVE" in alert_json
        assert "100100" in alert_json  # Wazuh rule 100100

    def test_scan_clean_receipt_passes_clean(self):
        eml_path = FIXTURES_DIR / "clean_receipt.eml"
        obs = parse_eml_file(eml_path)

        # Mock DNS resolver for legitimate github.com posture
        mock_dns = DNSPostureAnalyzer()
        mock_dns.resolve_mx = MagicMock(return_value=["mail.github.com"])
        mock_dns.resolve_txt = MagicMock(
            side_effect=lambda domain: (
                ["v=spf1 -all"]
                if not domain.startswith("_dmarc")
                else ["v=DMARC1; p=reject"]
            )
        )

        result, alert_json = scan_email(obs, dns_analyzer=mock_dns)

        assert result.verdict == TriageVerdict.PASSED_CLEAN
        assert result.composite_score < 40.0
        assert "PASSED_CLEAN" in alert_json
