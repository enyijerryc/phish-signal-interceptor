"""
Command-Line Interface (CLI) Scanner for phish-signal-interceptor.

Allows SOC analysts and automation scripts to scan raw .eml files directly
from the terminal and output Wazuh/ECS-compliant JSON alerts.

Usage:
    python -m phish_signal.cli sample_email.eml
    python -m phish_signal.cli tests/fixtures/spoofed_chase.eml --json-only
"""

import argparse
import email
from email import policy
from email.utils import parseaddr
import re
import sys
from pathlib import Path

from phish_signal.analyzers.dns_posture import DNSPostureAnalyzer
from phish_signal.analyzers.header_analyzer import HeaderPayloadAnalyzer
from phish_signal.engine.triage import TriageEngine
from phish_signal.reporters.wazuh_ecs import WazuhECSReporter
from phish_signal.schemas.finding import DetectionFinding, TriageResult, TriageVerdict
from phish_signal.schemas.observable import EmailObservable

# URL extraction regex for email bodies
URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)


def extract_urls_from_text(text: str) -> list[str]:
    """Finds all HTTP/HTTPS links in a text string."""
    return URL_REGEX.findall(text)


def parse_eml_file(file_path: Path) -> EmailObservable:
    """Parses a raw .eml file into a validated EmailObservable schema.

    Args:
        file_path: Path to the .eml file on disk.

    Returns:
        A validated EmailObservable instance.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If essential headers are unparseable.
    """
    if not file_path.exists():
        raise FileNotFoundError(f"Email file not found: {file_path}")

    with open(file_path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)

    # Extract From address and display name
    raw_from = msg.get("From", "")
    display_name, sender_address = parseaddr(raw_from)
    display_name = display_name.strip() if display_name else None

    # Extract To address
    raw_to = msg.get("To", "")
    _, recipient_address = parseaddr(raw_to)

    # Extract Subject and Message-ID
    subject = msg.get("Subject", "(No Subject)")
    message_id = msg.get("Message-ID")
    return_path_raw = msg.get("Return-Path")
    return_path = None
    if return_path_raw:
        _, return_path = parseaddr(return_path_raw)
        return_path = return_path if return_path else None

    reply_to_raw = msg.get("Reply-To")
    reply_to = None
    if reply_to_raw:
        _, reply_to = parseaddr(reply_to_raw)
        reply_to = reply_to if reply_to else None

    # Extract body content
    body_plain = ""
    body_html = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            try:
                payload = part.get_payload(decode=True)
                if not payload:
                    continue
                decoded = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
                if content_type == "text/plain":
                    body_plain += decoded
                elif content_type == "text/html":
                    body_html += decoded
            except Exception:
                continue
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            decoded = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                body_html = decoded
            else:
                body_plain = decoded

    # Extract URLs from combined body text
    combined_body = f"{body_plain}\n{body_html}"
    urls = extract_urls_from_text(combined_body)

    return EmailObservable(
        sender_address=sender_address or "unknown@unspecified.domain",
        sender_display_name=display_name,
        return_path=return_path,
        reply_to=reply_to,
        recipient_address=recipient_address or "unknown@unspecified.domain",
        subject=subject,
        message_id=message_id,
        body_plain=body_plain or None,
        body_html=body_html or None,
        urls_extracted=urls,
    )


def scan_email(
    observable: EmailObservable,
    dns_analyzer: DNSPostureAnalyzer | None = None,
) -> tuple[TriageResult, str]:
    """Runs all analyzers, computes triage verdict, and formats the Wazuh alert.

    Returns:
        tuple of (TriageResult, json_alert_string)
    """
    dns_analyzer = dns_analyzer or DNSPostureAnalyzer()
    header_analyzer = HeaderPayloadAnalyzer()
    triage_engine = TriageEngine()
    reporter = WazuhECSReporter()

    # Collect findings from all analyzers
    findings: list[DetectionFinding] = []
    findings.extend(dns_analyzer.analyze(observable))
    findings.extend(header_analyzer.analyze(observable))

    # Evaluate composite risk
    result = triage_engine.evaluate(observable, findings)

    # Format Wazuh/ECS alert
    alert_json = reporter.to_json(result, observable)

    return result, alert_json


def main() -> None:
    """Main CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="phish-signal-interceptor: Automated Phishing Mail & Threat Signal Analyzer"
    )
    parser.add_argument(
        "file",
        type=Path,
        help="Path to the raw .eml file to analyze",
    )
    parser.add_argument(
        "--json-only",
        action="store_true",
        help="Output raw Wazuh/ECS JSON alert only (ideal for piping to jq or SIEM agents)",
    )

    args = parser.parse_args()

    try:
        observable = parse_eml_file(args.file)
        result, alert_json = scan_email(observable)

        if args.json_only:
            print(alert_json)
        else:
            # Human-readable header banner
            verdict_colors = {
                TriageVerdict.QUARANTINED_TRUE_POSITIVE: "\033[91m",  # Red
                TriageVerdict.FLAGGED_SUSPICIOUS: "\033[93m",         # Yellow
                TriageVerdict.PASSED_CLEAN: "\033[92m",               # Green
            }
            reset = "\033[0m"
            color = verdict_colors.get(result.verdict, "")

            print("=" * 60)
            print(f" PhishSignal Threat Analysis: {args.file.name}")
            print(f" Sender:  {observable.sender_address}")
            print(f" Subject: {observable.subject}")
            print(f" Score:   {result.composite_score}/100")
            print(f" Verdict: {color}{result.verdict.value}{reset}")
            print(f" Findings Count: {len(result.findings)}")
            print("=" * 60)
            print("\n[Wazuh SIEM / ECS JSON Alert Payload]:\n")
            print(alert_json)

        # Exit code: 0 for CLEAN, 1 for FLAGGED or QUARANTINED
        sys.exit(0 if result.verdict == TriageVerdict.PASSED_CLEAN else 1)

    except Exception as e:
        print(f"Error analyzing email: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
