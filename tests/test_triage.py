"""Tests for the Triage Engine and Wazuh/ECS Alert Reporter (Milestone 4).

These tests verify:
    1. calculate_score_and_verdict applies weights correctly and caps at 100.0.
    2. Score thresholds accurately classify CLEAN, FLAGGED, and QUARANTINED.
    3. TriageEngine returns fully validated TriageResult schemas.
    4. WazuhECSReporter produces compliant ECS and Wazuh custom rule payloads.
"""

import json

import pytest

from phish_signal.engine.triage import (
    FLAGGED_THRESHOLD,
    QUARANTINE_THRESHOLD,
    TriageEngine,
    calculate_score_and_verdict,
)
from phish_signal.reporters.wazuh_ecs import WAZUH_RULE_MAP, WazuhECSReporter
from phish_signal.schemas.finding import DetectionFinding, Severity, TriageVerdict
from phish_signal.schemas.observable import EmailObservable


# ─── Scoring Logic Tests ─────────────────────────────────────────────


class TestScoringAndVerdict:
    """Tests for the composite scoring and threshold classification."""

    def test_empty_findings_returns_clean(self):
        score, verdict = calculate_score_and_verdict([])
        assert score == 0.0
        assert verdict == TriageVerdict.PASSED_CLEAN

    def test_single_low_finding_remains_clean(self):
        finding = DetectionFinding(
            analyzer_id="test",
            title="Minor Header Anomaly",
            description="Noticeable but benign.",
            severity=Severity.LOW,
            confidence=0.8,
            mitre_technique_id="T1566.002",
        )
        # Weight 10 * 0.8 = 8.0
        score, verdict = calculate_score_and_verdict([finding])
        assert score == 8.0
        assert verdict == TriageVerdict.PASSED_CLEAN

    def test_medium_findings_reach_flagged_threshold(self):
        # Two medium findings: 25 * 1.0 + 25 * 0.8 = 25.0 + 20.0 = 45.0
        f1 = DetectionFinding(
            analyzer_id="test",
            title="Missing DMARC",
            description="No DMARC.",
            severity=Severity.MEDIUM,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )
        f2 = DetectionFinding(
            analyzer_id="test",
            title="Missing MX",
            description="No MX.",
            severity=Severity.MEDIUM,
            confidence=0.8,
            mitre_technique_id="T1566.002",
        )
        score, verdict = calculate_score_and_verdict([f1, f2])
        assert score == 45.0
        assert verdict == TriageVerdict.FLAGGED_SUSPICIOUS

    def test_high_findings_reach_quarantine_threshold(self):
        # Two high findings: 45 * 1.0 + 45 * 1.0 = 90.0 (>= 80.0)
        f1 = DetectionFinding(
            analyzer_id="dns_posture",
            title="SPF SoftFail + DMARC p=none",
            description="Omniel vulnerability.",
            severity=Severity.HIGH,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )
        f2 = DetectionFinding(
            analyzer_id="header_payload",
            title="Header Misalignment",
            description="Mismatched Return-Path.",
            severity=Severity.HIGH,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )
        score, verdict = calculate_score_and_verdict([f1, f2])
        assert score == 90.0
        assert verdict == TriageVerdict.QUARANTINED_TRUE_POSITIVE

    def test_score_strictly_capped_at_100(self):
        # Two critical findings: 70 + 70 = 140 -> capped at 100.0
        f1 = DetectionFinding(
            analyzer_id="test",
            title="Critical Link 1",
            description="Malware link.",
            severity=Severity.CRITICAL,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )
        f2 = DetectionFinding(
            analyzer_id="test",
            title="Critical Link 2",
            description="Malware link.",
            severity=Severity.CRITICAL,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )
        score, verdict = calculate_score_and_verdict([f1, f2])
        assert score == 100.0
        assert verdict == TriageVerdict.QUARANTINED_TRUE_POSITIVE


# ─── Triage Engine Integration Tests ─────────────────────────────────


class TestTriageEngine:
    """Tests for the complete TriageEngine evaluation."""

    def test_engine_evaluates_observable_correctly(self):
        engine = TriageEngine()
        obs = EmailObservable(
            sender_address="hacker@evil.com",
            recipient_address="victim@target.com",
            subject="Invoice",
            message_id="<msg-12345@evil.com>",
        )

        finding = DetectionFinding(
            analyzer_id="test",
            title="Spoofing",
            description="Details.",
            severity=Severity.HIGH,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )

        result = engine.evaluate(obs, [finding])
        assert result.observable_id == "<msg-12345@evil.com>"
        assert result.verdict == TriageVerdict.FLAGGED_SUSPICIOUS
        assert result.composite_score == 45.0
        assert len(result.findings) == 1


# ─── Wazuh & ECS Reporter Tests ──────────────────────────────────────


class TestWazuhECSReporter:
    """Tests for the Wazuh & Elastic Common Schema formatter."""

    def test_wazuh_reporter_quarantine_payload(self):
        reporter = WazuhECSReporter()

        obs = EmailObservable(
            sender_address="alerts@chase.com",
            sender_display_name="Chase Support",
            return_path="bounces@evil.xyz",
            recipient_address="victim@target.com",
            subject="Account Suspended",
        )

        finding = DetectionFinding(
            analyzer_id="header_payload",
            title="Header Misalignment",
            description="Mismatch.",
            severity=Severity.HIGH,
            confidence=1.0,
            mitre_technique_id="T1566.002",
        )

        engine = TriageEngine()
        # Simulate multiple findings to reach quarantine
        f2 = DetectionFinding(
            analyzer_id="dns_posture",
            title="Spoof Posture",
            description="SoftFail.",
            severity=Severity.HIGH,
            confidence=1.0,
            mitre_technique_id="T1566.001",
        )
        result = engine.evaluate(obs, [finding, f2])

        event = reporter.format_event(result, obs)

        # Verify Wazuh custom rule fields
        assert event["wazuh"]["rule"]["id"] == 100100
        assert event["wazuh"]["rule"]["level"] == 12
        assert event["wazuh"]["verdict"] == "QUARANTINED_TRUE_POSITIVE"

        # Verify ECS fields
        assert event["event"]["kind"] == "alert"
        assert event["event"]["outcome"] == "failure"
        assert event["email"]["from"]["address"] == "alerts@chase.com"

        # Verify MITRE techniques are sorted and unique
        assert event["threat"]["technique"]["id"] == ["T1566.001", "T1566.002"]

        # Verify valid JSON serialization
        json_output = reporter.to_json(result, obs)
        parsed = json.loads(json_output)
        assert parsed["wazuh"]["rule"]["id"] == 100100
