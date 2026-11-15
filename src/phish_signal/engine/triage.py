"""
Deterministic Triage & Scoring Engine for phish-signal-interceptor.

This module aggregates findings from all pluggable analyzers (DNS posture,
RFC headers, URL heuristics), computes a weighted composite risk score (0-100),
and assigns an operational SOC triage verdict:
    - QUARANTINED_TRUE_POSITIVE (Score >= 80.0): Automated mail gateway quarantine.
    - FLAGGED_SUSPICIOUS        (Score >= 40.0): Escalate to Tier-1 SOC analyst.
    - PASSED_CLEAN             (Score < 40.0):  Deliver to user inbox.

Design Rationale:
    - Multi-signal composite scoring suppresses false alarms from single weak
      signals (e.g., a missing DMARC record on a benign personal domain).
    - Confidence scores (0.0 - 1.0) weight the raw severity values.
    - Score is strictly capped at 100.0.
"""

from phish_signal.schemas.finding import DetectionFinding, Severity, TriageResult, TriageVerdict
from phish_signal.schemas.observable import EmailObservable

# Severity weight table (points out of 100)
SEVERITY_WEIGHTS: dict[str, float] = {
    Severity.LOW.value: 10.0,
    Severity.MEDIUM.value: 25.0,
    Severity.HIGH.value: 45.0,
    Severity.CRITICAL.value: 70.0,
}

# Threshold constants for SOC operational action
QUARANTINE_THRESHOLD: float = 80.0
FLAGGED_THRESHOLD: float = 40.0


def calculate_score_and_verdict(findings: list[DetectionFinding]) -> tuple[float, TriageVerdict]:
    """Calculates weighted composite risk score and assigns a triage verdict.

    Args:
        findings: List of DetectionFinding objects produced by analyzers.

    Returns:
        tuple of (composite_score: float, verdict: TriageVerdict)
    """
    if not findings:
        return 0.0, TriageVerdict.PASSED_CLEAN

    total_score = 0.0

    # Step 1: Accumulate weighted points
    for finding in findings:
        weight = SEVERITY_WEIGHTS.get(finding.severity.value, 10.0)
        total_score += weight * finding.confidence

    # Step 2: Cap score at 100.0
    total_score = min(total_score, 100.0)
    total_score = round(total_score, 2)

    # Step 3: Deterministic classification based on established thresholds
    if total_score >= QUARANTINE_THRESHOLD:
        verdict = TriageVerdict.QUARANTINED_TRUE_POSITIVE
    elif total_score >= FLAGGED_THRESHOLD:
        verdict = TriageVerdict.FLAGGED_SUSPICIOUS
    else:
        verdict = TriageVerdict.PASSED_CLEAN

    return total_score, verdict


class TriageEngine:
    """Evaluates multi-vector threat findings into a unified triage decision."""

    def evaluate(
        self,
        observable: EmailObservable,
        findings: list[DetectionFinding],
    ) -> TriageResult:
        """Aggregates findings for an observable and returns a validated TriageResult."""
        score, verdict = calculate_score_and_verdict(findings)

        # Use Message-ID if available, otherwise fall back to sender/recipient key
        obs_id = observable.message_id or f"{observable.sender_address}->{observable.recipient_address}"

        return TriageResult(
            observable_id=obs_id,
            verdict=verdict,
            composite_score=score,
            findings=findings,
        )
