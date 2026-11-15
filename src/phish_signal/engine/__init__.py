"""Engine package for phish-signal-interceptor.

Contains the multi-signal triage and composite scoring logic:
    - TriageEngine: Evaluates findings into CLEAN, FLAGGED, or QUARANTINED verdicts
    - calculate_score_and_verdict: Pure scoring function mapping points to verdicts
"""

from phish_signal.engine.triage import (
    FLAGGED_THRESHOLD,
    QUARANTINE_THRESHOLD,
    SEVERITY_WEIGHTS,
    TriageEngine,
    calculate_score_and_verdict,
)

__all__ = [
    "FLAGGED_THRESHOLD",
    "QUARANTINE_THRESHOLD",
    "SEVERITY_WEIGHTS",
    "TriageEngine",
    "calculate_score_and_verdict",
]
