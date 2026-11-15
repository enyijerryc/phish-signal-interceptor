"""
Wazuh & Elastic Common Schema (ECS) Alert Reporter for phish-signal-interceptor.

Serializes composite TriageResults into structured JSON alerts ready for:
    1. Wazuh SIEM ingestion (wazuh-analysisd custom rule engine).
    2. Elastic Common Schema (ECS v8.x) event pipelines.

Wazuh Rule Mapping:
    - Rule 100100 (Level 12 - Critical): QUARANTINED_TRUE_POSITIVE
    - Rule 100101 (Level 7  - Medium):   FLAGGED_SUSPICIOUS
    - Rule 100102 (Level 3  - Low):      PASSED_CLEAN

MITRE ATT&CK Mapping:
    - Tactic: TA0001 (Initial Access)
    - Techniques: T1566.001 (Attachment), T1566.002 (Spearphishing Link)
"""

import json
from typing import Any

from phish_signal.schemas.finding import TriageResult, TriageVerdict
from phish_signal.schemas.observable import EmailObservable

# Wazuh custom rule definitions
WAZUH_RULE_MAP: dict[TriageVerdict, dict[str, Any]] = {
    TriageVerdict.QUARANTINED_TRUE_POSITIVE: {
        "id": 100100,
        "level": 12,
        "description": "PhishSignal: Critical email threat detected and quarantined",
    },
    TriageVerdict.FLAGGED_SUSPICIOUS: {
        "id": 100101,
        "level": 7,
        "description": "PhishSignal: Suspicious email signals detected; manual review advised",
    },
    TriageVerdict.PASSED_CLEAN: {
        "id": 100102,
        "level": 3,
        "description": "PhishSignal: Email evaluated; no critical threat indicators observed",
    },
}


class WazuhECSReporter:
    """Formats triage outcomes into Wazuh- and ECS-compliant JSON documents."""

    def format_event(
        self,
        result: TriageResult,
        observable: EmailObservable,
    ) -> dict[str, Any]:
        """Constructs an ECS- and Wazuh-compatible event dictionary."""
        wazuh_rule = WAZUH_RULE_MAP[result.verdict]

        # Extract unique MITRE techniques from all findings
        mitre_techniques = sorted(
            list({f.mitre_technique_id for f in result.findings})
        )

        event_payload: dict[str, Any] = {
            # ECS Event Metadata
            "@timestamp": result.analyzed_at.isoformat(),
            "event": {
                "kind": "alert",
                "category": ["network", "threat"],
                "type": ["info"] if result.verdict == TriageVerdict.PASSED_CLEAN else ["indicator"],
                "outcome": (
                    "failure"
                    if result.verdict == TriageVerdict.QUARANTINED_TRUE_POSITIVE
                    else "success"
                ),
                "severity": wazuh_rule["level"],
                "risk_score": result.composite_score,
            },
            # Wazuh SIEM Fields
            "wazuh": {
                "rule": {
                    "id": wazuh_rule["id"],
                    "level": wazuh_rule["level"],
                    "description": wazuh_rule["description"],
                },
                "verdict": result.verdict.value,
            },
            # MITRE ATT&CK Enrichment
            "threat": {
                "framework": "MITRE ATT&CK",
                "tactic": {
                    "id": "TA0001",
                    "name": "Initial Access",
                },
                "technique": {
                    "id": mitre_techniques,
                },
            },
            # ECS Email Entity
            "email": {
                "message_id": observable.message_id or result.observable_id,
                "from": {
                    "address": observable.sender_address,
                    "display_name": observable.sender_display_name,
                },
                "to": {
                    "address": observable.recipient_address,
                },
                "subject": observable.subject,
                "return_path": observable.return_path,
                "attachments": observable.attachments,
            },
            # Findings Detail
            "phish_signal": {
                "finding_count": len(result.findings),
                "findings": [
                    {
                        "analyzer_id": f.analyzer_id,
                        "title": f.title,
                        "severity": f.severity.value,
                        "confidence": f.confidence,
                        "technique_id": f.mitre_technique_id,
                        "evidence": f.evidence,
                    }
                    for f in result.findings
                ],
            },
        }

        return event_payload

    def to_json(
        self,
        result: TriageResult,
        observable: EmailObservable,
        indent: int = 2,
    ) -> str:
        """Serializes the formatted alert to a valid JSON string."""
        event_dict = self.format_event(result, observable)
        return json.dumps(event_dict, indent=indent, default=str)
