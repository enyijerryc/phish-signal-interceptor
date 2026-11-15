"""Reporters package for phish-signal-interceptor.

Contains SIEM output formatters:
    - WazuhECSReporter: Emits alerts formatted for Wazuh custom rules and Elastic Common Schema (ECS)
"""

from phish_signal.reporters.wazuh_ecs import WAZUH_RULE_MAP, WazuhECSReporter

__all__ = [
    "WAZUH_RULE_MAP",
    "WazuhECSReporter",
]
