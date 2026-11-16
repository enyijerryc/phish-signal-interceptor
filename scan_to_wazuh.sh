#!/usr/bin/env bash
# =============================================================================
# scan_to_wazuh.sh — PhishSignal → Wazuh Log Pipeline
#
# What this does (plain English):
#   1. Takes your .eml file as input
#   2. Runs phish-signal-interceptor on it
#   3. Appends the JSON alert to a log file Wazuh can monitor
#   4. Prints a human-readable summary to your terminal so you know what happened
#
# Usage:
#   ./scan_to_wazuh.sh path/to/email.eml
#   ./scan_to_wazuh.sh ~/Downloads/suspicious-email.eml
#
# Wazuh integration:
#   Point your Wazuh agent's localfile config at: /var/log/phish_signal/alerts.log
#   Each line = one JSON alert (Wazuh reads JSONL: one JSON object per line)
# =============================================================================

set -euo pipefail

# Where this script lives (project root)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# --- Config ------------------------------------------------------------------
# Where Wazuh will read our alerts from.
#
# Default: local 'logs/' folder inside the project (safe for development/demo)
# Production: change to /var/log/phish_signal (needs: sudo mkdir -p /var/log/phish_signal && sudo chown $USER /var/log/phish_signal)
#
# Override at runtime: LOG_DIR=/var/log/phish_signal ./scan_to_wazuh.sh email.eml
LOG_DIR="${LOG_DIR:-$SCRIPT_DIR/logs}"
LOG_FILE="$LOG_DIR/alerts.log"
# ---------------------------------------------------------------------------

# Colour codes for terminal output
RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
RESET='\033[0m'

# --- Argument check ----------------------------------------------------------
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 path/to/email.eml"
    exit 1
fi

EML_FILE="$1"

if [[ ! -f "$EML_FILE" ]]; then
    echo "Error: file not found: $EML_FILE"
    exit 1
fi
# -----------------------------------------------------------------------------

# --- Create log directory (needs sudo if /var/log — see note below) ----------
# If you get a permission error here, run once:
#   sudo mkdir -p /var/log/phish_signal && sudo chown $USER /var/log/phish_signal
if [[ ! -d "$LOG_DIR" ]]; then
    mkdir -p "$LOG_DIR"
fi
# -----------------------------------------------------------------------------

# --- Run the scanner ---------------------------------------------------------
echo ""
echo "Scanning: $EML_FILE"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Run the full human-readable banner first (what you see in terminal)
# Then run --json-only to get the clean JSON for the log file
PYTHONPATH="$SCRIPT_DIR/src" python3 -m phish_signal.cli "$EML_FILE" || true

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Capture just the JSON (--json-only suppresses the banner)
JSON_ALERT=$(PYTHONPATH="$SCRIPT_DIR/src" python3 -m phish_signal.cli --json-only "$EML_FILE" 2>/dev/null || true)

if [[ -z "$JSON_ALERT" ]]; then
    echo -e "${RED}Warning: CLI produced no JSON output. Alert was NOT written to log.${RESET}"
    exit 1
fi

# Compact the pretty JSON to a single line before writing.
# Wazuh reads log files line-by-line; each line must be one complete JSON object (JSONL format).
# python3 -c "..." here just collapses whitespace — it does NOT modify any values.
COMPACT_JSON=$(echo "$JSON_ALERT" | python3 -c "import sys,json; print(json.dumps(json.load(sys.stdin), ensure_ascii=False))")
echo "$COMPACT_JSON" >> "$LOG_FILE"

echo ""
echo -e "${GREEN}✓ Alert written to Wazuh log:${RESET} $LOG_FILE"
echo ""
echo "--- Last entry in log file ---"
tail -n 1 "$LOG_FILE" | python3 -m json.tool --no-ensure-ascii 2>/dev/null || tail -n 1 "$LOG_FILE"
echo ""
echo "Total alerts logged so far: $(wc -l < "$LOG_FILE")"
# -----------------------------------------------------------------------------
