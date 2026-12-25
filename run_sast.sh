#!/bin/bash
# ================================================
# Security scan: Bandit (this code) and pip-audit (its dependencies)
# Setup: pip install -r requirements-dev.txt
# Exits non-zero if either tool reports a problem.
# ================================================
cd "$(dirname "$0")" || exit 1

REPORT_DIR="sast_reports"
TIMESTAMP=$(date +"%Y%m%dT%H%M%S")
BANDIT_REPORT="$REPORT_DIR/bandit_report_$TIMESTAMP.html"
AUDIT_REPORT="$REPORT_DIR/pip_audit_report_$TIMESTAMP.json"
mkdir -p "$REPORT_DIR"
STATUS=0

echo "Running Bandit..."
bandit threat_aggregator.py -f html -o "$BANDIT_REPORT" || STATUS=1

echo "Running pip-audit..."
pip-audit -r requirements.txt -f json -o "$AUDIT_REPORT" || STATUS=1

echo "Reports: $BANDIT_REPORT, $AUDIT_REPORT"
[ "$STATUS" -eq 0 ] && echo "No problems found." || echo "Problems found, or a tool failed: see above."
exit "$STATUS"
