#!/usr/bin/env bash
# SAST (Bandit) and the security test suite. Any Bandit finding stops the script with a non-zero exit code.
set -euo pipefail
PY="${PYTHON:-python3}"
mkdir -p reports

echo "== Bandit (SAST) over app/ and scripts/ =="
"$PY" -m bandit -r app scripts -f json -o reports/bandit.json || true   # JSON for SonarQube
"$PY" -m bandit -r app scripts -f txt -o reports/bandit.txt             # human-readable; fails on any finding
echo "Bandit: no issues"

echo "== Security test suite =="
"$PY" -m pytest -v tests --junitxml=reports/pytest-junit.xml 2>&1 | tee reports/pytest.log
echo "Evidence written to reports/ (archive with: python scripts/package_submission.py evidence <GROUP>)"
