#!/usr/bin/env bash
# Scenario E: clean the snippets, exclude truncated ones, run Semgrep, exclude
# the snippets whose Semgrep errors are classified as non-code, run Semgrep
# again. Single snippets only.
#
# Usage:  bash scripts/run_scenario_e.sh <snippets.csv> <work_folder>
# Writes in <work_folder>:
#   <stem>_pass1.csv + its Semgrep JSONs       (first pass)
#   <stem>_errors.csv                          (classified Semgrep errors of the first pass)
#   <stem>_E.csv + its Semgrep JSONs           (final set)
# Then: bash scripts/run_from_json.sh <work_folder>/<stem>_E.csv <work_folder>
set -euo pipefail

IN="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
mkdir -p "$2"
WORK="$(cd "$2" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
STEM="$(basename "${IN%.*}")"
PY="${PYTHON:-python3}"
cd "$WORK"

semgrep_both() {
  for LANG in javascript typescript; do
    echo "== Semgrep $1 $LANG"
    $PY "$HERE/run_semgrep_js.py" "$1.csv" "$LANG" single > "log_$1_$LANG.txt" 2>&1
  done
}

echo "== Pass 1: clean, exclude truncated"
$PY "$HERE/clean_snippets.py" "$IN" "${STEM}_pass1.csv" --exclude-truncated > "log_${STEM}_pass1_clean.txt"
semgrep_both "${STEM}_pass1"

echo "== Classify Semgrep errors"
$PY "$HERE/classify_semgrep_errors.py" "${STEM}_pass1.csv" . "${STEM}_errors.csv"

echo "== Pass 2: exclude non-code"
$PY "$HERE/clean_snippets.py" "$IN" "${STEM}_E.csv" --exclude-truncated \
    --exclude-list "${STEM}_errors.csv" > "log_${STEM}_E_clean.txt"
semgrep_both "${STEM}_E"
echo "DONE: $WORK/${STEM}_E.csv"
