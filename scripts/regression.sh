#!/usr/bin/env bash
# The gate must block the deliberately insecure workload, and must report every
# finding listed in examples/insecure-workload/expected-findings.txt.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${OUT:-$ROOT/output}/insecure-workload"
code=0
bash "$ROOT/scripts/gate.sh" "$ROOT/examples/insecure-workload" "$OUT" >/dev/null || code=$?

if [[ $code -ne 1 ]]; then
  echo "FAIL: gate exit code $code for the insecure workload, expected 1 (fail)"
  exit 1
fi

status=0
while read -r rule resource; do
  [[ -z "$rule" || "$rule" == \#* ]] && continue
  jq -e --arg r "$rule" --arg a "$resource" 'any(.findings[]; .id == $r and .resource == $a)' \
    "$OUT/report.json" >/dev/null || { echo "FAIL: expected $rule on $resource"; status=1; }
done <"$ROOT/examples/insecure-workload/expected-findings.txt"

[[ $status -eq 0 ]] && echo "OK: insecure workload blocked with every expected finding"
exit $status
