#!/usr/bin/env bash
# Gate: run EVERY proofs/*.pv model with run.sh and EVERY mutants/check_*.sh; write the full log to
# proofs/logs/proofs-gate.log.  Exit codes are captured without pipes.  Usage: gate.sh (from anywhere).
here=$(cd "$(dirname "$0")" && pwd)
log="$here/logs/proofs-gate.log"
tmp="G:/pavii-ade/.cache/tmp/gate.$$"
mkdir -p "$here/logs" "$tmp"
: > "$log"
{ echo "# proofs gate: $(date -u +%Y-%m-%dT%H:%M:%SZ)  commit base: $(git -C "$here" rev-parse --short HEAD)"; echo "# $(G:/pavii-ade/.cache/proverif/proverif.exe -help 2>&1 | head -1)"; } >> "$log"
fail=0
for f in "$here"/*.pv; do
  n=$(basename "$f")
  s=$(date +%s)
  bash "$here/run.sh" "$f" > "$tmp/out" 2>&1; rc=$?
  e=$(date +%s)
  { echo "=== MODEL $n"; cat "$tmp/out"; echo "exit=$rc time=$((e - s))s"; } >> "$log"
  [ "$rc" -eq 0 ] || fail=1
done
for c in "$here"/mutants/check_*.sh; do
  n=$(basename "$c")
  s=$(date +%s)
  bash "$c" > "$tmp/out" 2>&1; rc=$?
  e=$(date +%s)
  { echo "=== CHECKER $n"; cat "$tmp/out"; echo "exit=$rc time=$((e - s))s"; } >> "$log"
  [ "$rc" -eq 0 ] || fail=1
done
echo "gate exit=$fail" >> "$log"
exit $fail
