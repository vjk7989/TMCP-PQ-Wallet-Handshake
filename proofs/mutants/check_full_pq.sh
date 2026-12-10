#!/usr/bin/env bash
# Mutation check for the FULL-PQ models (P5).  Each mutants/full_pq_<name>.pv carries an
# "EXPECT-FALSE: <substring of the query RESULT line>" on line 2.
# Pass = full_pq.pv, full_pq_dhleak.pv, full_pq_kemleak.pv and full_pq_sig_dhleak.pv prove every
# query AND, for every mutant, the RESULT line whose query contains that substring is
# "is false".  A mutant whose expected query stays true means the query is vacuous for that
# mechanism.  Exit 1 on any failure.
PV=G:/pavii-ade/.cache/proverif/proverif.exe
here=$(cd "$(dirname "$0")" && pwd)
fail=0
for b in full_pq full_pq_dhleak full_pq_kemleak full_pq_sig_dhleak; do
  echo "== $b.pv (all queries must be true)"
  bash "$here/../run.sh" "$here/../$b.pv" || { echo "FAIL $b.pv"; fail=1; }
done
for f in "$here"/full_pq_*.pv; do
  name=$(basename "$f" .pv)
  exp=$(sed -n '2s/^ *EXPECT-FALSE: \(.*\) \*)\r\{0,1\}$/\1/p' "$f")
  [ -n "$exp" ] || { echo "FAIL $name: no EXPECT-FALSE line"; fail=1; continue; }
  out=$("$PV" "$f" 2>&1)
  if echo "$out" | grep -qE '^Error|rror:'; then
    echo "FAIL $name: proverif error"; echo "$out" | grep -E 'rror' | head -3; fail=1; continue
  fi
  line=$(echo "$out" | grep "^RESULT" | grep -v "^RESULT (even" | grep -F -- "$exp" | head -1)
  nfalse=$(echo "$out" | grep -v '^RESULT (even' | grep -cE '^RESULT.*(is false|cannot be proved)')
  if [ -z "$line" ]; then
    echo "FAIL $name: no RESULT matching '$exp'"; fail=1
  elif echo "$line" | grep -qE 'is false\.$'; then
    echo "ok   $name: '$exp' is false ($nfalse queries not true)"
  else
    echo "FAIL $name: '$exp' still true -> vacuous ($nfalse queries not true)"; fail=1
  fi
done
exit $fail
