#!/usr/bin/env bash
# Mutation check for the LITE-PQ models (P4).  Each mutants/lite_pq_<name>.pv carries an
# "EXPECT-FALSE: <substring of the query RESULT line>" on line 2.
# Pass = lite_pq.pv, lite_pq_dhleak.pv, lite_pq_kemleak.pv, lite_pq_sig.pv, lite_pq_sig_dhleak.pv and lite_pq_sig_mlleak.pv prove every
# query AND, for every mutant, the RESULT line whose query contains that substring is
# "is false".  A mutant whose expected query stays true means the query is vacuous for that
# mechanism.  Exit 1 on any failure.
PV=G:/pavii-ade/.cache/proverif/proverif.exe
here=$(cd "$(dirname "$0")" && pwd)
fail=0
for b in lite_pq lite_pq_dhleak lite_pq_kemleak lite_pq_sig lite_pq_sig_dhleak lite_pq_sig_mlleak; do
  echo "== $b.pv (all queries must be true)"
  bash "$here/../run.sh" "$here/../$b.pv" || { echo "FAIL $b.pv"; fail=1; }
done
for f in "$here"/lite_pq_*.pv; do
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
