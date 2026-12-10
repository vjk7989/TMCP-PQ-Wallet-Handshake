#!/usr/bin/env bash
# Mutation check for proofs/revocation.pv (V3).  Each mutants/rev_<name>.pv is a copy of
# revocation.pv with ONE mechanism changed; line 2 holds "EXPECT-FALSE: <query text>".
# Query text is compared after stripping ProVerif's variable suffixes (s_5 -> s), so the
# expectation is the query as written, e.g. event(ClientRevokes(s)) ==> event(IssuerRevoked(s)).
# Pass = revocation.pv proves every query AND, for every mutant, that query is "is false"
# (or "cannot be proved").  A mutant whose expected query stays true means the query is
# vacuous for that mechanism.  Exit 1 on any failure.
PV=G:/pavii-ade/.cache/proverif/proverif.exe
here=$(cd "$(dirname "$0")" && pwd)
fail=0
echo "== revocation.pv (all queries must be true)"
bash "$here/../run.sh" "$here/../revocation.pv" || { echo "FAIL revocation.pv"; fail=1; }
for f in "$here"/rev_*.pv; do
  name=$(basename "$f" .pv)
  exp=$(sed -n '2s/^ *EXPECT-FALSE: \(.*\) \*)\r\{0,1\}$/\1/p' "$f")
  [ -n "$exp" ] || { echo "FAIL $name: no EXPECT-FALSE line"; fail=1; continue; }
  out=$("$PV" "$f" 2>&1)
  if echo "$out" | grep -qE '^Error|rror:'; then
    echo "FAIL $name: proverif error"; echo "$out" | grep -E 'rror' | head -3; fail=1; continue
  fi
  res=$(echo "$out" | grep '^RESULT' | grep -v '^RESULT (even' | sed -E 's/_[0-9]+//g')
  line=$(echo "$res" | grep -F -- "RESULT $exp is " | head -1)
  nfalse=$(echo "$res" | grep -cE '(is false|cannot be proved)')
  if [ -z "$line" ]; then
    echo "FAIL $name: no RESULT for '$exp'"; fail=1
  elif echo "$line" | grep -qE '(is false|cannot be proved)\.$'; then
    echo "ok   $name: '$exp' not true ($nfalse queries not true)"
  else
    echo "FAIL $name: '$exp' still true -> vacuous ($nfalse queries not true)"; fail=1
  fi
done
exit $fail
