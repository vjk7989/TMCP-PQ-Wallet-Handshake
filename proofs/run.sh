#!/usr/bin/env bash
# Usage: run.sh <file.pv>. Exit 1 if any RESULT is false/cannot be proved or #true != #queries.
PV=G:/pavii-ade/.cache/proverif/proverif.exe
f="$1"
[ -f "$f" ] || { echo "usage: run.sh <file.pv>" >&2; exit 1; }
out=$("$PV" "$f" 2>&1); rc=$?
echo "$out" | grep -E '^RESULT|^Error|rror:'
nq=$(echo "$out" | grep -c '^RESULT')
nt=$(echo "$out" | grep -c '^RESULT.* is true')
nbad=$(echo "$out" | grep -cE '^RESULT.*(is false|cannot be proved)')
echo "queries=$nq true=$nt bad=$nbad"
[ "$rc" -eq 0 ] && [ "$nbad" -eq 0 ] && [ "$nt" -eq "$nq" ] && [ "$nq" -gt 0 ] || exit 1
