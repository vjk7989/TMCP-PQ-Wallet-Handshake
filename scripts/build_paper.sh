#!/usr/bin/env bash
# Build paper/main.tex (anonymous) and paper/main-named.tex with Tectonic. Prints both page counts.
set -u
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$root/scripts/env-paper.sh"
mkdir -p "$root/paper/build"
cd "$root" || exit 1
for m in main main-named; do
  "$TEC" -X compile paper/$m.tex --keep-logs --keep-intermediates --outdir paper/build || exit 1
  echo -n "$m: "
  grep -aoE 'Output written on .*[0-9]+ pages?' paper/build/$m.log | tail -n 1 | grep . || exit 1
done
