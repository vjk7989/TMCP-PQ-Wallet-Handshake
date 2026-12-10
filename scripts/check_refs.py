"""Check paper citations. Stdlib only. Usage: python -I scripts/check_refs.py

1. Every \\cite key in paper/main.tex and paper/sections/*.tex exists in paper/refs.bib.
2. Every refs.bib key maps to a row of docs/related-work.md whose status starts with S (S, S-abs).
3. Every refs.bib key is cited at least once.
Exit 0 when all pass, 1 otherwise (one line per failure).
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(p):
    with open(os.path.join(ROOT, p), encoding="utf-8") as f:
        return f.read()


def cited():
    keys = set()
    files = ["paper/main.tex"] + [os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "paper/sections/*.tex"))]
    for fn in files:
        text = re.sub(r"(?<!\\)%.*", "", read(fn))
        for m in re.finditer(r"\\cite\w*(?:\[[^\]]*\])?\{([^}]*)\}", text):
            keys.update(k.strip() for k in m.group(1).split(","))
    return keys


def bib_keys():
    return set(re.findall(r"^@\w+\{([^,\s]+),", read("paper/refs.bib"), re.M))


def s_rows():
    """key -> status string, for the rows of docs/related-work.md with status S*."""
    out = {}
    for line in read("docs/related-work.md").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not line.startswith("|") or len(cells) < 4:
            continue
        status = cells[2]
        if not status.startswith("S"):
            continue
        for k in cells[0].split("/"):
            out[k.strip()] = status
    return out


def main():
    c, b, s = cited(), bib_keys(), s_rows()
    bad = []
    for k in sorted(c - b):
        bad.append("cited but not in refs.bib: %s" % k)
    for k in sorted(b - set(s)):
        bad.append("refs.bib key without an S row in docs/related-work.md: %s" % k)
    for k in sorted(b - c):
        bad.append("refs.bib key never cited: %s" % k)
    for m in bad:
        print(m, file=sys.stderr)
    if not bad:
        print("check_refs: OK (%d cited, %d in refs.bib, all S rows)" % (len(c), len(b)))
    return 1 if bad else 0


sys.exit(main())
