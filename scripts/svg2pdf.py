"""Convert an SVG to a one-page PDF (same name) via headless Edge. Stdlib only."""
import os
import re
import subprocess
import sys
import time

EDGES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]
PROFILE = "G:/pavii-ade/.cache/tmp/edge-svg"


UNITS = {"": 1.0, "px": 1.0, "pt": 96 / 72, "pc": 16.0, "in": 96.0,
         "cm": 96 / 2.54, "mm": 96 / 25.4}


def length(v):
    m = re.fullmatch(r"\s*([+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)\s*([a-zA-Z%]*)\s*", v)
    if not m or m.group(2).lower() not in UNITS:
        raise ValueError("unsupported length %r" % v)
    return float(m.group(1)) * UNITS[m.group(2).lower()]


def size(svg):
    head = re.search(r"<svg\b[^>]*>", svg, re.S).group(0)
    def attr(n):
        m = re.search(r'\s%s\s*=\s*"([^"]*)"' % n, head)
        return length(m.group(1)) if m else None
    w, h = attr("width"), attr("height")
    if w is None or h is None:
        m = re.search(r'viewBox\s*=\s*"\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)', head)
        if not m:
            raise ValueError("no width/height or viewBox")
        w, h = float(m.group(1)), float(m.group(2))
    return w, h


def main():
    if len(sys.argv) != 2:
        print("usage: svg2pdf.py <file.svg>", file=sys.stderr)
        return 1
    src = os.path.abspath(sys.argv[1])
    try:
        edge = next(p for p in EDGES if os.path.exists(p))
        with open(src, encoding="utf-8") as f:
            svg = f.read()
        w, h = size(svg)
        svg = re.sub(r"^\s*<\?xml[^>]*\?>", "", svg)
        os.makedirs(PROFILE, exist_ok=True)
        html = os.path.join(PROFILE, "wrap.html")
        with open(html, "w", encoding="utf-8") as f:
            f.write(
                "<!DOCTYPE html><html><head><meta charset='utf-8'><style>"
                "@page{size:%gpx %gpx;margin:0}html,body{margin:0;padding:0}"
                "svg{display:block}</style></head><body>%s</body></html>" % (w, h, svg)
            )
        out = os.path.splitext(src)[0] + ".pdf"
        if os.path.exists(out):
            os.remove(out)
        subprocess.run(
            [edge, "--headless", "--disable-gpu", "--no-pdf-header-footer",
             "--user-data-dir=" + PROFILE, "--print-to-pdf=" + out,
             "file:///" + html.replace("\\", "/")],
            check=True, timeout=120, capture_output=True)
        for _ in range(60):
            if os.path.exists(out) and os.path.getsize(out) > 0:
                break
            time.sleep(0.5)
        with open(out, "rb") as f:
            if f.read(4) != b"%PDF":
                raise ValueError("output is not a PDF")
    except Exception as e:
        print("svg2pdf failed: %s" % e, file=sys.stderr)
        return 1
    print(out)
    return 0


sys.exit(main())
