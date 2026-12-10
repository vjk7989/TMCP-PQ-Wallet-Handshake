"""ASD-STE100 check for LaTeX files.

Rules: R-a 25 words per sentence, R-b 6 sentences per paragraph, R-c passive voice,
R-e -ing words, R-h phrasal verbs, R-i semicolons, R-j contractions, R-n simple words.
Captions get the word rules only (R-c R-e R-h R-i R-j R-n). Table cells are exempt.
Allow-list: ste_allow.txt next to this script, lines `<rule> <phrase>  # <reason>`.

Usage: python -I ste_check.py <file.tex>...   |   python -I ste_check.py --self-test
Stdlib only. Exit 1 on findings, exit 2 on usage, read or allow-list errors.
"""

import os
import re
import sys

LIMIT = 25
MAX_SENTENCES = 6
BREAK = "\x00"  # hard sentence break (end of a heading)
ABBREV = {"e.g", "i.e", "al", "fig", "figs", "sec", "eq", "eqs", "vs", "cf", "tab", "ref"}
SKIP_ENVS = (
    r"table\*?|tabular\*?|figure\*?|verbatim|lstlisting|thebibliography"
    r"|equation\*?|align\*?|math|displaymath|eqnarray\*?|gather\*?|multline\*?"
)
HEADINGS = r"part|chapter|(?:sub)*section|(?:sub)?paragraph|caption"
RULES = ("ing", "passive", "phrasal", "semicolon", "complex")
ALLOW_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ste_allow.txt")


def _blank(m):
    return re.sub(r"[^\n]", " ", m.group(0))


def _comment(m):
    """Keep the escaped backslash pairs; blank the `%` and the rest of the line."""
    keep = len(m.group(1))
    return m.group(0)[:keep] + re.sub(r"[^\n]", " ", m.group(0)[keep:])


def _heading(m):
    return m.group(0)[:-1] + BREAK


def _strip(text):
    """Blank comments and everything from \\bibliography on. Offsets are preserved."""
    t = re.sub(r"(?<!\\)((?:\\\\)*)%[^\n]*", _comment, text)
    m = re.search(r"\\bibliography(?![a-zA-Z])", t)
    if m:
        t = t[: m.start()] + re.sub(r"[^\n]", " ", t[m.start() :])
    return t


def clean(text):
    """Blank out everything that is not prose. Offsets and newlines are preserved."""
    S = re.S
    t = _strip(text)
    t = re.sub(r"\\begin\{(" + SKIP_ENVS + r")\}.*?\\end\{\1\}", _blank, t, flags=S)
    t = re.sub(r"\$\$.*?\$\$", _blank, t, flags=S)
    t = re.sub(r"(?<!\\)\$.*?(?<!\\)\$", _blank, t, flags=S)
    t = re.sub(r"\\\(.*?\\\)", _blank, t, flags=S)
    t = re.sub(r"\\\[.*?\\\]", _blank, t, flags=S)
    t = re.sub(
        r"\\(?:cite[a-zA-Z]*|ref|eqref|autoref|cref|label)\*?(?:\[[^\]]*\])*\{[^}]*\}", _blank, t
    )
    t = re.sub(
        r"\\(?:documentclass|usepackage|bibliographystyle|input|include|begin|end)"
        r"\*?(?:\[[^\]]*\])?\{[^}]*\}",
        _blank,
        t,
    )
    t = re.sub(
        r"\\(?:" + HEADINGS + r")\*?(?:\[[^\]]*\])?\{(?:[^{}]|\{[^{}]*\})*\}", _heading, t
    )
    t = re.sub(r"\\[a-zA-Z]+\*?|\\[^\n]", _blank, t)
    return re.sub(r"[{}~]", " ", t)


def sentences(cleaned):
    """Yield (start_offset, text) for each sentence."""
    start = 0
    pat = re.compile(r"([.!?])[)\]'\"]*(?=\s|$)|" + BREAK + r"|\n[ \t]*\n")
    for m in pat.finditer(cleaned):
        if m.group(1) == ".":
            word = re.search(r"[A-Za-z.]+$", cleaned[start : m.start()])
            w = word.group(0).lower() if word else ""
            if w in ABBREV:
                continue
            if w == "no" and re.match(r"\s*\d", cleaned[m.end() :]):
                continue
        yield start, cleaned[start : m.end()]
        start = m.end()
    yield start, cleaned[start:]


def count_words(s):
    return sum(1 for w in s.split() if re.search(r"[A-Za-z0-9]", w))


# ---- allow-list -------------------------------------------------------------


class AllowError(Exception):
    pass


def _phrase_re(phrase):
    words = [re.escape(w) for w in phrase.split()]
    return re.compile(r"(?<!\w)" + r"\s+".join(words) + r"(?!\w)", re.I)


def load_allow(path=ALLOW_FILE):
    """Return {rule: [compiled regex]}. A missing file is empty. A bad line raises AllowError."""
    allow = {r: [] for r in RULES}
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return allow
    except (OSError, UnicodeDecodeError) as e:
        raise AllowError(f"{path}: cannot read: {getattr(e, 'strerror', None) or e}")
    for i, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        head, sep, reason = line.partition("#")
        parts = head.split(None, 1)
        if not sep or not reason.strip():
            raise AllowError(f"{path}:{i}: missing '# reason'")
        if len(parts) != 2 or parts[0] not in RULES:
            raise AllowError(f"{path}:{i}: unknown rule or missing phrase (rules: {' '.join(RULES)})")
        allow[parts[0]].append(_phrase_re(parts[1]))
    return allow


# ---- word-level rules -------------------------------------------------------


def _captions(text):
    """Cleaned text that keeps only the \\caption{...} contents. Offsets are preserved."""
    t = _strip(text)
    out = [c if c == "\n" else " " for c in t]
    for m in re.finditer(r"\\caption\*?(?:\[[^\]]*\])?\{", t):
        depth, i = 1, m.end()
        while i < len(t) and depth:
            if t[i] == "\\":
                i += 1
            elif t[i] == "{":
                depth += 1
            elif t[i] == "}":
                depth -= 1
            i += 1
        end = i - 1 if depth == 0 else len(t)
        out[m.end() : end] = t[m.end() : end]
    return clean("".join(out))


def _word_text(cleaned, caps):
    """Prose plus caption text in one string without BREAK marks. Same length as the source."""
    out = []
    for c, k in zip(cleaned, caps):
        if c == BREAK:
            c = " "
        out.append(k if c in " \t" and k not in " \t" + BREAK else c)
    return "".join(out)


PASSIVE = re.compile(
    r"(?<!\w)(?:am|is|are|was|were|be|been|being)"
    r"(?:\s+(?:not|also|only|then|still|never|always|already|\w+ly)(?!\w)){0,2}"
    r"\s+(?:\w+ed|known|shown|given|taken|written|seen|done|made|sent|kept|held|built|found"
    r"|bound|chosen|drawn|hidden|broken|run|set|put|read|left|lost|proven)(?!\w)"
    r"|(?<!\w)(?:has|have|had)\s+(?:not\s+)?been(?!\w)",
    re.I,
)

# verb: (forms, particles)
_PHRASAL = {
    "set": ("set sets setting", "up out off"),
    "carry": ("carry carries carried carrying", "out"),
    "find": ("find finds found finding", "out"),
    "point": ("point points pointed pointing", "out"),
    "look": ("look looks looked looking", "up"),
    "go": ("go goes went gone going", "on back"),
    "give": ("give gives gave given giving", "up"),
    "take": ("take takes took taken taking", "over off up out"),
    "make": ("make makes made making", "up"),
    "turn": ("turn turns turned turning", "on off out"),
    "shut": ("shut shuts shutting", "down"),
    "break": ("break breaks broke broken breaking", "down"),
    "fill": ("fill fills filled filling", "in out"),
    "rule": ("rule rules ruled ruling", "out"),
    "back": ("back backs backed backing", "up"),
    "end": ("end ends ended ending", "up"),
    "come": ("come comes came coming", "up out"),
    "show": ("show shows showed shown showing", "up"),
    "put": ("put puts putting", "in out off"),
    "keep": ("keep keeps kept keeping", "up"),
    "cut": ("cut cuts cutting", "off"),
    "leave": ("leave leaves left leaving", "out"),
    "build": ("build builds built building", "up"),
    "figure": ("figure figures figured figuring", "out"),
    "run": ("run runs ran running", "out"),
    "write": ("write writes wrote written writing", "down out up"),
    "sign": ("sign signs signed signing", "up"),
    "log": ("log logs logged logging", "in out"),
    "pass": ("pass passes passed passing", "on"),
    "hand": ("hand hands handed handing", "off over"),
    "work": ("work works worked working", "out"),
    "bring": ("bring brings brought bringing", "up about"),
    "fall": ("fall falls fell fallen falling", "back"),
    "hold": ("hold holds held holding", "up back"),
    "lay": ("lay lays laid laying", "out"),
    "pick": ("pick picks picked picking", "up"),
    "roll": ("roll rolls rolled rolling", "back out"),
    "sum": ("sum sums summed summing", "up"),
    "throw": ("throw throws threw thrown throwing", "away"),
}
_PH_FORM = {}
for _forms, _parts in _PHRASAL.values():
    for _f in _forms.split():
        _PH_FORM.setdefault(_f, set()).update(_parts.split())
_PH_TOKEN = re.compile(
    r"(?<![\w-])(" + "|".join(sorted(_PH_FORM, key=len, reverse=True)) + r")(?![\w-])", re.I
)
_PH_GAP = {
    f: re.compile(r"(?:\s+[\w'-]+){0,3}?\s+(?:" + "|".join(sorted(ps)) + r")(?!\w)", re.I)
    for f, ps in _PH_FORM.items()
}

CONTRACTION = re.compile(
    r"(?<![A-Za-z])[A-Za-z]+(?:n['\u2019]t|['\u2019](?:re|ve|ll|d|m))(?![A-Za-z'\u2019])"
    r"|(?<![A-Za-z])(?:it|that|there|here|what|who|let)['\u2019]s(?![A-Za-z'\u2019])",
    re.I,
)

SIMPLE = (
    (r"utiliz(?:e|es|ed|ing)", "use"),
    (r"facilitat(?:e|es|ed|ing)", "help"),
    (r"commenc(?:e|es|ed|ing)", "start"),
    (r"prior\s+to", "before"),
    (r"in\s+order\s+to", "to"),
    (r"approximately", "about"),
    (r"sufficient", "enough"),
    (r"numerous", "many"),
    (r"subsequently", "then"),
)
SIMPLE_RE = re.compile(
    r"(?<!\w)(?:" + "|".join(f"(?P<w{i}>{p})" for i, (p, _) in enumerate(SIMPLE)) + r")(?!\w)",
    re.I,
)


def _word_findings(w):
    """Yield (allow rule or None, start, end, message) for the word-level rules."""
    for m in re.finditer(r"(?<![A-Za-z-])[A-Za-z-]*ing(?![A-Za-z])", w):
        if sum(c.isalpha() for c in m.group(0)) >= 5:
            yield "ing", m.start(), m.end(), f"R-e: -ing word '{m.group(0)}'"
    for m in PASSIVE.finditer(w):
        yield "passive", m.start(), m.end(), f"R-c: passive voice '{' '.join(m.group(0).split())}'"
    for m in _PH_TOKEN.finditer(w):
        g = _PH_GAP[m.group(1).lower()].match(w, m.end())
        if g:
            span = " ".join(w[m.start() : g.end()].split())
            yield "phrasal", m.start(), g.end(), f"R-h: phrasal verb '{span}'"
    for m in re.finditer(";", w):
        yield "semicolon", m.start(), m.end(), "R-i: semicolon"
    for m in CONTRACTION.finditer(w):
        yield None, m.start(), m.end(), f"R-j: contraction '{m.group(0)}'"
    for m in SIMPLE_RE.finditer(w):
        use = SIMPLE[int(m.lastgroup[1:])][1]
        yield "complex", m.start(), m.end(), f"R-n: '{' '.join(m.group(0).split())}' -> use '{use}'"


# ---- paragraphs -------------------------------------------------------------


def _paragraph_findings(raw, cleaned):
    """R-b on prose. A paragraph ends at a blank line, a heading, \\item or a list begin/end."""
    chars = list(cleaned)
    pat = r"\\item(?![a-zA-Z])|\\(?:begin|end)\{(?:itemize|enumerate|inparaitem|description)\*?\}"
    for m in re.finditer(pat, _strip(raw)):
        chars[m.start()] = BREAK
    text = "".join(chars)
    found, pos = [], 0
    for seg in re.split("(" + BREAK + r"|\n[ \t]*\n)", text):
        start, pos = pos, pos + len(seg)
        n = sum(1 for _, s in sentences(seg) if count_words(s))
        if n > MAX_SENTENCES:
            first = start + len(seg) - len(seg.lstrip(" \t\n"))
            found.append((raw.count("\n", 0, first) + 1, f"R-b: paragraph has {n} sentences"))
    return found


def check_text(text, name="<text>", allow=None):
    """Return (list of report lines, number of sentences). allow: see load_allow."""
    allow = allow or {}
    cleaned = clean(text)
    found, n = [], 0
    for off, s in sentences(cleaned):
        words = count_words(s)
        if words == 0:
            continue
        n += 1
        if words > LIMIT:
            first = off + (len(s) - len(s.lstrip(" \t\n" + BREAK)))
            line = text.count("\n", 0, first) + 1
            preview = " ".join(s.replace(BREAK, " ").split())[:60]
            found.append((line, f"{words} words: {preview}"))
    found += _paragraph_findings(text, cleaned)
    w = _word_text(cleaned, _captions(text))
    spans = {r: [(m.start(), m.end()) for rx in allow.get(r, ()) for m in rx.finditer(w)] for r in RULES}
    for rule, a, b, msg in _word_findings(w):
        if any(a < y and x < b for x, y in spans.get(rule, ())):
            continue
        found.append((text.count("\n", 0, a) + 1, msg))
    found.sort(key=lambda f: f[0])
    return [f"{name}:{line}: {msg}" for line, msg in found], n


def self_test():
    w = lambda n: " ".join(["word"] * n)
    fails = []

    def expect(label, cond):
        if not cond:
            fails.append(label)

    expect("30 words fails", len(check_text(w(30) + ".")[0]) == 1)
    expect("25 words passes", check_text(w(25) + ".")[0] == [])
    expect("20 words passes", check_text(w(20) + ".")[0] == [])
    expect("table ignored", check_text("\\begin{table}\n" + w(26) + ".\n\\end{table}\nOk.")[0] == [])
    expect("tabular* ignored", check_text("\\begin{tabular*}x " + w(40) + ".\\end{tabular*}")[0] == [])
    expect("math not counted", check_text("Let $" + w(40) + "$ hold \\[ " + w(40) + " \\] now.")[0] == [])
    expect("equation env ignored", check_text("\\begin{equation}" + w(40) + "\\end{equation}")[0] == [])
    expect("comment ignored", check_text("Short. % " + w(40))[0] == [])
    expect("escaped percent kept", len(check_text(w(24) + " 5\\% more words.")[0]) == 1)
    expect("cite removed", check_text(w(25) + "\\cite{a,b} \\ref{x}.")[0] == [])
    expect("emph keeps text", len(check_text("\\emph{" + w(26) + "}.")[0]) == 1)
    expect("bibliography cut", check_text("Ok.\n\\bibliography{refs}\n" + w(40) + ".")[0] == [])
    expect("thebibliography skipped", check_text("\\begin{thebibliography}{9}" + w(40) + ".\\end{thebibliography}")[0] == [])
    bad, n = check_text("Fig. 2 shows e.g. the result, i.e. it works, et al. agree. Next one.")
    expect("abbreviations do not split", bad == [] and n == 2)
    bad, n = check_text("\\section{Title}\nSome text here.")
    expect("heading is own sentence", n == 2)
    bad, _ = check_text("Short one.\n\n" + w(13) + "\n" + w(13) + ".", "f.tex")
    expect("two-line sentence reports first line", len(bad) == 1 and bad[0].startswith("f.tex:3: 26 words: "))
    bad, n = check_text("One.\n\nTwo\nlines here.")
    expect("blank line splits", n == 3 - 1 and bad == [])
    expect("empty input", check_text("") == ([], 0))
    expect("etc ends a sentence", check_text("Use A, B, etc. Then go.")[1] == 2)
    expect("No. 5 does not split", check_text("See No. 5 now.")[1] == 1)
    expect("No. word splits", check_text("I said no. Then left.")[1] == 2)
    # comments: an odd number of backslashes escapes the %, an even number does not
    expect("escaped % is text", len(check_text(w(25) + " 5\\% more.")[0]) == 1)
    expect("even backslashes then % is comment", check_text("Short.\\\\ % " + w(40))[0] == [])
    expect("three backslashes then % is text", len(check_text(w(25) + " \\\\\\% more.")[0]) == 1)
    # clean() keeps every offset and newline
    for src in ("a\\\\b \\% c \\$ d\n\\emph{x} % y\n$m$ \\section{T} \\cite{k}\n", "\\\\foo"):
        expect("clean keeps length", len(clean(src)) == len(src))
        expect("clean keeps newlines", clean(src).count("\n") == src.count("\n"))
    bad, _ = check_text("A\\\\ b\\% c\\$ d\n\n" + w(26) + ".", "g.tex")
    expect("line number after escapes", len(bad) == 1 and ":3:" in bad[0])
    expect("linebreak then word counted", len(check_text("x\\\\" + w(25) + ".")[0]) == 1)
    # rules R-b to R-n
    one = lambda t, allow=None: [b.split(": ", 2)[1] for b in check_text(t, "t", allow)[0]]
    expect("R-b 7 sentences", one(" ".join(["A b."] * 7)) == ["R-b"])
    expect("R-b 6 sentences ok", one(" ".join(["A b."] * 6)) == [])
    expect("R-b blank line splits", one(" ".join(["A b."] * 4) + "\n\n" + " ".join(["A b."] * 4)) == [])
    expect("R-b item splits", one("\\begin{itemize}\\item " + " ".join(["A b."] * 4) + "\\item " + " ".join(["A b."] * 4) + "\\end{itemize}") == [])
    expect("R-b line", check_text("X.\n\n" + " ".join(["A b."] * 7), "t")[0] == ["t:3: R-b: paragraph has 7 sentences"])
    expect("R-e flags using", one("We use using it.") == ["R-e"])
    expect("R-e short ok", one("A ring and king sing.") == [])
    expect("R-e allow", one("The encoding holds.", {"ing": [re.compile(r"encoding")]}) == [])
    expect("R-c passive", one("It was not only used.") == ["R-c"])
    expect("R-c perfect", one("It has not been seen.") == ["R-c"])
    expect("R-c active ok", one("The node used it.") == [])
    expect("R-h phrasal", one("We set the flag up.") == ["R-h"])
    expect("R-h inflection", one("It carried out the test.") == ["R-h"])
    expect("R-h punctuation blocks", one("We set it. Up it goes.") == [])
    expect("R-i semicolon", one("A b; c d.") == ["R-i"])
    expect("R-j contractions", one("It doesn't work and it's bad. We\u2019re here.") == ["R-j"] * 3)
    expect("R-j possessive ok", one("The node's key holds.") == [])
    expect("R-j latex quote ok", one("``Quoted'' text, and ``it'' too.") == [])
    expect("R-n simple", check_text("We utilize it.")[0] == ["<text>:1: R-n: 'utilize' -> use 'use'"])
    expect("R-n in order to", one("We act in order to win.") == ["R-n"])
    # captions: word rules only, long caption passes R-a and R-b
    cap = "\\begin{figure}\\caption{" + w(40) + " is used; ok.}\\end{figure}"
    expect("caption word rules", one(cap) == ["R-c", "R-i"])
    expect("caption no R-a", one("\\begin{figure*}\\caption{" + w(40) + ".}\\end{figure*}") == [])
    expect("table cell exempt", one("\\begin{table}\\begin{tabular}{l}is used; we utilize\\\\\\end{tabular}\\end{table}") == [])
    expect("caption length kept", len(_captions("a \\caption{x} b")) == len("a \\caption{x} b"))
    if fails:
        for f in fails:
            print("self-test FAILED:", f)
        return 1
    print("ste_check: self-test OK")
    return 0


def main(argv):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    if argv == ["--self-test"]:
        return self_test()
    if not argv or argv[0].startswith("-"):
        print(__doc__)
        return 2
    try:
        allow = load_allow()
    except AllowError as e:
        print(f"ste_check: allow-list: {e}", file=sys.stderr)
        return 2
    total, failed = 0, False
    for path in argv:
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except (OSError, UnicodeDecodeError) as e:
            reason = getattr(e, "strerror", None) or e
            print(f"ste_check: cannot read {path}: {reason}", file=sys.stderr)
            return 2
        bad, n = check_text(text, path, allow)
        total += n
        for line in bad:
            print(line)
        failed = failed or bool(bad)
    if failed:
        return 1
    print(f"ste_check: OK ({total} sentences)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
