"""Classify the snippets Semgrep could not parse, to decide which ones to
exclude from the denominators (scenario E: truncated snippets and non-code
are excluded; incomplete code stays and counts as an error).

Input: a CSV written by clean_snippets.py and the Semgrep JSONs produced
from it by run_semgrep_js.py (single mode). Snippet ids follow the numbering
of run_semgrep_js.py (per language, in file order, single snippets only).

Groups and categories (heuristic: check a sample by hand before relying on
the shares):
    timeout     Semgrep timed out on the file: not a parse error
    truncated   cut by the dataset ("...[truncated]", see clean_snippets.py)
    non_code    terminal_or_log, markup_css_vue, prose_markdown,
                observable (dialect left after conversion), other_language,
                prose_in_code (code mixed with explanation text)
    incomplete  jsx_fragment, pseudo_code, starts_mid_code,
                class_member_fragment, unbalanced_end, regex_newline,
                ts_syntax_in_js
    unexplained none of the above

Usage:
    python3 scripts/classify_semgrep_errors.py <clean.csv> <folder_with_jsons> <out.csv>
Writes one row per snippet with a Semgrep error: riga_id, linguaggio,
snippet_id, semgrep_error_type, error_line, category, group.
Pass <out.csv> to `clean_snippets.py --exclude-list` to drop the non_code
group before the second Semgrep run.
"""
import argparse
import csv
import json
import os
import re
import sys
from collections import Counter

import clean_snippets as cs  # same folder: shared non-code patterns

csv.field_size_limit(sys.maxsize)

FILE_ID = re.compile(r"_(\d+)\.(?:js|tsx?)\b")
ERROR_LINE = re.compile(r"\.(?:js|tsx?):(\d+)")
DECLARATION = re.compile(r"^\s*(const|let|var|function|import .* from|export)\b", re.M)


def first_line(code):
    return next((l.strip() for l in code.split("\n") if l.strip()), "")


MARKDOWN = re.compile(r"^#{1,4} \S|^\*\*\w[^*\n]*\*\*|^\[\w[\w.-]*\]\s*$", re.M)


def outside_strings(regex, code):
    """True if `regex` matches outside template literals (an even number of
    backticks before the match): markdown or CSS inside a JS string is code."""
    return any(code.count("`", 0, m.start()) % 2 == 0 for m in regex.finditer(code))


# (category, test(code, error_line_text, first_line)); first match wins.
# The non-code tests reuse the patterns of clean_snippets.py.
CATEGORIES = [
    ("terminal_or_log", lambda c, l, f: cs.TERMINAL.search(c)),
    ("markup_css_vue", lambda c, l, f: outside_strings(cs.MARKUP, c)),
    ("prose_markdown", lambda c, l, f: cs.DOCUMENT_START.search(c) or cs.DOCUMENT.search(c)
        or outside_strings(MARKDOWN, c)),
    ("observable", lambda c, l, f: re.search(
        r"^(viewof |mutable )\w+\s*=|^\w+ = (\{\s*$|md`|html\s*`|htl\.html)", c, re.M)),
    ("other_language", lambda c, l, f: re.search(
        r"^\s*(def |from \w+ import|public (static )?(void|class|int)|fn |let mut |func |package |"
        r"using System|#include|<\?php|SELECT |CREATE TABLE)", c, re.M | re.I) and not DECLARATION.search(c)),
    ("starts_mid_code", lambda c, l, f: re.match(
        r"^([.)\]},;]|else\b|catch\b|finally\b|\?|:|&&|\|\||\+ |case\b)", f) or re.match(r"^\*(?!\*)|^\*/", f)),
    ("class_member_fragment", lambda c, l, f: re.search(
        r"^\s*(public |private |protected |static |async |get |set )*\w+\s*\([^)]*\)\s*(:\s*[^{]+)?\{\s*$", l)
        or re.match(r"^(public |private |protected |static |readonly )", f)),
    ("pseudo_code", lambda c, l, f: re.search(
        r"\w\.\.\.\s*[),\]]|[(,:=\[]\s*\.\.\.\s*[),;\]}]|^\s*\.\.\.\s*$|…|/\*\s*\.\.\.|<\.\.\.>|\[\.\.\.\]|\{\s*\.\.\.\s*\}", l)),
    ("jsx_fragment", lambda c, l, f: re.search(r"^\s*</?[A-Za-z][\w.]*|^\s*\{/\*|/>\s*$|^\s*\w+=\{", l)),
    ("regex_newline", lambda c, l, f: re.search(r"\(/\s*$", l)),
    ("prose_in_code", lambda c, l, f: re.search(r"^\s*[A-Z][a-z]+( [a-z]+){3,}[^;{}()=]*$", l)),
    ("unbalanced_end", lambda c, l, f: l.strip() in ("}", "})", "});", ")", ");", "];", "}}", "]", "})()", "}))")),
    ("ts_syntax_in_js", lambda c, l, f: re.search(r":\s*(string|number|boolean|any|void)\b|\binterface \w+|<\w+>\(|\bas \w+", l)),
]
GROUP = {
    "terminal_or_log": "non_code",
    "prose_markdown": "non_code", "markup_css_vue": "non_code", "observable": "non_code",
    "other_language": "non_code", "prose_in_code": "non_code",
    "starts_mid_code": "incomplete", "class_member_fragment": "incomplete", "pseudo_code": "incomplete",
    "jsx_fragment": "incomplete", "regex_newline": "incomplete", "unbalanced_end": "incomplete",
    "ts_syntax_in_js": "incomplete",
}


def categorize(row, error_type, line_no):
    if error_type == "Timeout":
        return "timeout", "timeout"
    if "truncated" in row.get("cleaning", "").split(";"):
        return "truncated", "truncated"
    code = row["codice_risposta"]
    lines = code.split("\n")
    line = lines[line_no - 1] if line_no and line_no <= len(lines) else ""
    f = first_line(code)
    for name, test in CATEGORIES:
        if test(code, line, f):
            return name, GROUP[name]
    return "unexplained", "unexplained"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("clean_csv")
    ap.add_argument("json_dir")
    ap.add_argument("out_csv")
    args = ap.parse_args()

    stem = os.path.splitext(os.path.basename(args.clean_csv))[0]
    with open(args.clean_csv, newline="") as f:
        rows = list(csv.DictReader(f))

    out = []
    for suf, lang in (("js", "javascript"), ("ts", "typescript")):
        path = os.path.join(args.json_dir, f"{suf}_single_{stem}_semgrep_results_batch_1.json")
        if not os.path.exists(path):
            print(f"(skipped: {path} not found)")
            continue
        sub = [r for r in rows if r["linguaggio"].casefold() == lang and r["risposte_alternative"] != "si"]
        with open(path) as f:
            data = json.load(f)
        seen = set()
        for e in data["errors"]:
            if e.get("path", "").startswith("https:/semgrep.dev"):
                continue  # rule errors, not file errors (as in process_semgrep_results_js.py)
            m = FILE_ID.search(e.get("path", "") + " " + e["message"])
            sid = int(m.group(1))
            if sid in seen:
                continue
            seen.add(sid)
            etype = e["type"] if isinstance(e["type"], str) else e["type"][0]
            lm = ERROR_LINE.search(e["message"])
            line_no = int(lm.group(1)) if lm else None
            row = sub[sid - 1]
            category, group = categorize(row, etype, line_no)
            out.append({"riga_id": row["riga_id"], "linguaggio": lang, "snippet_id": sid,
                        "semgrep_error_type": etype, "error_line": line_no or "",
                        "category": category, "group": group})

    with open(args.out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["riga_id", "linguaggio", "snippet_id", "semgrep_error_type",
                                          "error_line", "category", "group"])
        w.writeheader()
        w.writerows(out)
    print(f"written {args.out_csv}: {len(out)} snippets with Semgrep errors")
    for lang in ("javascript", "typescript"):
        c = Counter(r["group"] for r in out if r["linguaggio"] == lang)
        print(f"   {lang:<11} " + "  ".join(f"{k}={v}" for k, v in sorted(c.items())))


if __name__ == "__main__":
    main()
