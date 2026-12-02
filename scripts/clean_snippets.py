"""Clean a snippet CSV before running Semgrep, so that parse errors measure
broken code rather than things that are not code.

For every single snippet (risposte_alternative != 'si') labelled javascript or
typescript, in this order (each applied step is listed in `cleaning`):

1. strip_diff: unified-diff style snippets keep added and context lines.
2. strip_cat_n: tool output "The file <path> has been updated. Here's the
   result of running `cat -n` ..." is reduced to the numbered code; the
   language comes from the file extension (other extensions are excluded).
3. strip_line_numbers_*: line-number prefixes left by tools ("  12→",
   "2510. ", grep's "1364:" / "file.ts:12:") are removed when most lines
   carry them.
4. strip_system_reminder: <system-reminder> blocks injected by the agent
   into tool output are removed.
5. truncated: the dataset cut long tool output, ending in "...[truncated]"
   mid-line; the code is cut at the last complete line. Kept, but flagged so
   analyses can exclude incomplete snippets.
6. redacted_placeholder: anonymisation placeholders such as
   <AWS_SECRET_REDACTED> become plain identifiers (still a string inside
   string literals, no longer a syntax error outside them).
7. extract_script_block: Vue/Svelte/Astro/HTML files keep the code of their
   <script> blocks (lang="ts" makes them TypeScript).
8. observable_to_js: Observable notebook cells, a dialect Semgrep cannot
   parse, become plain JavaScript ("viewof x =" -> "const x =",
   "mutable x =" -> "let x =", block cell "x = { ... }" -> an immediately
   invoked `function`), kept only if this reduces parse errors.
9. Language: the label changes (relabel_*) only when the labelled grammar
   has parse errors and the other (JavaScript vs TypeScript/TSX) has none.
10. Fragment repair: the snippet is wrapped in a function, a class or an
   object literal (wrap_*), with or without unbalanced brackets closed or
   opened (balance_brackets); the first candidate that parses with no error
   is kept. If none does, the code stays unchanged: a partial repair does
   not help Semgrep, which then fails on the added lines.
11. Exclusion: snippets that still have an error ratio above
   --max-error-ratio AND look like terminal output or logs, markup/CSS,
   documents (markdown, prompts, directory trees, ASCII diagrams) or prose
   are excluded (`linguaggio` = "excluded", so run_semgrep_js.py and
   extract_js_features.py skip them). Broken code is kept: if Semgrep cannot
   parse it, it counts as an error.

Added columns: linguaggio_originale, source_kind, cleaning, parse_error_ratio,
excluded_reason. Other columns are kept; multi-snippet rows are copied as is.

Scenario E (used for the reported tables) also excludes truncated snippets
and the snippets that Semgrep could not parse and classify_semgrep_errors.py
classifies as non-code. This takes two passes:
    python3 scripts/clean_snippets.py in.csv pass1.csv --exclude-truncated
    (run Semgrep on pass1.csv)
    python3 scripts/classify_semgrep_errors.py pass1.csv <jsons> errors.csv
    python3 scripts/clean_snippets.py in.csv <stem>_E.csv --exclude-truncated --exclude-list errors.csv
    (run Semgrep and run_from_json.sh on <stem>_E.csv)

Usage:
    python3 scripts/clean_snippets.py <in.csv> <out.csv> [--max-error-ratio 0.1]
        [--exclude-truncated] [--exclude-list errors.csv] [--partial-repair]
"""
import argparse
import csv
import os
import re
import sys
from collections import Counter

import tree_sitter_javascript as ts_js
import tree_sitter_typescript as ts_ts
from tree_sitter import Language, Parser

csv.field_size_limit(sys.maxsize)

PARSERS = {
    "javascript": Parser(Language(ts_js.language())),
    "typescript": Parser(Language(ts_ts.language_typescript())),
    "tsx": Parser(Language(ts_ts.language_tsx())),
}
EXT_LANG = {
    "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "javascript",
    "ts": "typescript", "mts": "typescript", "cts": "typescript", "tsx": "typescript",
}

CAT_N_HEADER = re.compile(
    r"\A\s*The file (?P<path>.+?) has been updated\. Here's the result of running "
    r"`cat -n` on a snippet of the edited file:\s*\n")
LINE_NO = re.compile(r"^\s*\d+→(?P<code>.*)$")
# Line-number prefixes left by tools: Read/cat -n ("  12→"), numbered
# listings ("2510. "), grep -n matches and context lines ("1364:", "1365-").
LINE_NO_PREFIXES = {
    "arrow": re.compile(r"^\s*\d+→"),
    "dot": re.compile(r"^\s*\d+\.(?:\s|$)"),
    "grep": re.compile(r"^(?:\S+\.\w+[:-])?\d+[:-]"),
}
DIFF_ADDED = re.compile(r"^\+(?!\+\+)")
SYSTEM_REMINDER = re.compile(r"<system-reminder>.*?(</system-reminder>|\Z)", re.S)
TRUNCATED = "...[truncated]"
PARTIAL_REPAIR = False  # --partial-repair: keep the best repair even if it still has errors
CLOSERS = {")": "(", "]": "[", "}": "{"}
OPENERS = {v: k for k, v in CLOSERS.items()}

# Fragment repair: snippets are often a method without its class, statements
# without their function, or properties without their object. Each wrapper
# only adds syntax the fragment already implies (method shorthand and class
# members are ES2015 themselves; `function` and object literals are ES5).
WRAPPERS = [
    ("", "", ""),
    ("function __snippet__() {\n", "\n}", "wrap_function"),
    ("class __Snippet__ {\n", "\n}", "wrap_class"),
    ("({\n", "\n})", "wrap_object"),
]
REDACTED = re.compile(r"<([A-Z][A-Z0-9_]*_REDACTED)>")

# Non-code detection. A snippet is excluded only if one of these matches AND
# its best parse still has an error ratio above --max-error-ratio, so code
# that merely contains such text (in strings or comments) is kept.
TERMINAL = re.compile(
    r"^\s*(PS [A-Z]:\\|\S+@\S+[^\n]*[%$#] |\(base\) |\$ \S|npm (ERR|WARN)|"
    r"Exit code \d|={5,}.*(test session|passed|failed)|<tool_use_error>|<think>|commit [0-9a-f<])"
    # compiler/git messages start the line; indented "error:" is an object key
    r"|^(\S+:\d+(:\d+)?: )?(error|warning|fatal): "
    # shell exports, Homebrew, Jest code frames, HTTP/multipart headers
    r"|^export [A-Z_][A-Z0-9_]*=|^==> |^\s*>?\s*\d+ \| |^Content-(Type|Disposition): ", re.M)
PROSE = re.compile(r"(?:\b[A-Za-z]{2,}\b[ ,]+){8,}")
# Documents: a markdown heading or a prompt on the first line ("# " is not JS:
# private fields are "#x", shebangs "#!"; later headings may sit inside a
# template literal), directory trees and ASCII boxes anywhere.
DOCUMENT_START = re.compile(r"\A\s*(#{1,4} \S|You are )")
DOCUMENT = re.compile(r"^\s*[├└│]──|^\s*[+|][-=+]{5,}[+|]\s*$", re.M)
# Single-file components (once their <script> block was extracted) and CSS
# rules: a selector line (.class, #id, an HTML tag, :root, *) followed by a
# "property: value;" line.
MARKUP = re.compile(
    r"^\s*<(script|style|template)\b"
    r"|^\s*([.#][\w-]+|(html|body|div|span|a|p|h[1-6]|ul|ol|li|button|input|header|footer|main|section|nav|img|table|form|label)\b|:root)"
    r"[^{;()\n`]*\{[ \t]*\n\s*[a-z-]+\s*:\s*[^;\n]+;\s*$", re.M)
# a fragment may lack the closing tag: then the block runs to the end
SCRIPT_BLOCK = re.compile(r"<script\b(?P<attrs>[^>]*)>(?P<code>.*?)(</script>|\Z)", re.S)

# Observable notebook cells (a JavaScript dialect Semgrep cannot parse):
# "viewof x = ...", "mutable x = ...", and block cells "x = {" ... "}".
OBSERVABLE_VIEWOF = re.compile(r"^viewof (\w+)\s*=", re.M)
OBSERVABLE_MUTABLE = re.compile(r"^mutable (\w+)\s*=", re.M)
OBSERVABLE_BLOCK = re.compile(r"^(\w+)\s*=\s*\{[ \t]*$", re.M)


def error_bytes(root):
    total, stack = 0, [root]
    while stack:
        n = stack.pop()
        if n.type == "ERROR" or n.is_missing:
            total += max(n.end_byte - n.start_byte, 1)
        elif n.has_error:
            stack.extend(n.children)
    return total


def parse_errors(code, lang):
    b = code.encode("utf-8")
    if lang == "javascript":
        return error_bytes(PARSERS["javascript"].parse(b).root_node)
    return min(error_bytes(PARSERS["typescript"].parse(b).root_node),
               error_bytes(PARSERS["tsx"].parse(b).root_node))


def bracket_balance(code):
    """(openers to prepend, closers to append) that balance (), [] and {}.
    Strings, template literals and comments are skipped; regex literals are
    not recognised, which only matters if they contain unbalanced brackets."""
    stack, missing_open = [], []
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if c in "'\"`":
            j = i + 1
            while j < n and code[j] != c and not (c != "`" and code[j] == "\n"):
                j += 2 if code[j] == "\\" else 1
            i = j + 1
            continue
        if code.startswith("//", i):
            j = code.find("\n", i)
            i = n if j < 0 else j
            continue
        if code.startswith("/*", i):
            j = code.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c in OPENERS:
            stack.append(c)
        elif c in CLOSERS:
            if stack and stack[-1] == CLOSERS[c]:
                stack.pop()
            elif not stack:
                missing_open.append(CLOSERS[c])
        i += 1
    prefix = "".join(reversed(missing_open))
    suffix = "".join(OPENERS[o] for o in reversed(stack))
    return prefix, suffix


def best_wrapping(code, lang):
    """(error_bytes, prefix, suffix, steps) of the first repair that parses
    with no error; the unchanged code if none does (a partial repair does not
    help Semgrep, which then fails on the added lines). Candidates: each
    wrapper, with and without bracket balancing."""
    open_, close = bracket_balance(code)
    candidates = [(p, s, [t] if t else []) for p, s, t in WRAPPERS]
    if open_ or close:
        candidates += [(p + open_ + "\n", "\n" + close + s, ([t] if t else []) + ["balance_brackets"])
                       for p, s, t in WRAPPERS]
    unchanged = best = None
    for prefix, suffix, steps in candidates:
        err = parse_errors(prefix + code + suffix, lang)
        if unchanged is None:
            unchanged = (err, prefix, suffix, steps)
        if best is None or err < best[0]:
            best = (err, prefix, suffix, steps)
        if err == 0:
            return (err, prefix, suffix, steps)
    return best if PARTIAL_REPAIR else unchanged


def best_language(code, label):
    """(language, error_bytes, prefix, suffix, steps). The label changes only when
    the labelled language has parse errors and the other one parses with none:
    on broken code the grammar with fewer error bytes is often a coincidence."""
    other = "typescript" if label == "javascript" else "javascript"
    mine = best_wrapping(code, label)
    if mine[0] == 0:
        return (label,) + mine
    theirs = best_wrapping(code, other)
    if theirs[0] == 0:
        return (other,) + theirs
    return (label,) + mine


def strip_diff(code, min_share=0.6):
    """Unified-diff style snippets ('+' on most lines): keep added and context
    lines, drop removed ones. Returns (code, changed)."""
    lines = code.split("\n")
    non_empty = [l for l in lines if l.strip()]
    if not non_empty or sum(bool(DIFF_ADDED.match(l)) for l in non_empty) / len(non_empty) < min_share:
        return code, False
    out = [l[1:] if l[:1] in "+ " else l for l in lines if not l.startswith("-")]
    return "\n".join(out), True


def strip_cat_n(code):
    """(code, extension) for `cat -n` tool output, or None."""
    m = CAT_N_HEADER.match(code)
    if not m:
        return None
    lines = code[m.end():].split("\n")
    out = []
    for line in lines:
        lm = LINE_NO.match(line)
        if lm:
            out.append(lm.group("code"))
        elif line.strip():
            break  # text after the numbered block is not part of the file
    ext = m.group("path").strip().rsplit(".", 1)[-1].lower() if "." in m.group("path") else ""
    return "\n".join(out), ext


def strip_line_numbers(code, min_share=0.6):
    """Remove the dominant line-number prefix if at least `min_share` of the
    non-empty lines carry it; returns (code, prefix_name) or (code, None)."""
    lines = code.split("\n")
    non_empty = [l for l in lines if l.strip()]
    if not non_empty:
        return code, None
    name, rx = max(LINE_NO_PREFIXES.items(), key=lambda kv: sum(bool(kv[1].match(l)) for l in non_empty))
    if sum(bool(rx.match(l)) for l in non_empty) / len(non_empty) < min_share:
        return code, None
    return "\n".join(rx.sub("", l, count=1) for l in lines), name


def matching_brace(code, open_pos):
    """Index of the '}' matching the '{' at open_pos, or -1 (same skipping of
    strings and comments as bracket_balance)."""
    depth, i, n = 0, open_pos, len(code)
    while i < n:
        c = code[i]
        if c in "'\"`":
            j = i + 1
            while j < n and code[j] != c and not (c != "`" and code[j] == "\n"):
                j += 2 if code[j] == "\\" else 1
            i = j + 1
            continue
        if code.startswith("//", i):
            j = code.find("\n", i)
            i = n if j < 0 else j
            continue
        if code.startswith("/*", i):
            j = code.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def convert_observable(code):
    """Rewrite Observable cells as plain JavaScript. Block cells become an
    immediately invoked `function` (ES5; `function*` / `async function` only
    when the body already uses yield / await)."""
    code = OBSERVABLE_VIEWOF.sub(r"const \1 =", code)
    code = OBSERVABLE_MUTABLE.sub(r"let \1 =", code)
    pos = 0
    while True:
        m = OBSERVABLE_BLOCK.search(code, pos)
        if not m:
            return code
        open_pos = code.index("{", m.start())
        close = matching_brace(code, open_pos)
        if close < 0:
            return code
        body = code[open_pos + 1:close]
        fn = "function*" if re.search(r"\byield\b", body) else \
             "async function" if re.search(r"\bawait\b", body) else "function"
        head = f"const {m.group(1)} = ({fn} () {{"
        code = code[:m.start()] + head + body + "})()" + code[close + 1:]
        pos = m.start() + len(head)


def non_code_reason(code):
    """'terminal_or_log', 'markup', 'document', 'prose' or '' (looks like code)."""
    if TERMINAL.search(code):
        return "terminal_or_log"
    if MARKUP.search(code):
        return "markup"
    if DOCUMENT_START.search(code) or DOCUMENT.search(code):
        return "document"
    lines = [l for l in code.splitlines() if l.strip() and not l.strip().startswith(("//", "*", "/*"))]
    prose = sum(bool(PROSE.search(l)) for l in lines)
    if lines and prose / len(lines) > 0.3:
        return "prose"
    return ""


def clean_row(row, max_error_ratio):
    label = row["linguaggio"].casefold()
    code = row["codice_risposta"]
    kind, steps = "code", []

    code, changed = strip_diff(code)
    if changed:
        steps.append("strip_diff")

    cat = strip_cat_n(code)
    if cat is not None:
        code, ext = cat
        kind = "tool_cat_n"
        steps.append("strip_cat_n")
        if ext in EXT_LANG:
            label = EXT_LANG[ext]
        else:
            return code, "excluded", kind, steps, "", f"tool_output_{ext or 'no_ext'}"

    code, prefix = strip_line_numbers(code)
    if prefix:
        steps.append(f"strip_line_numbers_{prefix}")

    if TRUNCATED in code:
        # the line before the marker is cut mid-token: drop it too
        code = code[:code.index(TRUNCATED)].rstrip("\n").rsplit("\n", 1)[0]
        steps.append("truncated")

    if SYSTEM_REMINDER.search(code):
        code = SYSTEM_REMINDER.sub("", code)
        steps.append("strip_system_reminder")

    if REDACTED.search(code):
        code = REDACTED.sub(r"\1", code)
        steps.append("redacted_placeholder")

    # Vue/Svelte/Astro/HTML file: keep the code of its <script> blocks
    if re.match(r"\s*<(script|template|style)\b", code) or re.search(r"^\s*<template\b", code, re.M):
        blocks = [m for m in SCRIPT_BLOCK.finditer(code) if "src=" not in m.group("attrs")]
        if blocks:
            code = "\n".join(m.group("code").strip("\n") for m in blocks)
            if any(re.search(r"""lang=["']ts""", m.group("attrs")) for m in blocks):
                label = "typescript"
            steps.append("extract_script_block")

    if label == "javascript" and (OBSERVABLE_VIEWOF.search(code) or OBSERVABLE_MUTABLE.search(code)
                                  or OBSERVABLE_BLOCK.search(code)):
        converted = convert_observable(code)
        if parse_errors(converted, "javascript") < parse_errors(code, "javascript"):
            code = converted
            steps.append("observable_to_js")

    if not code.strip():
        return code, "excluded", kind, steps, 1.0, "empty"
    lang, err, prefix, suffix, repair = best_language(code, label)
    if lang != row["linguaggio"].casefold():
        steps.append(f"relabel_{row['linguaggio'].casefold()}_to_{lang}")
    ratio = err / len(code.encode("utf-8"))
    reason = non_code_reason(code) if ratio > max_error_ratio else ""
    if reason:
        return code, "excluded", kind, steps, ratio, reason
    steps += repair
    return prefix + code + suffix, lang, kind, steps, ratio, ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("in_csv")
    ap.add_argument("out_csv")
    ap.add_argument("--max-error-ratio", type=float, default=0.1)
    ap.add_argument("--partial-repair", action="store_true",
                    help="keep the repair with the fewest parse errors even if it is not error-free")
    ap.add_argument("--exclude-truncated", action="store_true",
                    help="exclude snippets the dataset truncated (scenario E)")
    ap.add_argument("--exclude-list",
                    help="CSV from classify_semgrep_errors.py: snippets in group non_code are "
                         "excluded (scenario E, second Semgrep pass)")
    args = ap.parse_args()
    global PARTIAL_REPAIR
    PARTIAL_REPAIR = args.partial_repair

    exclude = {}
    if args.exclude_list:
        with open(args.exclude_list, newline="") as f:
            exclude = {r["riga_id"]: r["category"] for r in csv.DictReader(f) if r["group"] == "non_code"}

    with open(args.in_csv, newline="") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames + ["linguaggio_originale", "source_kind", "cleaning",
                                      "parse_error_ratio", "excluded_reason"]
        rows = list(reader)

    summary = Counter()
    for row in rows:
        row["linguaggio_originale"] = row["linguaggio"]
        lang0 = row["linguaggio"].casefold()
        if lang0 not in ("javascript", "typescript") or row["risposte_alternative"] == "si":
            row.update(source_kind="", cleaning="", parse_error_ratio="", excluded_reason="")
            continue
        code, lang, kind, steps, ratio, reason = clean_row(row, args.max_error_ratio)
        if not reason and args.exclude_truncated and "truncated" in steps:
            lang, reason = "excluded", "truncated"
        if not reason and row["riga_id"] in exclude:
            lang, reason = "excluded", "semgrep_non_code:" + exclude[row["riga_id"]]
        row.update(
            codice_risposta=code,
            linguaggio=lang,
            source_kind=kind,
            cleaning=";".join(steps),
            parse_error_ratio="" if ratio == "" else round(ratio, 4),
            excluded_reason=reason,
        )
        summary[(lang0, lang if not reason else f"excluded:{reason}")] += 1
        for s in steps:
            summary[(lang0, f"step:{s}")] += 1

    with open(args.out_csv, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    print(f"written {args.out_csv}")
    for lang0 in ("javascript", "typescript"):
        n = sum(v for (l, k), v in summary.items() if l == lang0 and not k.startswith("step:"))
        print(f"\n{lang0} (original label): {n} single snippets")
        for (l, k), v in sorted(summary.items()):
            if l == lang0:
                print(f"   {k:<45} {v}")


if __name__ == "__main__":
    main()
