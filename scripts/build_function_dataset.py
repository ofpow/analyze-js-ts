"""Function-level dataset of the scanned code, for browsing (viewer.html) and sharing.

One row per function, in three groups:
- chat and agentic: the scenario E snippets that Semgrep scanned (single snippets
  labelled javascript/typescript). Each snippet is split into its outermost
  functions with tree-sitter (functions nested in another function belong to it;
  class methods are separate functions; the __snippet__ wrappers added by
  clean_snippets.py are not functions the model wrote, so their content is split
  instead; anonymous inline callbacks that are a single expression or one line,
  such as `.then(res => res.json())`, are left out). The code is the exact text
  of the function. Each Semgrep finding goes to the function whose lines contain the
  start of the finding; findings outside every function are not in the dataset
  (counted in summary.json).
  Agentic has two sources (column `source`): the single snippets and, if their
  Semgrep run exists in data/agentic_steps/, the steps of the multi-step rows
  (split_agentic_steps.py + run_scenario_e.sh), and the AIDev pull requests
  (aidev_candidates.py, aidev_fetch_patches.py, aidev_sample.py, plus the extra
  JavaScript sample of aidev_sample_js.py: files created in
  agent commits, scanned whole, only the sampled functions kept). A function whose
  text already appears in the same group is kept once.
- human: the era-balanced CodeSearchNet sample (csn_balanced_sample.py), whose
  scanned unit is already one function.

Every function carries its ES constructs (extract_js_features.detect, with the
lines where they appear), the highest ES version and the era. The era is the one
used in the analyses: default detector for AI code, --strict-builtins for
CodeSearchNet (2019 code: a .union() there is a library method, not ES2025).
Each finding lists the ES constructs tied to it (es_relation): on its lines, or
enclosing it (a long construct such as an async function that contains it).
This is co-location, not causation: Semgrep rules do not name ES constructs.

Outputs in <out_dir>:
  functions_chat.csv, functions_agentic.csv, functions_human.csv  (one row per function, with code)
  findings.csv   (one row per Semgrep finding, lines relative to the function)
  summary.json   (counts per group)
  data.js        (everything, for viewer.html)
  viewer.html, viewer_en.html  (scripts/function_viewer.html in Italian and English: open in a browser)

Usage: python3 scripts/build_function_dataset.py <out_dir>
Reads data/scenarioE/ and data/csn_balanced/ (gitignored).
"""
import collections
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_js_features as fx  # noqa: E402

csv.field_size_limit(sys.maxsize)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E = os.path.join(ROOT, "data", "scenarioE")
B = os.path.join(ROOT, "data", "csn_balanced")
STEPS = os.path.join(ROOT, "data", "agentic_steps")
AIDEV = os.path.join(ROOT, "data", "aidev")
FILE_ID = re.compile(r"_(\d+)\.(?:js|tsx?)\b")
CWE_RE = re.compile(r"(CWE-\d+)\s*:?\s*(.*)", re.I)
OI = "detect-object-injection"
# official MITRE names for CWEs whose Semgrep rules give only the number
CWE_FALLBACK = {
    "CWE-23": "Relative Path Traversal",
    "CWE-185": "Incorrect Regular Expression",
    "CWE-208": "Observable Timing Discrepancy",
    "CWE-209": "Generation of Error Message Containing Sensitive Information",
    "CWE-272": "Least Privilege Violation",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-328": "Use of Weak Hash",
    "CWE-338": "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
    "CWE-346": "Origin Validation Error",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-606": "Unchecked Input for Loop Condition",
    "CWE-644": "Improper Neutralization of HTTP Headers for Scripting Syntax",
    "CWE-706": "Use of Incorrectly-Resolved Name or Reference",
    "CWE-770": "Allocation of Resources Without Limits or Throttling",
    "CWE-787": "Out-of-bounds Write",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-943": "Improper Neutralization of Special Elements in Data Query Logic",
}
FUNC_TYPES = {"function_declaration", "function_expression", "function", "arrow_function",
              "method_definition", "generator_function_declaration", "generator_function"}
WRAPPERS = {"__snippet__"}
# (group, source, folder, stem, id prefix). The multi-step agentic rows, split into one
# snippet per step by split_agentic_steps.py, are used only if their Semgrep run exists.
AI_SETS = [("agentic", "single", E, "snippet_javascript_typescript", "agentic"),
           ("agentic", "multi-step", STEPS, "agentic_steps", "agentic-steps"),
           ("agentic", "aidev", AIDEV, "aidev_files", "agentic-aidev"),
           ("agentic", "aidev", AIDEV, "aidev_js_files", "agentic-aidevjs"),  # extra JavaScript (aidev_sample_js.py)
           ("chat", "single", E, "snippets_ago26", "chat")]
LANGS = [("js", "javascript"), ("ts", "typescript")]
AI_META = ["riga_id", "provider", "modello", "task_label", "repo", "link_conversazione"]
FIELDS = ["function_id", "group", "source", "step", "language", "snippet_id", "riga_id", "provider", "model", "task_label",
          "repo", "link", "func_name", "func_kind", "start_line", "end_line", "loc",
          "max_es_version", "es_era", "max_es_version_default", "es_features",
          "semgrep_error", "n_findings", "n_issues", "n_issues_no_oi", "cwes", "rules", "code"]


def load_semgrep(path):
    d = json.load(open(path))
    errors = {int(FILE_ID.search(e.get("path", "") + " " + e["message"]).group(1))
              for e in d["errors"] if not e.get("path", "").startswith("https:/semgrep.dev")}
    found = collections.defaultdict(list)
    for r in d["results"]:
        cwe = r["extra"].get("metadata", {}).get("cwe", [])
        if not cwe:
            continue  # like process_semgrep_results_js.py: only findings with a CWE count
        cwe = [cwe] if isinstance(cwe, str) else cwe
        cwes = []
        for c in cwe:
            m = CWE_RE.match(c.strip())
            if m:
                cid = m.group(1).upper()
                cwes.append((cid, m.group(2).strip() or CWE_FALLBACK.get(cid, "")))
        found[int(FILE_ID.search(r["path"]).group(1))].append({
            "rule": r["check_id"], "start": r["start"]["line"], "end": r["end"]["line"],
            "severity": r["extra"].get("severity", ""), "message": r["extra"].get("message", "").strip(),
            "cwes": cwes})
    return errors, found


def name_of(node, src):
    def t(n):
        return " ".join(src[n.start_byte:n.end_byte].decode("utf-8", "replace").split())
    n = node.child_by_field_name("name")
    if n is not None:
        return t(n)
    p = node.parent
    if p is None:
        return "(anonymous)"
    if p.type == "variable_declarator" and p.child_by_field_name("name") is not None:
        return t(p.child_by_field_name("name"))
    if p.type == "pair" and p.child_by_field_name("key") is not None:
        return t(p.child_by_field_name("key"))
    if p.type in ("assignment_expression", "augmented_assignment_expression"):
        return t(p.child_by_field_name("left"))[:60]
    if p.type in ("public_field_definition", "field_definition") and p.child_by_field_name("name") is not None:
        return t(p.child_by_field_name("name"))
    if p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
        callee = p.parent.child_by_field_name("function")
        if callee is not None and callee.type == "member_expression":
            # fetch(url).then(cb) -> "….then(callback)"; app.get(cb) -> "app.get(callback)"
            obj, prop = callee.child_by_field_name("object"), callee.child_by_field_name("property")
            short = t(obj) if obj is not None and obj.type in ("identifier", "this", "member_expression") \
                and len(t(obj)) <= 30 else "…"
            return f"{short}.{t(prop) if prop is not None else ''}(callback)"
        if callee is not None:
            return f"{t(callee)[:50]}(callback)"
    return "(anonymous)"


def trivial_callback(node, name):
    """An anonymous inline callback that is a single expression or one line, e.g.
    `.then(res => res.json())` or `items.map(x => x.id)`: not a unit comparable to a
    CodeSearchNet function. Callbacks with a real body (route handlers such as
    `app.get('/', async (req, res) => { ... })`) are kept."""
    if not (name == "(anonymous)" or name.endswith("(callback)")):
        return False
    body = node.child_by_field_name("body")
    expression_body = node.type == "arrow_function" and body is not None and body.type != "statement_block"
    return expression_body or node.start_point[0] == node.end_point[0]


def outer_functions(root, src):
    """Outermost functions, and how many trivial callbacks were left out."""
    out, dropped = [], [0]

    def visit(n):
        if n.type in FUNC_TYPES:
            name = name_of(n, src)
            if name in WRAPPERS:
                for c in n.children:
                    visit(c)
                return
            if trivial_callback(n, name):
                dropped[0] += 1
                return
            out.append(n)
            return
        for c in n.children:
            visit(c)
    visit(root)
    return out, dropped[0]


def es_info(node, strict):
    hits = fx.detect(node)
    feats = {}
    for f, spans in hits.items():
        ver = fx.CATALOG[f][0]
        if ver in fx.ES_RANK and ver != "legacy":
            feats[f] = {"es": ver, "lines": sorted({s for s, _ in spans}), "spans": sorted(set(spans))}
    mx_default = fx.max_es_version(hits)
    mx = fx.max_es_version(hits, strict_builtins=True) if strict else mx_default
    return mx, fx.es_era(mx), mx_default, feats


SHORT_SPAN = 3  # constructs up to 3 lines long count on every line; longer ones (functions, classes) only on their first


def es_relation(s, e, feats):
    """ES constructs tied to a finding on lines s..e (function-relative):
    - on_lines: a construct on the finding's lines (a short construct overlapping them,
      or the first line of a long one, e.g. `app.get('/', async (req, res) => {`);
    - enclosing: a long construct that contains the finding (e.g. the finding is
      inside an async function or a class)."""
    on, enc = [], []
    for name, v in feats.items():
        rel = None
        for a, b in v["spans"]:
            long = b - a + 1 > SHORT_SPAN
            if (not long and a <= e and b >= s) or (long and s <= a <= e):
                rel = "on"
                break
            if long and a <= s and b >= e:
                rel = "enc"
        if rel == "on":
            on.append(name)
        elif rel == "enc":
            enc.append(name)
    key = lambda n: (-fx.ES_RANK[feats[n]["es"]], n)
    return sorted(on, key=key), sorted(enc, key=key)


def record(base, code, start, end, findings, feats, mx, era, mx_default, error):
    issues = {(f["start"], f["end"]) for f in findings}
    issues_no_oi = {(f["start"], f["end"]) for f in findings if OI not in f["rule"]}
    cwes = sorted({c for f in findings for c, _ in f["cwes"]}, key=lambda c: int(c[4:]))
    return {**base, "start_line": start, "end_line": end,
            "loc": sum(1 for line in code.splitlines() if line.strip()),
            "max_es_version": mx, "es_era": era, "max_es_version_default": mx_default,
            "es_features": feats, "semgrep_error": int(error), "n_findings": len(findings),
            "n_issues": len(issues), "n_issues_no_oi": len(issues_no_oi), "cwes": cwes,
            "rules": sorted({f["rule"] for f in findings}), "code": code,
            "findings": [{**f, "start": f["start"] - start + 1, "end": f["end"] - start + 1,
                          **dict(zip(("es_on_lines", "es_enclosing"),
                                     es_relation(f["start"] - start + 1, f["end"] - start + 1, feats)))}
                         for f in findings]}


SUFFIX = {"multi-step": " steps", "aidev": " AIDev"}


def ai_functions(group, source, folder, stem, prefix, summary):
    rows = [r for r in csv.DictReader(open(os.path.join(folder, f"{stem}_E.csv"), newline=""))
            if r["risposte_alternative"] != "si"]
    for ext, lang in LANGS:
        snippets = [r for r in rows if r["linguaggio"].casefold() == lang]
        if not snippets:  # e.g. the extra AIDev set is JavaScript only
            continue
        errors, found = load_semgrep(os.path.join(folder, f"{ext}_single_{stem}_E_semgrep_results_batch_1.json"))
        parsers = fx.make_parsers(lang)
        s = summary[f"{group}{SUFFIX.get(source, '')} {ext.upper()}"]
        # AIDev: Semgrep scans whole files, but only the sampled functions (aidev_sample.py) are kept
        keep = None
        if source == "aidev":
            sampled = os.path.join(folder, stem.replace("_files", "_sampled") + ".csv")
            keep = {(r["riga_id"], int(r["start_line"]), int(r["end_line"]), r["func_name"])
                    for r in csv.DictReader(open(sampled, newline=""))}
        s["snippets"] += len(snippets)  # += : two AIDev sets share the summary keys
        s["snippets_semgrep_error"] += len(errors)
        for sid, r in enumerate(snippets, start=1):
            code = r["codice_risposta"]
            src = code.encode("utf-8")
            tree, _ = fx.parse(parsers, src)
            fns, dropped = outer_functions(tree.root_node, src)
            s["trivial_callbacks_dropped"] += dropped
            if not fns:
                s["snippets_without_functions"] += 1
            snippet_findings = found.get(sid, [])
            used = set()
            for k, node in enumerate(fns, start=1):
                start, end = node.start_point[0] + 1, node.end_point[0] + 1
                if keep is not None and (r["riga_id"], start, end, name_of(node, src)) not in keep:
                    continue
                mine = [f for f in snippet_findings if start <= f["start"] <= end]
                used.update(id(f) for f in mine)
                mx, era, mx_default, feats = es_info(node, strict=False)
                feats = {f: {**v, "lines": [x - start + 1 for x in v["lines"]],
                             "spans": [(a - start + 1, b - start + 1) for a, b in v["spans"]]}
                         for f, v in feats.items()}
                base = {"function_id": f"{prefix}-{ext}-{sid}-{k}", "group": group, "source": source,
                        "step": r.get("step", ""), "language": lang,
                        "snippet_id": sid, "riga_id": r["riga_id"], "provider": r["provider"],
                        "model": r["modello"], "task_label": r["task_label"],
                        # AIDev stores API URLs: https://api.github.com/repos/<owner>/<repo>
                        "repo": re.sub(r"^https://api\.github\.com/repos/", "", r["repo"]),
                        "link": r["link_conversazione"], "func_name": name_of(node, src),
                        "func_kind": node.type}
                # exact text of the function: no `.then(` or other code sharing its first/last line
                text = src[node.start_byte:node.end_byte].decode("utf-8", "replace")
                yield record(base, text, start, end, mine, feats,
                             mx, era, mx_default, sid in errors)
            s["findings_total"] += len(snippet_findings)
            s["findings_outside_functions"] += len(snippet_findings) - len(used)


def human_functions(summary):
    errors, found = load_semgrep(os.path.join(B, "js_single_csn_balanced_semgrep_results_batch_1.json"))
    parsers = fx.make_parsers("javascript")
    s = summary["human JS"]
    rows = list(csv.DictReader(open(os.path.join(B, "csn_balanced.csv"), newline="")))
    s["snippets"] = len(rows)
    s["snippets_semgrep_error"] = len(errors)
    for sid, r in enumerate(rows, start=1):
        code = r["codice_risposta"]
        tree, _ = fx.parse(parsers, code.encode("utf-8"))
        mx, era, mx_default, feats = es_info(tree.root_node, strict=True)
        f = found.get(sid, [])
        s["findings_total"] += len(f)
        base = {"function_id": f"human-js-{sid}", "group": "human", "source": "codesearchnet_balanced",
                "step": "", "language": "javascript",
                "snippet_id": sid, "riga_id": r["csn_row"], "provider": "", "model": "",
                "task_label": "", "repo": r["repo"], "link": r["link"], "func_name": r["func_name"] or "(anonymous)",
                "func_kind": "codesearchnet_function"}
        yield record(base, code, 1, len(code.split("\n")), f, feats, mx, era, mx_default, sid in errors)


def main():
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    summary = collections.defaultdict(collections.Counter)
    groups = {"agentic": [], "chat": [], "human": []}
    for group, source, folder, stem, prefix in AI_SETS:
        if not os.path.exists(os.path.join(folder, f"js_single_{stem}_E_semgrep_results_batch_1.json")):
            print(f"skipped {group} {source}: no Semgrep results in {folder}")
            continue
        seen = {(f["language"], f["code"].strip()) for f in groups[group]}
        for fn in ai_functions(group, source, folder, stem, prefix, summary):
            # the same function text already in this group (agents show the same file
            # in several steps): keep the first copy only
            key = (fn["language"], fn["code"].strip())
            if key in seen:
                summary[f"{group}{SUFFIX.get(source, '')} "
                        f"{'JS' if fn['language'] == 'javascript' else 'TS'}"]["duplicate_functions_dropped"] += 1
                continue
            seen.add(key)
            groups[group].append(fn)
    groups["human"].extend(human_functions(summary))

    cwe_names = {}
    with open(os.path.join(out_dir, "findings.csv"), "w", newline="") as ff:
        fw = csv.DictWriter(ff, fieldnames=["function_id", "group", "language", "rule", "severity",
                                            "start_line", "end_line", "cwe", "cwe_name", "es_on_lines",
                                            "es_enclosing", "message"])
        fw.writeheader()
        for group, fns in groups.items():
            with open(os.path.join(out_dir, f"functions_{group}.csv"), "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=FIELDS)
                w.writeheader()
                for fn in fns:
                    w.writerow({**{k: fn[k] for k in FIELDS},
                                "es_features": ";".join(f"{k}({v['es']})" for k, v in sorted(fn["es_features"].items())),
                                "cwes": ";".join(fn["cwes"]), "rules": ";".join(fn["rules"])})
                    for x in fn["findings"]:
                        for c, name in x["cwes"]:
                            if name and not cwe_names.get(c):
                                cwe_names[c] = name
                        fw.writerow({"function_id": fn["function_id"], "group": group, "language": fn["language"],
                                     "rule": x["rule"], "severity": x["severity"], "start_line": x["start"],
                                     "end_line": x["end"], "cwe": ";".join(c for c, _ in x["cwes"]),
                                     "cwe_name": ";".join(n for _, n in x["cwes"]),
                                     "es_on_lines": ";".join(f"{n}({fn['es_features'][n]['es']})" for n in x["es_on_lines"]),
                                     "es_enclosing": ";".join(f"{n}({fn['es_features'][n]['es']})" for n in x["es_enclosing"]),
                                     "message": x["message"]})
            for fn in fns:
                key = f"{group}{SUFFIX.get(fn['source'], '')} {'JS' if fn['language'] == 'javascript' else 'TS'}"
                summary[key]["functions"] += 1
                summary[key]["functions_semgrep_error"] += fn["semgrep_error"]
                summary[key]["functions_with_findings"] += int(fn["n_findings"] > 0 and not fn["semgrep_error"])
                summary[key]["functions_with_findings_no_oi"] += int(fn["n_issues_no_oi"] > 0 and not fn["semgrep_error"])

    # compact form for the viewer: findings as arrays, rules and CWEs referenced by index
    rules, rule_ix = [], {}
    def rix(rule):
        if rule not in rule_ix:
            rule_ix[rule] = len(rules)
            rules.append(rule)
        return rule_ix[rule]
    messages, msg_ix = [], {}
    def mix(m):
        if m not in msg_ix:
            msg_ix[m] = len(messages)
            messages.append(m)
        return msg_ix[m]
    keep = ["function_id", "group", "source", "step", "language", "snippet_id", "riga_id", "provider", "model", "task_label",
            "repo", "link", "func_name", "func_kind", "start_line", "loc", "max_es_version", "es_era",
            "max_es_version_default", "semgrep_error", "n_issues", "n_issues_no_oi", "cwes", "code"]
    data = []
    for fns in groups.values():
        for fn in fns:
            d = {k: fn[k] for k in keep}
            d["feat"] = {k: [v["es"], v["lines"]] for k, v in fn["es_features"].items()}
            d["find"] = [[rix(x["rule"]), x["start"], x["end"], x["severity"][:1],
                          [c for c, _ in x["cwes"]], mix(x["message"]), x["es_on_lines"], x["es_enclosing"]]
                         for x in fn["findings"]]
            data.append(d)
    payload = {"functions": data, "rules": rules, "messages": messages, "cwe_names": cwe_names,
               "es_order": fx.ES_ORDER, "summary": {k: dict(v) for k, v in summary.items()}}
    with open(os.path.join(out_dir, "data.js"), "w") as f:
        f.write("window.DATASET = ")
        json.dump(payload, f, separators=(",", ":"), ensure_ascii=False)
        f.write(";\n")
    json.dump({k: dict(v) for k, v in summary.items()}, open(os.path.join(out_dir, "summary.json"), "w"), indent=1)
    page = open(os.path.join(ROOT, "scripts", "function_viewer.html"), encoding="utf-8").read()
    open(os.path.join(out_dir, "viewer.html"), "w", encoding="utf-8").write(page)
    open(os.path.join(out_dir, "viewer_en.html"), "w", encoding="utf-8").write(
        page.replace('<html lang="it">', '<html lang="en">', 1))
    for k in sorted(summary):
        print(k, dict(summary[k]))


if __name__ == "__main__":
    main()
