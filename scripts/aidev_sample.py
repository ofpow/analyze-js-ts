"""Balanced sample of agent-written functions from the AIDev patches
(aidev_candidates.py -> aidev_fetch_patches.py -> this script).

1. Each candidate is a file created in an agent commit: its content is the '+'
   lines of the patch. Files are dropped when the patch is missing (GitHub omits
   large ones) or incomplete (fewer '+' lines than `additions`), when they are
   tests, stories, mocks or configuration (not application code, and rare in the
   chat/agentic snippets), when their content repeats an earlier file, and when they
   look minified or generated (The Stack's filter: mean line length above 100 or a
   line above 1,000 characters), e.g. bundles committed under a new name.
2. Functions are extracted with the rules of build_function_dataset.py
   (outermost functions, no trivial one-line callbacks).
3. Sample: at most CAP functions per repository (as for the human sample), then
   at most TARGET functions per agent, at random (SEED).

Outputs in <dir>:
  aidev_files.csv      the files that contain a sampled function, in the snippet CSV
                       format of run_semgrep_js.py (one single snippet per file), with
                       agent, PR, commit and path; Semgrep scans whole files, so rules
                       see the imports and the context
  aidev_sampled.csv    the sampled functions: riga_id (file), start/end line, name;
                       build_function_dataset.py keeps only these

Usage: python3 scripts/aidev_sample.py data/aidev
"""
import csv
import os
import re
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_function_dataset as b  # noqa: E402
import extract_js_features as fx  # noqa: E402

CAP = 5
TARGET = 1000
SEED = 20261203
TS = re.compile(r"\.(?:ts|tsx|mts|cts)$", re.I)
NOT_APP = re.compile(r"(?:^|/)(?:__tests__|__mocks__|tests?|spec|e2e|fixtures?|mocks?|stories)/"
                     r"|\.(?:test|spec|stories|story|e2e|cy)\.[cm]?[jt]sx?$"
                     r"|(?:^|/)[^/]*\.config\.[cm]?[jt]s$|(?:^|/)(?:jest|vitest|playwright|setupTests)[^/]*$", re.I)


def content(patch, additions):
    lines = patch.split("\n")
    plus = [l[1:] for l in lines if l.startswith("+") and not l.startswith("+++")]
    if not lines or not lines[0].startswith("@@ -0,0 ") or len(plus) != int(additions or 0):
        return None
    return "\n".join(plus)


def usable_files(p, prefix, stats):
    """Patch rows -> application files with their content and a stable riga_id."""
    stats["files"] = len(p)
    p = p[p.patch.notna()]
    stats["with_patch"] = len(p)
    p = p[~p.filename.str.contains(NOT_APP)]
    stats["application_code"] = len(p)
    p = p.assign(code=[content(a, n) for a, n in zip(p.patch, p.additions)])
    p = p[p.code.notna() & (p.code.str.strip() != "")]
    stats["complete"] = len(p)
    p = p.drop_duplicates("code")
    stats["distinct"] = len(p)
    p = p.reset_index(drop=True)
    p["riga_id"] = [f"{prefix}_{i + 1}" for i in range(len(p))]  # before the next filter: stable ids
    lens = p.code.map(lambda c: [len(l) for l in c.split("\n")])
    p = p[~lens.map(lambda ls: sum(ls) / len(ls) > 100 or max(ls) > 1000)]
    stats["not_minified"] = len(p)
    p["lang"] = np.where(p.filename.str.contains(TS), "typescript", "javascript")
    return p


def functions(p):
    parsers = {l: fx.make_parsers(l) for l in ("javascript", "typescript")}
    rows = []
    for r in p.itertuples():
        src = r.code.encode("utf-8")
        tree, _ = fx.parse(parsers[r.lang], src)
        fns, _ = b.outer_functions(tree.root_node, src)
        for n in fns:
            rows.append({"riga_id": r.riga_id, "agent": r.agent, "repo_id": r.repo_id, "language": r.lang,
                         "start_line": n.start_point[0] + 1, "end_line": n.end_point[0] + 1,
                         "func_name": b.name_of(n, src),
                         "text": src[n.start_byte:n.end_byte].decode("utf-8", "replace").strip()})
    return pd.DataFrame(rows)


def snippet_csv(files, path):
    """The files in the snippet CSV format of run_semgrep_js.py."""
    out = pd.DataFrame({
        "riga_id": files.riga_id, "link_conversazione": files.html_url, "provider": files.agent,
        "repo": files.repo_url, "artefatti": "", "task_label": "", "modello": "", "linguaggio": files.lang,
        "prompt": "", "risposta": "", "codice_risposta": files.code, "risposta_in_step": "no", "n_step": 1,
        "step_snippets": "", "risposte_alternative": "no", "filename": files.filename, "sha": files.sha,
        "pr_id": files.pr_id, "merged": files.merged_at.notna().astype(int), "pr_created_at": files.created_at,
    })
    out.to_csv(path, index=False, quoting=csv.QUOTE_MINIMAL)
    return out


def main():
    d = sys.argv[1]
    stats = {}
    p = usable_files(pd.read_parquet(os.path.join(d, "patches.parquet")), "aidev", stats)
    fn = functions(p)
    stats["functions"] = len(fn)
    fn = fn.drop_duplicates("text")
    stats["distinct_functions"] = len(fn)
    rng = np.random.RandomState(SEED)
    fn = fn.sample(frac=1, random_state=rng).groupby("repo_id", sort=False).head(CAP)
    fn = fn.groupby("agent", group_keys=False).apply(lambda g: g.head(TARGET))
    sampled = fn.drop(columns="text").sort_values(["riga_id", "start_line"])
    sampled.to_csv(os.path.join(d, "aidev_sampled.csv"), index=False)

    out = snippet_csv(p[p.riga_id.isin(sampled.riga_id)], os.path.join(d, "aidev_files.csv"))
    print(stats)
    print(sampled.groupby("agent").agg(functions=("riga_id", "size"), files=("riga_id", "nunique"),
                                       repos=("repo_id", "nunique")).to_string())
    print(sampled.language.value_counts().to_dict(), "files written:", len(out))


if __name__ == "__main__":
    main()
