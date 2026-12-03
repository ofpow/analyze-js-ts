"""Extra sample of agent-written JavaScript functions from AIDev.

The first AIDev sample (aidev_sample.py) is ~77% TypeScript, while the human group
(CodeSearchNet) is JavaScript only. This adds JavaScript functions without touching
the first sample, which is already scanned:

- files: the JavaScript files of patches.parquet that are not in the first sample
  (same ids `aidev_N`), plus those of patches_js.parquet, the other row groups
  (aidev_fetch_patches.py --js-rest; ids `aidevjs_N`). Same filters as
  aidev_sample.py; files whose content is already in the first sample are dropped.
- functions: same extraction rules; texts already in the first sample are dropped.
- sample: at most CAP JavaScript functions per repository and JS_TARGET per agent,
  counting the JavaScript functions already in the first sample.

Outputs in <dir>: aidev_js_files.csv and aidev_js_sampled.csv (same formats as
aidev_files.csv and aidev_sampled.csv), scanned and read as a separate set.

Usage: python3 scripts/aidev_sample_js.py data/aidev
"""
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import aidev_sample as a  # noqa: E402

JS_TARGET = 1400  # above TARGET: Cursor, Devin, Jules and Codex have little JavaScript left
SEED = 20261204


def main():
    d = sys.argv[1]
    st1, st2 = {}, {}
    first = pd.read_csv(os.path.join(d, "aidev_files.csv"), usecols=["riga_id", "codice_risposta"])
    sampled1 = pd.read_csv(os.path.join(d, "aidev_sampled.csv"))
    p1 = a.usable_files(pd.read_parquet(os.path.join(d, "patches.parquet")), "aidev", st1)
    p2 = a.usable_files(pd.read_parquet(os.path.join(d, "patches_js.parquet")), "aidevjs", st2)
    old_texts = set(a.functions(p1[p1.riga_id.isin(first.riga_id)]).text)
    p = pd.concat([p1[~p1.riga_id.isin(first.riga_id)], p2], ignore_index=True)
    p = p[p.lang == "javascript"].drop_duplicates("code")
    p = p[~p.code.isin(set(first.codice_risposta))]
    stats = {"js_files": len(p)}

    fn = a.functions(p)
    stats["functions"] = len(fn)
    fn = fn.drop_duplicates("text")
    fn = fn[~fn.text.isin(old_texts)]
    stats["distinct_functions"] = len(fn)

    js1 = sampled1[sampled1.language == "javascript"]
    used_repo = js1.groupby("repo_id").size()
    used_agent = js1.groupby("agent").size()
    fn = fn.sample(frac=1, random_state=np.random.RandomState(SEED))
    fn = fn[fn.groupby("repo_id", sort=False).cumcount() < a.CAP - fn.repo_id.map(used_repo).fillna(0)]
    fn = fn[fn.groupby("agent", sort=False).cumcount() < JS_TARGET - fn.agent.map(used_agent).fillna(0)]
    sampled = fn.drop(columns="text").sort_values(["riga_id", "start_line"])
    sampled.to_csv(os.path.join(d, "aidev_js_sampled.csv"), index=False)
    out = a.snippet_csv(p[p.riga_id.isin(sampled.riga_id)], os.path.join(d, "aidev_js_files.csv"))
    print(stats)
    print(sampled.groupby("agent").agg(functions=("riga_id", "size"), files=("riga_id", "nunique"),
                                       repos=("repo_id", "nunique")).to_string())
    print("new JS functions:", len(sampled), "files written:", len(out),
          "JS total with the first sample:", len(sampled) + len(js1))


if __name__ == "__main__":
    main()
