"""Download the patches of the AIDev candidate files (aidev_candidates.py).

pr_commit_details.parquet is 12.4 GB and its row groups are ordered by agent, so
reading only some row groups (~200 MB of patches each) still covers every agent.
ROW_GROUPS below spreads them over each agent's range (several periods per
agent): 20 of the 61 row groups, ~3.9 GB read, enough repositories per agent
(Google Jules and Devin are taken whole: they have few repositories).

Writes <dir>/patches.parquet: the candidate rows with their `patch`.

--js-rest: read the other 41 row groups too, keeping only JavaScript files, and
write <dir>/patches_js.parquet (for aidev_sample_js.py: the first sample is ~70%
TypeScript, the human group is JavaScript only). patches.parquet is not touched,
so the ids of the first sample do not change.

Usage: python3 scripts/aidev_fetch_patches.py data/aidev [--js-rest]
"""
import os
import sys
import time

import pandas as pd
import pyarrow.parquet as pq
from huggingface_hub import HfFileSystem

REPO = "datasets/hao-li/AIDev@v5/"
ROW_GROUPS = [0, 2, 4, 6,          # OpenAI Codex
              7, 8, 9, 10, 11,     # Cursor, Devin
              12, 20, 28, 36, 42,  # Claude Code
              43, 44,              # Google Jules (all of it), Copilot
              46, 50, 54, 58]      # Copilot
TS = r"\.(?:ts|tsx|mts|cts)$"


def main():
    d = sys.argv[1]
    js_rest = "--js-rest" in sys.argv[2:]
    cand = pd.read_parquet(os.path.join(d, "candidates.parquet"))
    groups = ROW_GROUPS
    if js_rest:
        cand = cand[~cand.filename.str.contains(TS, case=False, regex=True)]
        groups = sorted(set(cand.rg) - set(ROW_GROUPS))
    fs = HfFileSystem()
    parts = []
    with fs.open(REPO + "pr_commit_details.parquet", block_size=2 ** 24) as f:
        pf = pq.ParquetFile(f)
        for k, rg in enumerate(groups, start=1):
            t = time.time()
            want = cand[cand.rg == rg]
            patch = pf.read_row_group(rg, columns=["patch"]).column("patch").to_pylist()
            parts.append(want.assign(patch=[patch[i] for i in want.rg_pos]))
            print(f"row group {rg} ({k}/{len(groups)}): {len(want)} files, {time.time() - t:.0f} s", flush=True)
    out = pd.concat(parts, ignore_index=True)
    out.to_parquet(os.path.join(d, "patches_js.parquet" if js_rest else "patches.parquet"))
    print(out.groupby("agent").agg(files=("filename", "size"), with_patch=("patch", lambda s: s.notna().sum()),
                                   repos=("repo_id", "nunique")).to_string())


if __name__ == "__main__":
    main()
