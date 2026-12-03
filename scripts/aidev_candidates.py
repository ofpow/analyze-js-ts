"""Candidate agent-written JS/TS files from AIDev (hao-li/AIDev on HuggingFace, v5,
CC-BY-4.0): pull requests opened by AI coding agents in repositories with more
than 100 stars (AIDev-pop), with per-file commit patches.

A file is a candidate when:
- it was CREATED in the commit (status = added): the whole file was written
  then, so no pre-existing (human) code is mixed in;
- it is JavaScript/TypeScript (.js .mjs .cjs .jsx .ts .mts .cts .tsx), not a
  declaration file (.d.ts), minified or bundled, and not under node_modules,
  dist, build, vendor, .next, out, coverage, generated;
- the commit is attributed to the agent:
  * Copilot, Devin, Cursor, Google Jules: the commit author is the agent's bot
    account (Copilot, devin-ai-integration[bot], cursoragent, google-labs-jules[bot]);
  * Claude Code: the commit message has "Co-Authored-By: Claude" or the
    "Generated with Claude Code" footer;
  * OpenAI Codex: commits carry the user's name, so only PRs with a single
    commit (the one Codex created, no later human commits).

Only light columns are downloaded (no patches): ~300 MB.
Writes <out_dir>/candidates.parquet with the row group (`rg`) and position of
each file in pr_commit_details.parquet, for aidev_fetch_patches.py.

Usage: python3 scripts/aidev_candidates.py data/aidev
Requires: pip install huggingface_hub pyarrow pandas
"""
import os
import sys

import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from huggingface_hub import HfFileSystem

REPO = "datasets/hao-li/AIDev@v5/"
EXT = r"\.(?:m?js|cjs|jsx|ts|mts|cts|tsx)$"
SKIP = (r"(?:^|/)(?:node_modules|dist|build|vendor|\.next|out|coverage|generated|__generated__)/"
        r"|\.min\.js$|\.d\.ts$|\.bundle\.js$")
BOTS = {"Copilot": "Copilot", "Devin": "devin-ai-integration[bot]", "Cursor": "cursoragent",
        "Google_Jules": "google-labs-jules[bot]"}


def read(fs, name, columns):
    with fs.open(REPO + name, block_size=2 ** 24) as f:
        return pq.read_table(f, columns=columns).to_pandas()


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    fs = HfFileSystem()
    pr = read(fs, "pull_request.parquet", ["id", "agent", "merged_at", "repo_id", "repo_url", "html_url", "created_at"])
    pr = pr.rename(columns={"id": "pr_id"})
    commits = read(fs, "pr_commits.parquet", ["sha", "pr_id", "message"])
    msg = commits.message.fillna("")
    commits["claude_sig"] = (msg.str.contains(r"co-authored-by:\s*claude", case=False, regex=True)
                             | msg.str.contains(r"generated with \[?claude code", case=False, regex=True))
    n_commits = commits.groupby("pr_id").sha.nunique().rename("n_commits")
    with fs.open(REPO + "pr_commit_details.parquet") as f:
        md = pq.ParquetFile(f).metadata
        sizes = [md.row_group(i).num_rows for i in range(md.num_row_groups)]
    files = read(fs, "pr_commit_details.parquet", ["sha", "pr_id", "author", "filename", "status", "additions"])
    files["pos"] = np.arange(len(files))
    starts = np.concatenate([[0], np.cumsum(sizes)[:-1]])
    files["rg"] = np.searchsorted(np.cumsum(sizes), files.pos, side="right")
    files["rg_pos"] = files.pos - starts[files.rg]

    name = files.filename.fillna("")
    keep = (files.status == "added") & name.str.contains(EXT, case=False, regex=True) \
        & ~name.str.contains(SKIP, case=False, regex=True)
    x = files[keep].merge(pr, on="pr_id").merge(commits[["sha", "pr_id", "claude_sig"]], on=["sha", "pr_id"], how="left") \
        .merge(n_commits, on="pr_id", how="left")
    ok = pd.Series(False, index=x.index)
    for agent, user in BOTS.items():
        ok |= (x.agent == agent) & (x.author == user)
    ok |= (x.agent == "Claude_Code") & x.claude_sig.fillna(False).astype(bool)
    ok |= (x.agent == "OpenAI_Codex") & (x.n_commits == 1)
    x = x[ok].reset_index(drop=True)
    x.to_parquet(os.path.join(out, "candidates.parquet"))
    print(x.groupby("agent").agg(files=("filename", "size"), repos=("repo_id", "nunique"),
                                 row_groups=("rg", "nunique")).to_string())


if __name__ == "__main__":
    main()
