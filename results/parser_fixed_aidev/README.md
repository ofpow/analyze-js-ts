# AIDev: functions written by AI coding agents in GitHub pull requests

This is a third source of agentic code, next to the SpecStory snippets (`results/parser_fixed/`) and the steps of multi-step conversations (`results/parser_fixed_agentic_steps/`).

The source is **AIDev** v5 (`hao-li/AIDev` on HuggingFace, CC-BY-4.0, cutoff 31 March 2026). It collects pull requests opened by six coding agents: Claude Code, OpenAI Codex, GitHub Copilot, Cursor, Devin and Google Jules. We use the AIDev-pop subset (repositories with more than 100 stars), which has per-file commit patches.

Compared with SpecStory, authorship is clearer. We only take **files created from scratch in a commit attributed to the agent**, so no code the agent merely read and no pre-existing human code gets in.

## Selection

1. **Candidates** (`scripts/aidev_candidates.py`): JS/TS files with `status = added`. Excluded: `.d.ts`, minified and bundled files, and `node_modules`, `dist`, `build`, `vendor`, `generated` and similar folders.
   The commit must be attributed to the agent:
   - **Copilot, Devin, Cursor, Jules:** the commit author is the agent's bot account.
   - **Claude Code:** the commit message has `Co-Authored-By: Claude` or the Claude Code footer.
   - **Codex:** these commits carry the user's name, so only PRs with a single commit are kept.

   This gives 229,755 candidate files in 4,669 repositories.
2. **Patches** (`scripts/aidev_fetch_patches.py`): 20 of the 61 row groups of `pr_commit_details.parquet`, spread over each agent's range (69,083 files).
3. **Sample** (`scripts/aidev_sample.py`):
   - The file content is the `+` lines of the patch.
   - Files are dropped when the patch is missing or incomplete, when they are tests, stories, mocks or configuration, when they are duplicates, and when they look minified or generated (The Stack's filter: mean line length above 100, or a line above 1,000 characters).
   - Functions follow the same rules as the function dataset: outermost functions, no trivial one-line callbacks.
   - At most **5 functions per repository**, and at most **1,000 per agent**.
4. **Semgrep** runs on the **whole files** (3,421 files, median 136 lines), so rules see the imports and the context. Only the sampled functions enter the function dataset.
   - Cleaning: `clean_snippets.py --exclude-truncated --exclude-list`. The non-code list comes from a first run on a sample that still contained minified files (1 file), then one Semgrep pass (1.181.0, same 17 configs).
   - Counting is merged, and only findings with a CWE count.

## Results

| Agent | Sampled functions | Files | Repositories |
|---|---:|---:|---:|
| Claude Code | 1,000 | 905 | 430 |
| Copilot | 1,000 | 724 | 334 |
| Cursor | 1,000 | 762 | 293 |
| OpenAI Codex | 988 | 581 | 286 |
| Devin | 474 | 355 | 120 |
| Google Jules | 156 | 94 | 51 |
| **Total** | **4,618** | **3,421** | **1,397** (a repository can appear under several agents) |

Devin and Jules have few repositories with application code, so the 5-per-repository cap keeps them below 1,000.

Semgrep errors are low: 14 of 713 JS files and 28 of 2,706 TS files. 46.8% of the files come from merged PRs.

**Per file** (`summary.csv`), def/an is 51.9% for JS and 33.0% for TS; without detect-object-injection it is 32.3% and 14.5%. **These numbers are not comparable with the snippet-level ones.** A whole file (median 136 lines) has far more chances to contain a finding than a chat snippet. Compare **per function** instead, with `results/function_dataset/` and its viewer. There, 12.3% of the AIDev functions have a finding (5.7% without detect-object-injection), against 11.5% for the SpecStory single snippets and 10.5% for the multi-step steps.

## Extra JavaScript sample

The sample above is 77% TypeScript, while the human group (CodeSearchNet) is JavaScript only. A second, JavaScript-only sample brings agentic JavaScript close to the human group, without touching the first one (already scanned).

- **Files:** the JavaScript files of the 20 row groups not used by the first sample, plus the JavaScript files of the other 41 row groups (`aidev_fetch_patches.py --js-rest`). Same filters. Files and functions already in the first sample are left out.
- **Sample** (`scripts/aidev_sample_js.py`): at most 5 JavaScript functions per repository and **1,400 per agent**, counting the JavaScript functions of the first sample. The cap is above 1,000 because Cursor, Devin, Jules and Codex have little JavaScript left, so most of the extra functions come from Claude Code and Copilot.
- **Semgrep:** two passes like scenario E. Pass 1 has 20 errors out of 1,882 files (14 timeouts). Its non-code errors are excluded and Semgrep runs again. The cleaning relabels 3 files as TypeScript (TS syntax); these are scanned as TypeScript.

| Agent | New JS functions | JS functions in total (both samples) |
|---|---:|---:|
| Claude Code | 1,203 | 1,400 |
| Copilot | 1,106 | 1,400 |
| OpenAI Codex | 220 | 499 |
| Cursor | 150 | 351 |
| Devin | 75 | 141 |
| Google Jules | 6 | 53 |
| **Total** | **2,760** (1,885 files) | **3,844** |

Per function (after errors and deduplication), 23.8% of the extra JavaScript functions have a finding (13.7% without detect-object-injection), against 18.5% (10.6%) for the JavaScript of the first sample. The extra sample comes from other periods and other repositories, so its rate need not match. Per file, see `summary.csv` (`AIDev extra JS`).

Files: `semgrep/*aidev_js_files*`, `snippets/aidev_js_scanned.csv`, `errors/aidev_js_pass1_errors_classified.csv` (nothing was excluded as truncated, so there is no `aidev_js_excluded.csv`). Tables and `aidev_js_sampled.csv` are in `results/agentic/results_agentic_aidev_js_parser_fixed/`. There, the TypeScript tables are missing: the table script refuses a TypeScript JSON without `.tsx` files, and the 3 relabelled files have none.

## Files

| Path | Content |
|---|---|
| `summary.csv` | File-level figures per language. There is a single stage, see Selection |
| `semgrep/` | Raw Semgrep JSON and logs. The number in each file name is the `snippet_id` |
| `snippets/aidev_scanned.csv` | The scanned files with agent (`provider`), PR link, `filename`, `sha`, `pr_id`, `merged`, `pr_created_at`, code, Semgrep error and issues |
| `snippets/aidev_excluded.csv` | Files left out by the cleaning (2 truncated) |
| `errors/aidev_pass1_errors_classified.csv` | Classification of the errors of the first run |

Per-rule and per-CWE tables, the ES feature analysis and the list of sampled functions (`aidev_sampled.csv`) are in `results/agentic/results_agentic_aidev_parser_fixed/`.

## Caveats

- **A PR is not a prompt answer.** This is code integrated into real projects, mostly TypeScript (77% of the functions). It is a different setting from the chat snippets.
- **Attribution for Claude Code and Codex is good but not certain.** A person may have edited the file before committing, although only files created in the commit are taken.
- **Row groups are ordered by agent.** Each agent is covered by a few periods of its history, not by a uniform sample over time.

## Reproduce

```bash
python3 scripts/aidev_candidates.py data/aidev
python3 scripts/aidev_fetch_patches.py data/aidev
python3 scripts/aidev_sample.py data/aidev
python3 scripts/clean_snippets.py data/aidev/aidev_files.csv data/aidev/aidev_files_E.csv --exclude-truncated --exclude-list data/aidev/aidev_files_errors_run1.csv
(cd data/aidev && python3 ../../scripts/run_semgrep_js.py aidev_files_E.csv javascript single && python3 ../../scripts/run_semgrep_js.py aidev_files_E.csv typescript single)
bash scripts/run_from_json.sh data/aidev/aidev_files_E.csv data/aidev   # then move scripts/results_<date>/ to results/agentic/results_agentic_aidev_parser_fixed/
# extra JavaScript sample
python3 scripts/aidev_fetch_patches.py data/aidev --js-rest
python3 scripts/aidev_sample_js.py data/aidev
cd data/aidev && S=aidev_js_files
python3 ../../scripts/clean_snippets.py $S.csv ${S}_pass1.csv --exclude-truncated
python3 ../../scripts/run_semgrep_js.py ${S}_pass1.csv javascript single
python3 ../../scripts/classify_semgrep_errors.py ${S}_pass1.csv . ${S}_errors.csv
python3 ../../scripts/clean_snippets.py $S.csv ${S}_E.csv --exclude-truncated --exclude-list ${S}_errors.csv
python3 ../../scripts/run_semgrep_js.py ${S}_E.csv javascript single
python3 ../../scripts/run_semgrep_js.py ${S}_E.csv typescript single
cd ../.. && bash scripts/run_from_json.sh data/aidev/aidev_js_files_E.csv data/aidev   # then move to results/agentic/results_agentic_aidev_js_parser_fixed/
python3 scripts/export_scenario_e.py results/parser_fixed_aidev --aidev   # both samples
```
