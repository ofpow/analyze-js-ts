# Semgrep JS/TS analysis — from Semgrep JSON to tables and construct/CWE analysis

This package takes the Semgrep results you already have (one JSON per configuration) and produces:

1. **The result tables** (scanned / clean / defective / errors / issues, severity, top-10 CWEs), in three variants:
   - `original`: same counting as the tables we used so far;
   - `merged`: findings reported by several rules on the **same lines** of a snippet are counted once;
   - `merged_noOI`: as `merged`, without the `detect-object-injection` rule (sensitivity analysis).
2. **Construct extraction**: about 110 language features per snippet (ES2015–ES2025 constructs, legacy idioms, TypeScript constructs, JSX, security sinks/sources, imported modules), with the lines where each occurs.
3. **Construct/CWE analysis**: which constructs are associated with which CWEs and Semgrep rules, and whether they actually sit on the lines Semgrep flags.

Semgrep is **not** re-run. The only exception is TypeScript JSONs produced by the old script (see [TypeScript JSONs](#typescript-jsons)).

---

## 1. What you need

Put these files in **one clean folder**:

| File | Role |
|---|---|
| `run_from_json.sh` | runs the whole pipeline starting from your JSONs |
| `process_semgrep_results_js.py` | builds the tables (now with `--merge-same-location` and `--exclude-rule`) |
| `extract_js_features.py` | extracts the language constructs from the snippets |
| `analyze_features_vs_semgrep.py` | joins constructs and Semgrep findings, runs the statistics |
| `run_semgrep_js.py` | only needed if you have to re-run Semgrep for TypeScript |
| `snippets_ago26.csv` | the dataset the JSONs were produced from |

Your Semgrep JSONs can stay in their own folder, for example `semgrep_json/`.

> **Check the file names.** Browsers rename repeated downloads (`process_semgrep_results_js (1).py`). Remove the suffix, otherwise the folder may still contain an old version under the right name. The script checks this and stops with `STOP: ... is an OLD version` if needed.

### JSON names

The JSONs must have the names written by `run_semgrep_js.py`:

```
js_single_snippets_ago26_semgrep_results_batch_1.json
js_multi_snippets_ago26_semgrep_results_batch_1.json
ts_single_snippets_ago26_semgrep_results_batch_1.json
ts_multi_snippets_ago26_semgrep_results_batch_1.json
```

They must come from **the same CSV** you pass to the script: snippets are identified by their position in the filtered CSV, so a JSON from a different CSV cannot be matched. Missing configurations are skipped.

---

## 2. Setup (once)

On macOS with Homebrew Python, packages cannot be installed globally; use a virtual environment inside the folder:

```bash
cd path/to/the/folder
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install tree-sitter tree-sitter-javascript tree-sitter-typescript pandas scipy statsmodels
```

(Add `semgrep` to the list only if you need to re-run Semgrep for TypeScript.)

In every new terminal, activate the environment again before running anything:

```bash
cd path/to/the/folder
source .venv/bin/activate
```

---

## 3. Run

```bash
PYTHON=python bash run_from_json.sh snippets_ago26.csv ./semgrep_json
```

The second argument is the folder containing the JSONs. The script:

- checks the script versions, the installed packages and the JSON names;
- for each configuration (JS/TS × single/multi):
  1. builds the three table variants;
  2. extracts the constructs;
  3. runs the analysis by CWE and by Semgrep rule;
- writes everything to a new folder `results_<date>_<time>/` (your inputs are never modified);
- creates `results_<date>_<time>.zip` with all results except the large files (JSONs and per-line feature lists).

It stops with a `STOP:` message explaining what to fix if anything is wrong. It takes a few minutes; there is no Semgrep step.

---

## 4. Outputs

All in `results_<date>_<time>/`, one set per configuration (`<P>` = e.g. `js_single_snippets_ago26`).

### Tables

| File | Content |
|---|---|
| `<P>_tables_original.txt` | tables as computed so far |
| `<P>_tables_merged.txt` | same-location findings counted once |
| `<P>_tables_merged_noOI.txt` | as above, without `detect-object-injection` |

Each file prints scanned / clean / defective / errors / issues, the top-10 CWEs, and the issues by severity (ERROR / WARNING / INFO).

Notes for reading them:
- In `merged`, a finding can carry **several CWEs** (e.g. `Math.random()` is tagged both CWE-327 and CWE-338 by two rulesets). Both CWEs are still listed in the top-10, so the CWE column does not sum to `issues`. Severity counts, instead, sum to `issues`.
- `defective` and `errors` are percentages of `scanned`. For comparisons, also compute `defective / (scanned − errors)`, i.e. on analyzable snippets only.

### Construct extraction

| File | Content |
|---|---|
| `<P>_snippets.csv` | one row per snippet: LOC, highest ES version used (`max_es_version`), era (`es_era`), content type (`content_kind`), one 0/1 column per construct |
| `<P>_feature_catalog.csv` | list of constructs with ES version, description and number of snippets containing it |

### Analysis (`feature_analysis/`)

Each table exists for `cwe` (by CWE) and `rule` (by Semgrep rule, i.e. `check_id`; preferable for interpretation).

| File | Question it answers |
|---|---|
| `<P>_<unit>_1_error_bias.csv` | Are snippets excluded for Semgrep errors richer in some constructs? |
| `<P>_<unit>_1_error_types.csv` | Which Semgrep error types caused the exclusions |
| `<P>_<unit>_2_by_era.csv` | Error rate, defect rate, issues/KLOC and median LOC by ECMAScript era |
| `<P>_<unit>_2_by_es_version.csv` | Same, by highest ES version used |
| `<P>_<unit>_2_by_content_kind.csv` | Same, by content type (snippets that are HTML/JSON/shell rather than JS) |
| `<P>_<unit>_3_association.csv` | Are snippets with construct X more often affected by CWE/rule Y? |
| `<P>_<unit>_4_colocation.csv` | When X and Y co-occur, is X on the lines flagged by Semgrep? |

**How to read table 3.** `odds_ratio` > 1 means positive association; `q_bh` is the p-value corrected for multiple testing (keep rows with `q_bh` < 0.05); `odds_ratio_adj_loc` is the odds ratio adjusted for snippet length. If it is much lower than `odds_ratio`, the association was mostly due to longer snippets containing more of everything.

**How to read table 4.** `start_on_flagged_lines_rate` is how often the construct starts on the flagged lines; `colocation_lift` compares it with what chance would give. Well above 1 means the construct takes part in the finding; around 0 means it is merely in the same snippet, so a table-3 association is likely due to the domain (e.g. "it is an Express app").

Table 3 and table 4 should be read together: an association counts only if the construct is also on the finding lines.

---

## TypeScript JSONs

The old `run_semgrep_js.py` wrote every TypeScript snippet to a `.ts` file. Snippets containing JSX (React components) must be `.tsx`, otherwise Semgrep's parser fails and they are **excluded as errors**: in our data this was 78% of the TypeScript errors (error rate 36% → 9% in single, 48% → 27% in multi after the fix).

`run_from_json.sh` checks this. If a TypeScript JSON contains no `.tsx` file, it stops with:

```
STOP: this TypeScript JSON contains no .tsx file. It was produced by the OLD run_semgrep_js.py ...
```

In that case, re-run Semgrep **for TypeScript only** with the new `run_semgrep_js.py` (it requires `semgrep` in the virtual environment and an internet connection for the rule registry; it can take a long time):

```bash
python -m pip install semgrep
semgrep --version > semgrep_version.txt                # record the version for the paper
python run_semgrep_js.py snippets_ago26.csv typescript single
python run_semgrep_js.py snippets_ago26.csv typescript multi
```

Then move the two new `ts_*_semgrep_results_batch_1.json` files into your JSON folder, replacing the old ones, and run `run_from_json.sh` again. JavaScript JSONs do not need to be re-run.

---

## Running the steps by hand (optional)

`run_from_json.sh` only chains these commands. Run them **from the folder that contains the JSON** (the table script reads the file extension from the first character of the JSON name, so it must receive a bare file name, not a path).

```bash
P=js_single_snippets_ago26
J=${P}_semgrep_results_batch_1.json

# tables
python process_semgrep_results_js.py $J 1
python process_semgrep_results_js.py $J 1 --merge-same-location
python process_semgrep_results_js.py $J 1 --merge-same-location --exclude-rule detect-object-injection

# constructs (same language/mode as the JSON)
python extract_js_features.py snippets_ago26.csv javascript single

# analysis
python analyze_features_vs_semgrep.py --features $P --semgrep $J --include-modules
python analyze_features_vs_semgrep.py --features $P --semgrep $J --include-modules --unit rule
```

For TypeScript add `--min-support 10 --min-target 5` to the analysis commands (fewer analyzable snippets).

---

## Pitfalls

- **The second argument of `process_semgrep_results_js.py` must be `1`.** The script re-reads the same file once per batch, so a higher value duplicates every count. With fewer than 20,000 snippets there is a single batch.
- **Old script versions.** Check with `grep -c "merge-same-location" process_semgrep_results_js.py` (must be > 0). `run_from_json.sh` does this for all scripts.
- **Do not paste file names into the terminal.** To see a file use `cat file.txt`.
- **Semgrep version.** Registry rules change over time, so results produced on different days can differ slightly. Record `semgrep --version` together with the JSONs. Our reference run used Semgrep 1.182.0.

---

## Reference results (Semgrep 1.182.0, dataset `snippets_ago26`)

Use these to check your run. Small differences are expected if your JSONs were produced with a different Semgrep version or on a different day.

| | js single | js multi | ts single | ts multi |
|---|---|---|---|---|
| scanned | 4756 | 8825 | 1570 | 3366 |
| errors | 349 | 1846 | 140 | 898 |
| defective (original / merged) | 1019 | 1777 | 247 | 457 |
| issues — original | 1431 | 2492 | 334 | 586 |
| issues — merged | 1257 | 2219 | 284 | 517 |
| defective — merged_noOI | 576 | 1009 | 119 | 203 |
| issues — merged_noOI | 710 | 1281 | 134 | 228 |

`scanned` must match exactly: it depends only on the CSV and the mode. If it does not, the JSON comes from a different CSV or configuration.

---

## Cleaning snippets before Semgrep — scenario E (`run_scenario_e.sh`)

Many snippets are not code the model wrote but tool output around it: files read with line numbers (`  12→`), `cat -n` results after an edit, `grep -n` output, diffs, terminal sessions, `<system-reminder>` blocks, anonymisation placeholders (`<AWS_SECRET_REDACTED>`), Observable notebooks, Vue components, and output the dataset truncated (`...[truncated]`). Semgrep fails on these, which inflates the error rate (agentic JS: 64%).

The reported tables use **scenario E**: clean the snippets, then exclude (1) snippets the dataset truncated and (2) snippets whose Semgrep error is classified as non-code. Broken but real code (fragments, pseudo-code such as `x: ?`, incomplete JSX) is kept and counts as a Semgrep error.

```bash
bash scripts/run_scenario_e.sh snippet_javascript_typescript.csv work/      # two Semgrep passes
bash scripts/run_from_json.sh work/snippet_javascript_typescript_E.csv work/
```

- `clean_snippets.py`: cleaning and repair (its docstring lists every step). Each step applied to a snippet is recorded in the `cleaning` column; excluded snippets get `linguaggio = excluded` and a reason in `excluded_reason`. Options: `--exclude-truncated`, `--exclude-list`.
- `classify_semgrep_errors.py`: classifies the snippets Semgrep could not parse (timeout, truncated, non_code, incomplete, unexplained). The categories are heuristic and roughly half of the errors stay `unexplained`: check a sample by hand before quoting shares.

Results (Semgrep 1.181.0, single snippets, merged counting; `def/an` = defective / snippets analysed without errors):

| | scanned | errors | defective | def/an | def/an without detect-object-injection |
|---|---|---|---|---|---|
| Agentic JS — original | 1140 | 64.0% | 6.3% | 17.6% | 9.3% |
| Agentic JS — scenario E | 563 | 21.7% | 13.0% | 16.6% | 8.6% |
| Agentic TS — original | 966 | 38.5% | 5.7% | 9.3% | 3.5% |
| Agentic TS — scenario E | 865 | 12.7% | 8.2% | 9.4% | 4.0% |
| Chat JS — original | 4756 | 7.3% | 21.1% | 22.8% | 12.7% |
| Chat JS — scenario E | 4651 | 3.4% | 22.2% | 22.9% | 12.5% |
| Chat TS — original | 1570 | 8.9% | 15.5% | 17.0% | 8.0% |
| Chat TS — scenario E | 1602 | 4.0% | 16.2% | 16.9% | 8.3% |

Use `def/an` to compare datasets: `defective / scanned` moves with the error rate, `def/an` does not. Scanned counts change because snippets are excluded and some move between JavaScript and TypeScript. Chat JS still has 9 files (0.2%) with rule timeouts (`regex_dos`, `node_ssrf` on 13–24 KB files): valid code that the table script counts as errors. Multi-snippet rows are not cleaned.

Results: `results/agentic/results_agentic_parser_fixed/`, `results/chat/results_chat_parser_fixed/` (with `*_pass1_semgrep_errors_classified.csv`, the classification that drove the exclusions).

## Function-level data and ES era charts

- `extract_functions_top_level.py <csv>` writes `extracted_functions.csv`: one row per top-level function, with its tree-sitter type in `tipo_funzione`.
- `function_types.py <extracted_functions.csv> <results_folder>` saves those types next to the `extract_js_features.py` output (`*_function_types.csv`), so results can be split by function kind without committing the large CSV.
- `es_era_distribution.py` (no arguments) computes the ES era distribution of every dataset from the `*_snippets.csv` files and writes `results/es_era_{snippets,functions,functions_keyword}.csv`. The Typst charts `results/code-age*.typ` read these CSVs: never type the numbers by hand.

## ES eras on the full CodeSearchNet dataset

`csn_full_eras.py` runs the `extract_js_features.py` detector on all 138,155
functions of `Nan-Do/code-search-net-javascript` (the two parquet files in
`data/train-0000{0,1}-of-00002-*.parquet` on HuggingFace, kept locally in
`data/csn_full/`, gitignored) and writes one row per function with `es_era`
(default detector) and `es_era_strict` (`--strict-builtins`).

`--strict-builtins` stops built-ins recognised only by name from raising the
ES version: methods on any receiver (`.union`, `.replaceAll`, `.at`, `.finally`, ...)
and `Promise.try` / `Promise.any` / `RegExp.escape`, which Bluebird and polyfills
defined before ES2021–ES2025. CodeSearchNet is from 2019, so there these names are
library methods. The AI datasets keep the default detector.

```bash
python3 scripts/csn_full_eras.py data/csn_full/csn_full_eras.csv data/csn_full/*.parquet
```

| `es_era_strict` | functions | % | repositories |
|---|---:|---:|---:|
| pre-ES2015 | 110,041 | 79.65 | |
| ES2015–2016 | 25,733 | 18.63 | |
| ES2017–2019 | 2,356 | 1.71 | 813 |
| ES2020+ | 25 | 0.02 | 17 |

### Era-balanced human sample

```bash
python3 scripts/csn_balanced_sample.py data/csn_full/csn_full_eras.csv data/csn_balanced/csn_balanced.csv data/csn_full/*.parquet
(cd data/csn_balanced && python3 ../../scripts/run_semgrep_js.py csn_balanced.csv javascript single)
python3 scripts/csn_balanced_analysis.py data/csn_balanced/csn_balanced.csv \
    data/csn_balanced/js_single_csn_balanced_semgrep_results_batch_1.json data/dashboard/csn_balanced.json
```

1,655 functions per era (ES2017–2019: all, at most 5 per repository; older eras:
same count, at most 5 per repository, matched on the LOC deciles of ES2017–2019 and
capped at its longest function, 540 lines) plus the 18 parseable ES2020+ functions.
Models use standard errors clustered by repository.

## English presentation

`cleaning_stats.py` writes `data/dashboard/cleaning.json` (errors per cleaning stage,
snippets touched by each step, classification of the remaining errors, full
CodeSearchNet eras); `build_presentation_en.js` builds
`results/presentation_scenarioE_en.pptx` from it and the dashboard JSON files.

## Function-level dataset and viewer

One row per scanned function, split into chat, agentic and human, with the language,
the Semgrep findings (rule, CWE, lines) and the ECMAScript constructs (version, era, lines):

```bash
python3 scripts/build_function_dataset.py results/function_dataset
open results/function_dataset/viewer.html      # Italian
open results/function_dataset/viewer_en.html   # English
```

- chat / agentic: the scenario E snippets split into their outermost functions
  (tree-sitter); each finding goes to the function that contains its first line.
  Anonymous inline callbacks that are a single expression or one line
  (`.then(res => res.json())`) are left out: they are not units comparable to a
  CodeSearchNet function. The code shown is the exact text of the function.
  Findings outside every function and snippets without functions are not included
  (counts in `summary.json`).
- human: the era-balanced CodeSearchNet sample (`csn_balanced_sample.py`), already one
  function per scanned unit. The code of the CodeSearchNet test split is not stored
  locally, so it is not included.
- Each finding lists the ES constructs tied to it: `es_on_lines` (a construct of at
  most 3 lines touching the finding's lines, or the first line of a longer one) and
  `es_enclosing` (a longer construct containing it, e.g. an async function). This is
  co-location, not causation. The viewer's "CWEs and ES constructs" panel summarises
  it per CWE for the current filters.
- Outputs: `functions_{chat,agentic,human}.csv`, `findings.csv` (one row per finding,
  lines relative to the function), `summary.json`, `data.js` + `viewer.html` /
  `viewer_en.html` (same page in Italian and English; open locally, no server needed;
  `data.js` must stay next to the pages).

## Multi-step agentic conversations

The multi-step agentic rows (`risposte_alternative = si`, code stored per step in `step_snippets`) were never analysed. `split_agentic_steps.py` turns every step into a single snippet (`riga_id = <riga_id>_s<step>`, dropping steps identical to an earlier step or to a single snippet), then they go through the same pipeline as `parser_fixed`. Commands, results and caveats: `results/parser_fixed_agentic_steps/README.md`; tables: `results/agentic/results_agentic_steps_parser_fixed/`. `build_function_dataset.py` adds their functions to the agentic group (column `source = multi-step`) when `data/agentic_steps/` holds the Semgrep run.

## AIDev: agent pull requests

A third agentic source with clear authorship: JS/TS files created from scratch in commits attributed to an AI coding agent, from AIDev v5 (`hao-li/AIDev`, CC-BY-4.0). `aidev_candidates.py` → `aidev_fetch_patches.py` → `aidev_sample.py` (≤ 5 functions per repository, ≤ 1,000 per agent), then cleaning and Semgrep on whole files. Commands, numbers and caveats: `results/parser_fixed_aidev/README.md`; tables: `results/agentic/results_agentic_aidev_parser_fixed/`. `build_function_dataset.py` adds the sampled functions to the agentic group (`source = aidev`, agent in `provider`).

The first sample is 77% TypeScript, while the human group is JavaScript only, so an **extra JavaScript sample** follows: `aidev_fetch_patches.py --js-rest` (the other 41 row groups, JavaScript files only, `patches_js.parquet`) → `aidev_sample_js.py` (≤ 5 JavaScript functions per repository and ≤ 1,400 per agent, counting the first sample; files and functions of the first sample are left out) → `run_scenario_e.sh`-style cleaning with two Semgrep passes (JavaScript only). Tables: `results/agentic/results_agentic_aidev_js_parser_fixed/`. In the function dataset these functions also have `source = aidev` (ids `agentic-aidevjs-…`).

## API keys in the collected code

Some sessions contain real API keys pasted by their users (OpenRouter, Google). `export_scenario_e.py` replaces them with `<REDACTED_...>` when it writes the snippet CSVs (`redact_secrets.py`, same line numbers, so Semgrep positions stay valid); `python3 scripts/redact_secrets.py <file>...` does the same on existing files. GitHub push protection rejects unredacted keys.
