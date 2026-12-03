# Agentic multi-step conversations: Semgrep results after the parsing fixes

`results/parser_fixed/` covers the single agentic snippets. This folder adds the **multi-step agentic rows** (`risposte_alternative = si`), which had never been analysed: 1,348 JS/TS conversations whose code is stored step by step in `step_snippets`.

1. `scripts/split_agentic_steps.py` turns each step into one snippet, with `riga_id = <riga_id>_s<step>`. That gives 6,517 steps. 191 are dropped because they are identical to an earlier step or to a single snippet that was already analysed, which leaves 6,326 snippets (3,869 JS, 2,457 TS).
2. The steps then go through the same pipeline as `parser_fixed` (`scripts/run_scenario_e.sh`): cleaning, exclusion of truncated snippets, Semgrep, classification of the errors, exclusion of non-code, then Semgrep again.

Run details:
- Semgrep 1.181.0, same 17 configs as before.
- Counting is merged: findings at the same position count once.
- Only findings with a CWE count, as in `process_semgrep_results_js.py`.

## Results (`summary.csv`)

| | Scanned | Errors | Analysed | def/an | def/an without detect-object-injection |
|---|---|---|---|---|---|
| Agentic steps JS | 2,610 | 67.2% | 857 | 11.4% | 5.7% |
| Agentic steps TS | 2,099 | 48.8% | 1,075 | 4.8% | 2.0% |

For comparison, the single agentic snippets in `results/parser_fixed/` have def/an 16.6% (JS) and 9.4% (TS).

Together, the two sources take the analysed agentic snippets from 1,196 to 3,128.

**Why the error rate is high.** Each step inherits the language label of its conversation (JS or TS). But a step can be anything the agent showed: terminal logs, markdown and diffs of other files, C, Swift, partial edits. Semgrep fails on these, so they count as errors and are left out of def/an. The classifier marks 2,407 of the 3,108 pass-1 errors as `unexplained`; a manual sample shows mostly non-JS content.

**Excluded snippets: 1,617.**
- Terminal output or logs: 563
- Documents: 431
- Non-code according to the Semgrep error: 331
- Truncated by the dataset: 191
- Prose: 58
- Markup: 37
- Other tool output: 6

## Files

| Path | Content |
|---|---|
| `summary.csv` | Cleaned (pass 1) and final figures per language. There is no "original" stage: these rows were never scanned before |
| `semgrep/*.json`, `semgrep/log_*.txt` | Raw Semgrep output of both passes and the logs. The number in each file name is the `snippet_id` |
| `snippets/agentic_steps_scanned.csv` | The 4,709 scanned steps from 1,177 conversations, with `riga_id_conversazione`, `step`, cleaned code, Semgrep error and issues |
| `snippets/agentic_steps_excluded.csv` | Steps left out, with `excluded_reason` |
| `errors/agentic_steps_pass1_errors_classified.csv` | Classification of the pass-1 errors |

The per-rule and per-CWE tables and the ES feature analysis are in `results/agentic/results_agentic_steps_parser_fixed/`.

Steps of the same conversation are not independent. Statistical models on these data should cluster by `riga_id_conversazione`.

## Reproduce

The inputs are in `data/`, which is gitignored.

```bash
python3 scripts/split_agentic_steps.py data/semgrep_runs/snippet_javascript_typescript.csv data/agentic_steps/agentic_steps.csv
bash scripts/run_scenario_e.sh data/agentic_steps/agentic_steps.csv data/agentic_steps
bash scripts/run_from_json.sh data/agentic_steps/agentic_steps_E.csv data/agentic_steps
# move scripts/results_<date>_<time>/ to results/agentic/results_agentic_steps_parser_fixed/
python3 scripts/export_scenario_e.py results/parser_fixed_agentic_steps --agentic-steps
```
