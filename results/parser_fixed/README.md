# Scenario E: Semgrep results after fixing the parsing errors

In the original data many JS/TS snippets are not code that the model wrote. They are tool output around it: files read with line numbers, `cat -n`, `grep -n`, diffs, terminal logs, `<system-reminder>` blocks, redaction placeholders, and output the dataset truncated. Semgrep cannot parse these snippets, so 64% of the agentic JS snippets failed.

Scenario E fixes this in three steps:
1. Clean the snippets (`scripts/clean_snippets.py`): strip the tool output, extract code from `<script>` blocks, fix labels (JS ↔ TS), and repair fragments.
2. Leave out the snippets that the dataset truncated, then run Semgrep (**pass 1**).
3. Leave out the snippets whose pass-1 error is classified as non-code (`scripts/classify_semgrep_errors.py`), then run Semgrep again (**scenario E**).

Broken but real code is kept, and counts as a Semgrep error.

Run details:
- Semgrep 1.181.0 with 17 registry configs (`scripts/run_semgrep_js.py`).
- Single snippets only.
- Counting is merged: findings at the same position count once.

## Results (`summary.csv`)

`def/an` is defective snippets ÷ snippets analysed without errors. Compare datasets with `def/an`: it barely changes with the cleaning, while the error rate drops.

| | Scanned (orig. → E) | Errors (orig. → E) | def/an (orig. → E) | def/an without detect-object-injection (orig. → E) |
|---|---|---|---|---|
| Agentic JS | 1,140 → 563 | 64.0% → 21.7% | 17.6% → 16.6% | 9.3% → 8.6% |
| Agentic TS | 966 → 865 | 38.5% → 12.7% | 9.3% → 9.4% | 3.5% → 4.0% |
| Chat JS | 4,756 → 4,651 | 7.3% → 3.4% | 22.8% → 22.9% | 12.7% → 12.5% |
| Chat TS | 1,570 → 1,602 | 8.9% → 4.0% | 17.0% → 16.9% | 8.0% → 8.3% |

Scanned counts change for two reasons: snippets are left out, and some move between JS and TS after relabelling.

Snippets left out of scenario E:
- **Agentic: 678.** 506 truncated by the dataset, 153 non-code (logs, documents, prose, tool output), 19 non-code according to the Semgrep error.
- **Chat: 73.** 53 non-code, 20 non-code according to the Semgrep error.

About half of the errors that remain are not explained by the classifier.

## Files

| Path | Content |
|---|---|
| `summary.csv` | Original, cleaned (pass 1) and scenario E figures per dataset and language: scanned, errors, analysed, defective, def/an, with and without detect-object-injection |
| `semgrep/*_pass1_*.json`, `semgrep/*_E_*.json` | Raw Semgrep output. The number in each file name (`..._123.js`) is the `snippet_id` |
| `semgrep/log_*.txt` | Logs of the cleaning and Semgrep runs |
| `snippets/{agentic,chat}_scanned.csv` | The snippets scanned in scenario E: cleaned code, cleaning steps applied, Semgrep error, issues |
| `snippets/{agentic,chat}_excluded.csv` | JS/TS snippets left out, with `excluded_reason` |
| `errors/{agentic,chat}_pass1_errors_classified.csv` | Classification of the pass-1 errors that decided the non-code exclusions |

The per-rule and per-CWE tables and the ES feature analysis are in `results/agentic/results_agentic_parser_fixed/` and `results/chat/results_chat_parser_fixed/`.

## Reproduce

The inputs are in `data/`, which is gitignored.

```bash
bash scripts/run_scenario_e.sh data/semgrep_runs/snippet_javascript_typescript.csv data/scenarioE
bash scripts/run_scenario_e.sh data/semgrep_runs/snippets_ago26.csv data/scenarioE
python3 scripts/export_scenario_e.py results/parser_fixed
```
