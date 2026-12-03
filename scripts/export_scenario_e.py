"""Export the scenario E Semgrep results (the runs after the parsing fixes) into a
folder small enough to commit: data/scenarioE/ is gitignored and its cleaned CSVs
are up to 663 MB, because they keep every language and the full conversations.

Writes in <out_dir>:
  summary.csv                      original vs cleaned (pass 1) vs scenario E, per dataset and language
  semgrep/<ext>_single_<stem>_{pass1,E}_semgrep_results_batch_1.json   raw Semgrep output
  semgrep/log_*.txt                Semgrep and cleaning logs
  snippets/<dataset>_scanned.csv   the snippets Semgrep scanned in scenario E (cleaned code,
                                   snippet_id = number in the Semgrep file names)
  snippets/<dataset>_excluded.csv  snippets left out, with the reason
  errors/<dataset>_pass1_errors_classified.csv   classification of the pass-1 errors
                                                 that decided the non-code exclusions

With --agentic-steps, the same export for the steps of the multi-step agentic
conversations (split_agentic_steps.py, run in data/agentic_steps/); they have no
"original" stage, since they were never scanned before.

Usage: python3 scripts/export_scenario_e.py results/parser_fixed
       python3 scripts/export_scenario_e.py results/parser_fixed_agentic_steps --agentic-steps
       python3 scripts/export_scenario_e.py results/parser_fixed_aidev --aidev
"""
import csv
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from redact_secrets import redact  # noqa: E402

csv.field_size_limit(sys.maxsize)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E = os.path.join(ROOT, "data", "scenarioE")
FILE_ID = re.compile(r"_(\d+)\.(?:js|tsx?)\b")
OI = "detect-object-injection"
SETS = [("agentic", "Agentic", E, "snippet_javascript_typescript"), ("chat", "Chat", E, "snippets_ago26")]
STEP_SETS = [("agentic_steps", "Agentic steps", os.path.join(ROOT, "data", "agentic_steps"), "agentic_steps")]
AIDEV_SETS = [("aidev", "AIDev", os.path.join(ROOT, "data", "aidev"), "aidev_files"),
              ("aidev_js", "AIDev extra JS", os.path.join(ROOT, "data", "aidev"), "aidev_js_files")]
EXTRA_META = ("riga_id_conversazione", "step", "filename", "sha", "pr_id", "merged", "pr_created_at")
LANGS = [("js", "JS", "javascript"), ("ts", "TS", "typescript")]
META = ["riga_id", "provider", "modello", "task_label", "repo", "link_conversazione"]


def semgrep(path):
    """Per snippet id: Semgrep error, merged issue positions (all rules / without OI)."""
    d = json.load(open(path))
    errors = {int(FILE_ID.search(e.get("path", "") + " " + e["message"]).group(1))
              for e in d["errors"] if not e.get("path", "").startswith("https:/semgrep.dev")}
    spots, spots_no_oi = {}, {}
    for r in d["results"]:
        if not r["extra"].get("metadata", {}).get("cwe"):
            continue  # like process_semgrep_results_js.py: only findings with a CWE count
        sid, key = int(FILE_ID.search(r["path"]).group(1)), (r["start"]["line"], r["end"]["line"])
        spots.setdefault(sid, set()).add(key)
        if OI not in r["check_id"]:
            spots_no_oi.setdefault(sid, set()).add(key)
    return errors, spots, spots_no_oi


def outcome(path, scanned):
    errors, spots, spots_no_oi = semgrep(path)
    an = scanned - len(errors)
    d = len(set(spots) - errors)
    dn = len(set(spots_no_oi) - errors)
    return {"scanned": scanned, "errors": len(errors), "error_rate": round(len(errors) / scanned, 4),
            "analysed": an, "defective": d, "def_an": round(d / an, 4),
            "defective_no_oi": dn, "def_an_no_oi": round(dn / an, 4)}


def single(path):
    return [r for r in csv.DictReader(open(path, newline="")) if r["risposte_alternative"] != "si"]


def main():
    out = sys.argv[1]
    flags = sys.argv[2:]
    sets = STEP_SETS if "--agentic-steps" in flags else AIDEV_SETS if "--aidev" in flags else SETS
    for sub in ("semgrep", "snippets", "errors"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    # the "original" rows (before cleaning) come from the dashboard data; optional (data/ is gitignored)
    outcomes = os.path.join(ROOT, "data", "dashboard", "outcomes.json")
    original = {}
    if os.path.exists(outcomes):
        original = {r["group"]: r for r in json.load(open(outcomes))["rows"] if r["scenario"] == "Original"}
    else:
        print(f"note: {outcomes} not found (python3 scripts/dashboard_data.py writes it): no 'original' rows in summary.csv")
    summary = []
    for ds, label, folder, stem in sets:
        if not os.path.exists(os.path.join(folder, f"{stem}_E.csv")):
            sys.exit(f"missing {folder}/{stem}_E.csv: the export reads the local Semgrep work folders under data/ "
                     f"(gitignored); its output is already committed under results/parser_fixed*/")
        # AIDev has one Semgrep pass only (the non-code list comes from an earlier run): no pass1 files
        stages = [st for st in ("pass1", "E") if os.path.exists(os.path.join(folder, f"{stem}_{st}.csv"))]
        rows = {stage: single(os.path.join(folder, f"{stem}_{stage}.csv")) for stage in stages}
        meta = META + [c for c in EXTRA_META if c in rows["E"][0]]
        scanned_rows = []
        for ext, short, lang in LANGS:
            if not any(r["linguaggio"].casefold() == lang for r in rows["E"]):
                continue  # the extra AIDev set is JavaScript only
            group = f"{label} {short}"
            o = original.get(group)
            if o:
                an = o["analyzed"]
                summary.append({"dataset": label, "language": short, "stage": "original", "scanned": o["scanned"],
                                "errors": o["errors"], "error_rate": round(o["errors"] / o["scanned"], 4),
                                "analysed": an, "defective": o["defective"], "def_an": round(o["defective"] / an, 4),
                                "defective_no_oi": o["defective_no_oi"], "def_an_no_oi": round(o["defective_no_oi"] / an, 4)})
            for stage, name in (("pass1", "cleaned (pass 1)"), ("E", "scenario E")):
                if stage not in rows:
                    continue
                js = f"{ext}_single_{stem}_{stage}_semgrep_results_batch_1.json"
                if not os.path.exists(os.path.join(folder, js)):
                    continue  # e.g. no TypeScript before the cleaning relabelled 3 files of the extra JS set
                shutil.copy(os.path.join(folder, js), os.path.join(out, "semgrep", js))
                n = sum(r["linguaggio"].casefold() == lang for r in rows[stage])
                summary.append({"dataset": label, "language": short, "stage": name, **outcome(os.path.join(folder, js), n)})
            errors, spots, spots_no_oi = semgrep(os.path.join(folder, f"{ext}_single_{stem}_E_semgrep_results_batch_1.json"))
            for sid, r in enumerate((r for r in rows["E"] if r["linguaggio"].casefold() == lang), start=1):
                scanned_rows.append({"snippet_id": sid, **{k: r[k] for k in meta}, "linguaggio": lang,
                                     "linguaggio_originale": r["linguaggio_originale"], "cleaning": r["cleaning"],
                                     "semgrep_error": int(sid in errors), "issues": len(spots.get(sid, ())),
                                     "issues_no_oi": len(spots_no_oi.get(sid, ())), "codice_risposta": r["codice_risposta"]})
        write(os.path.join(out, "snippets", f"{ds}_scanned.csv"), scanned_rows)
        write(os.path.join(out, "snippets", f"{ds}_excluded.csv"),
              [{**{k: r[k] for k in meta}, "linguaggio_originale": r["linguaggio_originale"],
                "excluded_reason": r["excluded_reason"], "cleaning": r["cleaning"], "codice_risposta": r["codice_risposta"]}
               for r in rows["E"] if r["excluded_reason"]
               and r["linguaggio_originale"].casefold() in ("javascript", "typescript")])
        errs = next(f for f in (f"{stem}_errors.csv", f"{stem}_errors_run1.csv") if os.path.exists(os.path.join(folder, f)))
        shutil.copy(os.path.join(folder, errs), os.path.join(out, "errors", f"{ds}_pass1_errors_classified.csv"))
        for f in os.listdir(folder):
            if f.startswith(f"log_{stem}_"):
                shutil.copy(os.path.join(folder, f), os.path.join(out, "semgrep", f))
    write(os.path.join(out, "summary.csv"), summary)
    for r in summary:
        print(r)


def write(path, rows):
    if not rows:  # nothing excluded: no file
        return
    # API keys pasted into the sessions (GitHub push protection rejects them)
    rows = [{k: redact(v)[0] if isinstance(v, str) else v for k, v in r.items()} for r in rows]
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
