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

Usage: python3 scripts/export_scenario_e.py results/parser_fixed
"""
import csv
import json
import os
import re
import shutil
import sys

csv.field_size_limit(sys.maxsize)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
E = os.path.join(ROOT, "data", "scenarioE")
FILE_ID = re.compile(r"_(\d+)\.(?:js|tsx?)\b")
OI = "detect-object-injection"
SETS = [("agentic", "Agentic", "snippet_javascript_typescript"), ("chat", "Chat", "snippets_ago26")]
LANGS = [("js", "JS", "javascript"), ("ts", "TS", "typescript")]
META = ["riga_id", "provider", "modello", "task_label", "repo", "link_conversazione"]


def semgrep(path):
    """Per snippet id: Semgrep error, merged issue positions (all rules / without OI)."""
    d = json.load(open(path))
    errors = {int(FILE_ID.search(e.get("path", "") + " " + e["message"]).group(1))
              for e in d["errors"] if not e.get("path", "").startswith("https:/semgrep.dev")}
    spots, spots_no_oi = {}, {}
    for r in d["results"]:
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
    for sub in ("semgrep", "snippets", "errors"):
        os.makedirs(os.path.join(out, sub), exist_ok=True)
    original = {r["group"]: r for r in json.load(open(os.path.join(ROOT, "data", "dashboard", "outcomes.json")))["rows"]
                if r["scenario"] == "Original"}
    summary = []
    for ds, label, stem in SETS:
        rows = {stage: single(os.path.join(E, f"{stem}_{stage}.csv")) for stage in ("pass1", "E")}
        scanned_rows = []
        for ext, short, lang in LANGS:
            group = f"{label} {short}"
            o = original[group]
            an = o["analyzed"]
            summary.append({"dataset": label, "language": short, "stage": "original", "scanned": o["scanned"],
                            "errors": o["errors"], "error_rate": round(o["errors"] / o["scanned"], 4),
                            "analysed": an, "defective": o["defective"], "def_an": round(o["defective"] / an, 4),
                            "defective_no_oi": o["defective_no_oi"], "def_an_no_oi": round(o["defective_no_oi"] / an, 4)})
            for stage, name in (("pass1", "cleaned (pass 1)"), ("E", "scenario E")):
                js = f"{ext}_single_{stem}_{stage}_semgrep_results_batch_1.json"
                shutil.copy(os.path.join(E, js), os.path.join(out, "semgrep", js))
                n = sum(r["linguaggio"].casefold() == lang for r in rows[stage])
                summary.append({"dataset": label, "language": short, "stage": name, **outcome(os.path.join(E, js), n)})
            errors, spots, spots_no_oi = semgrep(os.path.join(E, f"{ext}_single_{stem}_E_semgrep_results_batch_1.json"))
            for sid, r in enumerate((r for r in rows["E"] if r["linguaggio"].casefold() == lang), start=1):
                scanned_rows.append({"snippet_id": sid, **{k: r[k] for k in META}, "linguaggio": lang,
                                     "linguaggio_originale": r["linguaggio_originale"], "cleaning": r["cleaning"],
                                     "semgrep_error": int(sid in errors), "issues": len(spots.get(sid, ())),
                                     "issues_no_oi": len(spots_no_oi.get(sid, ())), "codice_risposta": r["codice_risposta"]})
        write(os.path.join(out, "snippets", f"{ds}_scanned.csv"), scanned_rows)
        write(os.path.join(out, "snippets", f"{ds}_excluded.csv"),
              [{**{k: r[k] for k in META}, "linguaggio_originale": r["linguaggio_originale"],
                "excluded_reason": r["excluded_reason"], "cleaning": r["cleaning"], "codice_risposta": r["codice_risposta"]}
               for r in rows["E"] if r["excluded_reason"]
               and r["linguaggio_originale"].casefold() in ("javascript", "typescript")])
        shutil.copy(os.path.join(E, f"{stem}_errors.csv"), os.path.join(out, "errors", f"{ds}_pass1_errors_classified.csv"))
        for f in os.listdir(E):
            if f.startswith(f"log_{stem}_"):
                shutil.copy(os.path.join(E, f), os.path.join(out, "semgrep", f))
    write(os.path.join(out, "summary.csv"), summary)
    for r in summary:
        print(r)


def write(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
