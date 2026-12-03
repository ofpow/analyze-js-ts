"""Turn the multi-step agentic rows (risposte_alternative = 'si') into one single
snippet per step, so that they go through the same pipeline as the single
snippets (clean_snippets.py, run_scenario_e.sh, Semgrep).

The multi-step rows were never analysed: their code is a JSON list of step
snippets in `step_snippets` (`codice_risposta` is the steps joined). Each step:
- becomes a row with risposte_alternative = 'no', the conversation's metadata
  and language, and riga_id = "<riga_id>_s<k>" (k = step number from 1);
  `riga_id_conversazione` and `step` keep the link to the conversation;
- drops the columns that copy the whole conversation (HEAVY);
- is dropped if empty or identical (after stripping) to an earlier step, in
  any conversation (agents often show the same file several times), or to a
  single snippet of the same CSV (already analysed).

Usage: python3 scripts/split_agentic_steps.py <agentic.csv> <out.csv>
"""
import csv
import json
import sys
from collections import Counter

csv.field_size_limit(sys.maxsize)
# copies of the whole conversation, not needed per step (they are in the source CSV)
HEAVY = ("risposta", "step_snippets", "prompt_completo", "prompt_con_contesto")


def main():
    src, dst = sys.argv[1], sys.argv[2]
    reader = csv.DictReader(open(src, newline=""))
    fields = reader.fieldnames + ["riga_id_conversazione", "step"]
    # steps identical to a single snippet are already analysed there
    seen = {r["codice_risposta"].strip() for r in csv.DictReader(open(src, newline=""))
            if r["risposte_alternative"] != "si"}
    stats, out = Counter(), []
    for r in reader:
        if r["risposte_alternative"] != "si" or r["linguaggio"].casefold() not in ("javascript", "typescript"):
            continue
        stats["conversations"] += 1
        try:
            steps = json.loads(r["step_snippets"])
        except (json.JSONDecodeError, TypeError):
            stats["bad_json"] += 1
            continue
        for k, s in enumerate(steps, start=1):
            stats["steps"] += 1
            s = s if isinstance(s, str) else json.dumps(s)
            key = s.strip()
            if not key:
                stats["empty"] += 1
                continue
            if key in seen:
                stats["duplicate"] += 1
                continue
            seen.add(key)
            out.append({**r, **{c: "" for c in HEAVY if c in r},
                        "riga_id": f"{r['riga_id']}_s{k}", "risposte_alternative": "no",
                        "codice_risposta": s, "riga_id_conversazione": r["riga_id"], "step": k})
    with open(dst, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(out)
    stats["written"] = len(out)
    stats.update(Counter(f"written_{r['linguaggio'].casefold()}" for r in out))
    print(dict(stats))


if __name__ == "__main__":
    main()
