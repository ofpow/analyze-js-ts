"""Product metrics of the function dataset (build_function_dataset.py), with the
formulas of complexity_stats_js.py / metrics_per_function.py: lizard NLOC and
cyclomatic complexity, GPT-4 token count, Halstead volume/difficulty/effort.

Each dataset row is one function. lizard is run on its exact text and the
outermost function it finds (the longest) gives the metrics. A class method on its own is wrapped in
a class first; rows where lizard still finds no function are counted and left out.

Outputs in results/function_dataset/:
  metrics_per_function.csv   function_id, group, language, source, metrics
  metrics_summary.csv        per group and language: n, mean, median, p90, p99

Usage: python3 scripts/function_dataset_metrics.py [results/function_dataset]
Requires: pip install lizard tiktoken pandas
"""
import csv
import math
import os
import sys

import lizard
import pandas as pd
import tiktoken

csv.field_size_limit(sys.maxsize)
ENC = tiktoken.encoding_for_model("gpt-4")
ANALYZER = lizard.FileAnalyzer(lizard.get_extensions(["halstead"]))
METRICS = ["nloc", "ccn", "token_count", "halstead_volume", "halstead_difficulty", "halstead_effort"]


def lizard_functions(code, lang):
    return [f for f in ANALYZER.analyze_source_code(f"temp.{'ts' if lang == 'typescript' else 'js'}", code).function_list
            if hasattr(f, "_halstead_operators")]


def metrics(code, lang):
    funcs = lizard_functions(code, lang)
    if not funcs:
        # a class method on its own (`name() {...}`) is not valid at top level: wrap it in a class
        code = "class __W {\n" + code + "\n}"
        funcs = lizard_functions(code, lang)
    if not funcs:
        return None
    f = max(funcs, key=lambda f: (f.end_line - f.start_line, f.nloc))
    snippet = "\n".join(code.splitlines()[f.start_line - 1: f.end_line])
    n1, n2 = len(f._halstead_operators), len(f._halstead_operands)
    N1, N2 = sum(f._halstead_operators.values()), sum(f._halstead_operands.values())
    vocab, length = n1 + n2, N1 + N2
    volume = length * math.log2(vocab) if vocab > 0 else 0
    difficulty = (n1 / 2) * (N2 / n2) if n2 > 0 else 0
    return {"nloc": f.nloc, "ccn": f.cyclomatic_complexity,
            "token_count": len(ENC.encode(snippet, disallowed_special=())),
            "halstead_volume": round(volume, 2), "halstead_difficulty": round(difficulty, 2),
            "halstead_effort": round(volume * difficulty, 2)}


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else os.path.join("results", "function_dataset")
    rows, missing = [], {}
    for g in ("chat", "agentic", "human"):
        df = pd.read_csv(os.path.join(d, f"functions_{g}.csv"),
                         usecols=["function_id", "group", "language", "source", "code"])
        for r in df.itertuples():
            m = metrics(r.code, r.language)
            if m is None:
                missing[g] = missing.get(g, 0) + 1
                continue
            rows.append({"function_id": r.function_id, "group": r.group, "language": r.language,
                         "source": r.source, **m})
    out = pd.DataFrame(rows)
    out.to_csv(os.path.join(d, "metrics_per_function.csv"), index=False)
    summ = []
    for (g, lang), x in out.groupby(["group", "language"]):
        for m in METRICS:
            s = x[m]
            summ.append({"group": g, "language": lang, "metric": m, "n": len(s), "mean": round(s.mean(), 2),
                         "median": s.median(), "p90": s.quantile(.9), "p99": s.quantile(.99)})
    pd.DataFrame(summ).to_csv(os.path.join(d, "metrics_summary.csv"), index=False)
    print("functions without a lizard function (left out):", missing)
    print(pd.DataFrame(summ).pivot_table(index="metric", columns=["group", "language"], values="mean").to_string())


if __name__ == "__main__":
    main()
