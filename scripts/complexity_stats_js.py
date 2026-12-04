import csv
import tiktoken
import lizard
import statistics
from pprint import pprint
from collections import defaultdict
from tqdm import tqdm
import sys
import math

max_int = sys.maxsize
while True:
    try:
        csv.field_size_limit(max_int)
        break
    except OverflowError:
        max_int = int(max_int / 10)

ENC = tiktoken.encoding_for_model("gpt-4")

extensions = lizard.get_extensions(['halstead'])
analyzer = lizard.FileAnalyzer(extensions)
def analyze_code(code: str, language: str):
    lines = code.splitlines()
    if language == 'javascript':
        extension = 'js'
    elif language == 'typescript':
        extension = 'ts'

    analysis = analyzer.analyze_source_code(f"temp.{extension}", code)
    function_metrics = []
    token_set = set()

    for func in analysis.function_list:
        try:
            snippet = "\n".join(lines[func.start_line - 1 : func.end_line])
            tokens = ENC.encode(snippet)
            token_set.update(tokens)

            n1 = len(func._halstead_operators)
            n2 = len(func._halstead_operands)
            N1 = sum(func._halstead_operators.values())
            N2 = sum(func._halstead_operands.values())

            vocab = n1 + n2
            length = N1 + N2

            volume = length * math.log2(vocab)
            difficulty = (n1 / 2) * (N2 / n2) if n2 > 0 else 0
            effort = volume * difficulty

            function_metrics.append({
                "nloc": func.nloc,
                "ccn": func.cyclomatic_complexity,
                "token_count": len(tokens),
                "function_name_length": len(func.name),
                "halstead_n1": n1,
                "halstead_n2": n2,
                "halstead_N1": N1,
                "halstead_N2": N2,
                "halstead_vocab": vocab,
                "halstead_length": length,
                "halstead_volume": volume,
                "halstead_difficulty": difficulty,
                "halstead_effort": effort
            })
        except Exception as e:
            print(f"Skipping a function due to error: {e}")
    return function_metrics, token_set

lang_count = {}

def print_stats(metrics_by_field, tokens_by_field):
    writer = csv.writer(sys.stdout)

    writer.writerow(["language", "metric", "avg", "min", "max", "median", "90_percentile", "99_percentile", "std", "total"])

    for field, metrics in metrics_by_field.items():
        keys = [
            "nloc", "ccn", "token_count", "function_name_length",
            "halstead_n1", "halstead_n2", "halstead_vocab",
            "halstead_length", "halstead_volume",
            "halstead_difficulty", "halstead_effort"
        ]

        for key in keys:
            values = [m[key] for m in metrics]
            percentiles = statistics.quantiles(values, n=100)
            writer.writerow([
                field,
                key.upper(),
                round(statistics.mean(values), 2),
                round(min(values), 2),
                round(max(values), 2),
                round(statistics.median(values), 2),
                round(percentiles[90 - 1], 2),
                round(percentiles[99 - 1], 2),
                round(statistics.stdev(values), 2) if len(values) > 1 else 0,
                ""
            ])

        writer.writerow([field, "UNIQUE_TOKENS", "", "", "", "", "", "", "", len(tokens_by_field[field])])

        writer.writerow([field, "NSAMPLES", "", "", "", "", "", "", "", lang_count[field]])

def main():
    metrics_by_field = defaultdict(list)
    tokens_by_field = defaultdict(set)
    
    with open(sys.argv[1], 'r') as f:
        reader = csv.DictReader(f)
        snippets = list(reader)
        for snippet in tqdm(snippets):
            if snippet['linguaggio'].casefold() == 'javascript' or snippet['linguaggio'].casefold() == 'typescript':
                lang_count[snippet['linguaggio']] = lang_count.get(snippet['linguaggio'], 0) + 1
                metrics, tokens = analyze_code(snippet['codice_risposta'], snippet['linguaggio'].casefold())
                metrics_by_field[snippet['linguaggio']].extend(metrics)
                tokens_by_field[snippet['linguaggio']].update(tokens)

    print_stats(metrics_by_field, tokens_by_field)

if __name__ == "__main__":
    main()
