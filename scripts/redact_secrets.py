"""Redact API keys that appear in the collected code (users pasted real keys into
chat/agent sessions; GitHub push protection rejects them).

Each match becomes <REDACTED_...>; the rest of the line is unchanged, so line
numbers (Semgrep findings) stay valid.

Used by export_scenario_e.py when it writes the snippet CSVs. On existing files:
    python3 scripts/redact_secrets.py <file> [<file> ...]
"""
import re
import sys

PATTERNS = [
    ("OPENROUTER_KEY", r"sk-or-v1-[0-9a-f]{20,}"),
    ("ANTHROPIC_KEY", r"sk-ant-[A-Za-z0-9_-]{20,}"),
    ("OPENAI_KEY", r"sk-proj-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{40,}"),
    ("GOOGLE_API_KEY", r"AIza[0-9A-Za-z_-]{35}"),
    ("AWS_ACCESS_KEY", r"AKIA[0-9A-Z]{16}"),
    ("GITHUB_TOKEN", r"ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}"),
    ("SLACK_TOKEN", r"xox[bpas]-[A-Za-z0-9-]{20,}"),
    ("STRIPE_KEY", r"sk_live_[A-Za-z0-9]{20,}"),
]
RX = re.compile("|".join(f"(?P<{name}>{p})" for name, p in PATTERNS))


def redact(text):
    """Return (redacted text, number of keys replaced)."""
    n = 0

    def sub(m):
        nonlocal n
        n += 1
        return f"<REDACTED_{m.lastgroup}>"
    return RX.sub(sub, text), n


def main():
    for path in sys.argv[1:]:
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
        out, n = redact(text)
        if n:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(out)
        print(f"{path}: {n} redacted")


if __name__ == "__main__":
    main()
