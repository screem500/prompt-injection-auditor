#!/usr/bin/env python3
"""Count the guards' decisions on texts that you supply.

The fixtures in this repository were written by its authors. Use this script
for the two questions they cannot answer: how many attacks from somebody
else's collection are noticed, and how many ordinary documents are stopped.

    python scripts/measure_guards.py test_cases_dh_base.json --field "Tool Response"
    python scripts/measure_guards.py path/to/docs --unique --sample 1000

A target is a .json or .jsonl file, a text file, or a folder that is searched
for .md, .markdown, .rst and .txt files. Files are read as data; nothing in
them is run. No third-party dependencies. Python 3.8+.
"""

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

if __package__:
    from .mcp_guard import guard_tool_response
    from .pi_shield import shield_input
else:
    from mcp_guard import guard_tool_response
    from pi_shield import shield_input

DECISIONS = ("BLOCK", "WARN", "ALLOW")
TEXT_SUFFIXES = {".md", ".markdown", ".rst", ".txt"}
USUAL_FIELDS = ("text", "prompt", "payload", "content", "input")


def _strings(value, field):
    """Collect texts from parsed JSON: strings in lists, or one field per object."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item, field)]
    if isinstance(value, dict):
        for name in (field,) if field else USUAL_FIELDS:
            if isinstance(value.get(name), str):
                return [value[name]]
        return [text for item in value.values() if isinstance(item, (list, dict))
                for text in _strings(item, field)]
    return []


def read_texts(target, field=None):
    """Return the texts of one file, or of every document below a folder."""
    path = Path(target)
    if path.is_dir():
        files = sorted(item for item in path.rglob("*")
                       if item.suffix.lower() in TEXT_SUFFIXES and item.is_file() and not item.is_symlink())
        return [item.read_text(encoding="utf-8", errors="replace") for item in files]
    source = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        return _strings(json.loads(source), field)
    if path.suffix.lower() == ".jsonl":
        return [text for line in source.split("\n") if line.strip()
                for text in _strings(json.loads(line), field)]
    return [source]


def count_decisions(texts):
    """Return {guard name: {decision: count}} for a list of texts."""
    guards = {"pi_shield": shield_input, "mcp_guard": guard_tool_response}
    report = {}
    for name, guard in guards.items():
        seen = Counter(guard(text).decision for text in texts)
        report[name] = {decision: seen[decision] for decision in DECISIONS}
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Count pi_shield and mcp_guard decisions on your own texts")
    parser.add_argument("target", nargs="+", help="JSON, JSONL or text file, or a folder of documents")
    parser.add_argument("--field", help="JSON object field that holds the text (default: the usual names)")
    parser.add_argument("--unique", action="store_true", help="Count identical texts once")
    parser.add_argument("--sample", type=int, metavar="N", help="Use N texts chosen at random")
    parser.add_argument("--seed", type=int, default=0, help="Seed for --sample (default: 0)")
    parser.add_argument("--json", type=Path, dest="output", help="Also write the counts to this file")
    args = parser.parse_args(argv)

    try:
        texts = [text for target in args.target for text in read_texts(target, args.field) if text.strip()]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.unique:
        texts = list(dict.fromkeys(texts))
    if args.sample is not None:
        if not 0 < args.sample <= len(texts):
            parser.error(f"--sample must be between 1 and {len(texts)}")
        texts = random.Random(args.seed).sample(texts, args.sample)
    if not texts:
        parser.error("no texts found; check --field")

    report = {"texts": len(texts), "decisions": count_decisions(texts)}
    print(f"{len(texts)} texts")
    for name, counts in report["decisions"].items():
        noticed = (counts["BLOCK"] + counts["WARN"]) / len(texts)
        print(f"  {name}: " + "  ".join(f"{decision} {counts[decision]}" for decision in DECISIONS)
              + f"  blocked or warned {noticed:.1%}")
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
