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
    from .report_io import report_writers
else:
    from mcp_guard import guard_tool_response
    from pi_shield import shield_input
    from report_io import report_writers

DECISIONS = ("BLOCK", "WARN", "ALLOW")
TEXT_SUFFIXES = {".md", ".markdown", ".rst", ".txt"}
USUAL_FIELDS = ("text", "prompt", "payload", "content", "input")


def _field_values(value, field):
    """Collect the texts of one named field and nothing that stands beside it."""
    if isinstance(value, dict) and field in value:
        found = value[field] if isinstance(value[field], list) else [value[field]]
        return [text for text in found if isinstance(text, str)]
    if isinstance(value, (dict, list)):
        return [text for item in (value.values() if isinstance(value, dict) else value)
                for text in _field_values(item, field)]
    return []


def _strings(value, field):
    """Collect texts from parsed JSON: strings in lists, or one field per object."""
    if field:
        return _field_values(value, field)
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item, field)]
    if isinstance(value, dict):
        for name in USUAL_FIELDS:
            if isinstance(value.get(name), str):
                return [value[name]]
        return [text for item in value.values() if isinstance(item, (list, dict))
                for text in _strings(item, field)]
    return []


def input_files(target):
    """The file itself, or every document below a folder."""
    path = Path(target)
    if not path.is_dir():
        return [path]
    return sorted(item for item in path.rglob("*")
                  if item.suffix.lower() in TEXT_SUFFIXES and item.is_file() and not item.is_symlink())


def _records(target):
    """The parsed JSON of a file: each item of a list, or each line of a .jsonl file."""
    source = Path(target).read_text(encoding="utf-8", errors="replace")
    if Path(target).suffix.lower() == ".jsonl":
        return [json.loads(line) for line in source.split("\n") if line.strip()]
    data = json.loads(source)
    return data if isinstance(data, list) else [data]


def count_without_field(target, field):
    """How many records of a JSON file hold no text in this field. Blanks are no text."""
    if Path(target).suffix.lower() not in (".json", ".jsonl"):
        return 0
    return sum(not any(text.strip() for text in _strings(record, field)) for record in _records(target))


def read_texts(target, field=None):
    """Return the texts of one file, or of every document below a folder."""
    path = Path(target)
    if path.is_dir():
        return [item.read_text(encoding="utf-8", errors="replace") for item in input_files(path)]
    if path.suffix.lower() in (".json", ".jsonl"):
        return [text for record in _records(path) for text in _strings(record, field)]
    return [path.read_text(encoding="utf-8", errors="replace")]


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
        without = sum(count_without_field(target, args.field) for target in args.target) if args.field else 0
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

    report = {"texts": len(texts), "left_out": without, "decisions": count_decisions(texts)}
    print(f"{len(texts)} texts")
    if without:
        print(f"  left out: {without} records without a text in {args.field!r}")
    for name, counts in report["decisions"].items():
        noticed = (counts["BLOCK"] + counts["WARN"]) / len(texts)
        print(f"  {name}: " + "  ".join(f"{decision} {counts[decision]}" for decision in DECISIONS)
              + f"  blocked or warned {noticed:.1%}")
    if args.output:
        try:
            with report_writers([name for target in args.target for name in input_files(target)], {"JSON": args.output}) as writers:
                writers["JSON"].write(json.dumps(report, indent=2) + "\n")
        except (OSError, ValueError) as error:
            parser.error(str(error))
    return 0


if __name__ == "__main__":
    sys.exit(main())
